using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 线程安全、单趟读取、构造期去重的密码字典。
    /// 设计要点：
    /// - 一趟顺序扫描完成"读取 + 去重 + 计数"：唯一密码按首次出现顺序存入列表，
    ///   Count = 唯一密码数；不再为建集合先扫一遍、再用流读第二遍（省一次全文件 I/O）；
    /// - 消费按游标推进，取走即把槽位置 null：已测试的密码可被 GC 回收，内存随进度递减；
    /// - 文件序服务：重复行仅在首次出现处被服务一次；
    /// - 多线程安全：游标用 <see cref="Interlocked"/> 原子取号，每个槽只会被一个线程领走。
    /// Count 供 Parallel.For(0, Count) 迭代计划使用：迭代数与实际可服务数精确相等。
    /// 消费方：Runner（进程内并行模式）与 MultiProcess（master 分发）。
    /// </summary>
    public sealed class PasswordDictionary : IDisposable
    {
        // 去重后的密码（文件序），消费时按游标推进并把已服务槽位置 null
        private readonly List<string?> _pending;

        /// <summary>
        /// 下一个待领的槽号（已领数量）。用 Interlocked 推进而不加锁：
        /// 快筛路径的单候选成本可以低到微秒级，十几个线程在同一把锁上排队，
        /// 锁争用会占掉可观的比例；而这里需要的只是「每个槽只被领一次」。
        /// </summary>
        private int _cursor;

        /// <summary>唯一密码数（构造期顺序扫描去重后的行数，含在线密码并入的新密码）</summary>
        public int Count => _pending.Count;

        public string DictionaryPath { get; init; }

        /// <summary>实际使用的字典编码（探测结果）。非 UTF-8 时界面会提示，避免用户对乱码密码困惑</summary>
        public Encoding Encoding { get; init; } = Encoding.UTF8;

        /// <summary>
        /// 构造字典。onlinePassword 为在线服务按压缩包哈希下发的共享密码（可为 null，
        /// 一个哈希对应一个密码）：置于待办列表头部，保证被最先测试；
        /// 与文件内重复的密码按去重规则只测一次
        /// </summary>
        public PasswordDictionary(string dictionaryPath, string? onlinePassword = null)
        {
            DictionaryPath = dictionaryPath;

            // 编码自适应：早年硬编 UTF-8，非 UTF-8 密码本会整份读成乱码、必然破解失败
            Encoding = DictionaryEncoding.Detect(dictionaryPath);

            // 单趟顺序扫描：边读边去重（去重集合只为判定重复，不保序，读完即可回收）
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var ordered = new List<string?>();

            // 在线共享密码放在最前（最优先测试）；pending.Add 去重，
            // 后续扫到文件中的同密码行会因 seen 已命中而跳过
            if (!string.IsNullOrEmpty(onlinePassword) && seen.Add(onlinePassword))
            {
                ordered.Add(onlinePassword);
            }

            foreach (var line in File.ReadLines(dictionaryPath, Encoding))
            {
                if (seen.Add(line))
                {
                    ordered.Add(line);
                }
            }

            _pending = ordered;
        }

        /// <summary>
        /// 取出下一个密码；字典耗尽时返回 null（防御性兜底，正常迭代数等于 Count）
        /// </summary>
        public string? Pop()
        {
            while (true)
            {
                // 原子取号：每个槽只会被一个线程领到，因此不存在「两个线程读到同一个密码」
                int index = Interlocked.Increment(ref _cursor) - 1;
                if (index >= _pending.Count)
                {
                    return null;
                }

                string? password = _pending[index];
                if (password is null)
                {
                    // 已被 Dispose 清空（测试结束时才会发生）：继续向后走，不返回假密码
                    continue;
                }

                // 领到之后才置空，供 GC 回收已测过的密码
                _pending[index] = null;
                return password;
            }
        }

        public void Dispose()
        {
            for (int i = 0; i < _pending.Count; i++)
            {
                _pending[i] = null;
            }

            // 把游标推到末尾，后续 Pop 立刻返回 null 而不必逐个跳过空槽
            _ = Interlocked.Exchange(ref _cursor, _pending.Count);
        }
    }
}
