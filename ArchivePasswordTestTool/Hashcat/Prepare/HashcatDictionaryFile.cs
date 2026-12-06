using System.Text;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>规范化之后的字典：hashcat 直接能照着跑的那一份</summary>
    internal sealed class HashcatDictionaryResult
    {
        /// <summary>要交给 hashcat 的字典文件路径（可能是原文件，也可能是重写过的新文件）</summary>
        public required string Path { get; init; }

        /// <summary>原文件的编码（探测结果）</summary>
        public required Encoding SourceEncoding { get; init; }

        /// <summary>交给 hashcat 的去重后密码数</summary>
        public required int PasswordCount { get; init; }

        /// <summary>
        /// 传给 <c>--encoding-from</c> 的值。规范化之后**恒为 <c>utf-8</c>**：
        /// 重写过的文件当然是 UTF-8，沿用原文件的前提也是探测到 UTF-8。
        /// </summary>
        public string? EncodingFrom { get; init; }

        /// <summary>是否另写了一分新文件（false 表示直接用了原文件）</summary>
        public required bool Rewritten { get; init; }

        /// <summary>规范化做过的调整，用于如实告知用户</summary>
        public required IReadOnlyList<string> Notes { get; init; }
    }

    /// <summary>
    /// 字典准备：把任意编码的密码本变成 hashcat 一定按 UTF-8 解读的那一份。
    /// <para>
    /// <b>为什么必须做这一步。</b>hashcat 默认按 UTF-8 读字典，而本项目的 <see cref="DictionaryEncoding"/>
    /// 会探测 UTF-8 / BOM / 系统 ANSI。两边不一致时，hashcat 会「跑完全部字典、报未找到」——
    /// 与「密码确实不在字典里」**完全无法区分**，是最难排查的一类假阴性。
    /// 与其依赖用户记得加 <c>--encoding-from</c>，不如我们直接给出一份 UTF-8 的文件。
    /// </para>
    /// <para>
    /// 顺带做两件事，都只为「让 hashcat 的行为可预期」：
    /// 去重（重复行纯粹浪费算力）与丢弃空行（空行会被当成「空密码」候选，几乎总是噪声）。
    /// </para>
    /// </summary>
    internal static class HashcatDictionaryFile
    {
        /// <summary>hashcat 对 UTF-8 的 <c>--encoding-from</c> 取值</summary>
        public const string Utf8EncodingName = "utf-8";

        /// <summary>写出时的固定文件名</summary>
        public const string FileName = "dictionary.txt";

        /// <summary>
        /// 准备字典。仅在确实需要改动时才写新文件——UTF-8 无 BOM、无重复、无空行时直接返回原路径，
        /// 避免为一个 2 GiB 密码本白写一份同样大的副本。
        /// </summary>
        /// <param name="dictionaryPath">原始字典路径</param>
        /// <param name="outputDirectory">需要重写时把新文件放这里</param>
        public static HashcatDictionaryResult Prepare(string dictionaryPath, string outputDirectory)
        {
            Encoding sourceEncoding = DictionaryEncoding.Detect(dictionaryPath);

            var notes = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var ordered = new List<string>();

            int emptyLines = 0;
            int duplicates = 0;

            foreach (string line in File.ReadLines(dictionaryPath, sourceEncoding))
            {
                if (line.Length == 0)
                {
                    emptyLines++;
                    continue;
                }

                if (!seen.Add(line))
                {
                    duplicates++;
                    continue;
                }

                ordered.Add(line);
            }

            bool utf8 = sourceEncoding.CodePage == Encoding.UTF8.CodePage;
            bool needsRewrite = !utf8 || emptyLines > 0 || duplicates > 0 || HasUtf8Bom(dictionaryPath);

            if (!needsRewrite)
            {
                return new HashcatDictionaryResult
                {
                    Path = dictionaryPath,
                    SourceEncoding = sourceEncoding,
                    PasswordCount = ordered.Count,
                    EncodingFrom = Utf8EncodingName,
                    Rewritten = false,
                    Notes = [],
                };
            }

            string target = System.IO.Path.Combine(outputDirectory, FileName);
            Directory.CreateDirectory(outputDirectory);

            // 固定写 UTF-8 无 BOM + LF：hashcat 对行尾的处理没有跨平台保证，
            // 而 CR 若被当成密码的一部分会造出一个「永远不匹配」的候选
            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

            using (var writer = new StreamWriter(target, append: false, utf8NoBom))
            {
                writer.NewLine = "\n";
                foreach (string password in ordered)
                {
                    writer.WriteLine(password);
                }
            }

            if (!utf8)
            {
                notes.Add($"字典原本是 {sourceEncoding.WebName}（代码页 {sourceEncoding.CodePage}），已转成 UTF-8。");
            }

            if (HasUtf8Bom(dictionaryPath))
            {
                notes.Add("已去掉字典开头的 UTF-8 BOM（否则第一行密码会多出 3 个字节）。");
            }

            if (emptyLines > 0)
            {
                notes.Add($"丢弃了 {emptyLines} 个空行。");
            }

            if (duplicates > 0)
            {
                notes.Add($"去掉了 {duplicates} 个重复密码。");
            }

            return new HashcatDictionaryResult
            {
                Path = target,
                SourceEncoding = sourceEncoding,
                PasswordCount = ordered.Count,
                EncodingFrom = Utf8EncodingName,
                Rewritten = true,
                Notes = notes,
            };
        }

        /// <summary>探测文件开头是否有 UTF-8 BOM。BOM 会被 <see cref="StreamReader"/> 悄悄吃掉，但 hashcat 不一定</summary>
        internal static bool HasUtf8Bom(string path)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4);
                Span<byte> head = stackalloc byte[3];
                int read = stream.ReadAtLeast(head, 3, throwOnEndOfStream: false);
                return read == 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
