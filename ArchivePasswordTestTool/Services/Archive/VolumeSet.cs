namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 分卷命名的识别与收集：<b>只看文件名</b>，不读内容、不碰 7-Zip、不碰 COM。
    /// <para>
    /// 单独成类是因为它回答的问题与「怎么打开归档」无关——「这堆文件是不是同一组分卷、缺了哪一卷、
    /// 总共有多少字节」。放在 <see cref="ArchiveContext"/> 里时，这些纯路径规则会跟 COM 生命周期
    /// 混在同一个 36 KB 的文件里，既不好单独测，也让「本类只管打开/关闭」的边界变成一句空话。
    /// </para>
    /// <para>
    /// 支持两种命名家族，共用一套「卷号 → 路径」规则，于是收集、点名缺卷、求和只有一份判据：
    /// <list type="bullet">
    /// <item><c>name.ext.NNN</c>：最后一个点之后是卷号（<c>SecretSplit.7z.001</c>）——7-Zip 的
    /// <c>CSeqName</c> 家族，7z / zip 分卷必须由调用方拼成连续流</item>
    /// <item><c>name.partN.rar</c>：RAR 自己的分卷命名（<c>Movie.part1.rar</c>）——链接由 RAR handler
    /// 自己完成，这里只在需要「统计总字节数」与「发现断档」时使用</item>
    /// </list>
    /// </para>
    /// </summary>
    internal static class VolumeSet
    {
        /// <summary>卷号的最大位数（<see cref="int"/> 解析上限；真实分卷不会超过这个量级）</summary>
        private const int MaxDigits = 9;

        /// <summary>
        /// 分卷命名：<see cref="PathOf"/> 是唯一的「卷号 → 路径」实现。
        /// </summary>
        /// <param name="Directory">分卷所在目录</param>
        /// <param name="Stem">卷号之前的部分（数字家族含 <c>.7z</c> 这类真扩展名；RAR 家族不含 <c>.part</c>）</param>
        /// <param name="StartNumber">首卷编号（数字家族为 0 或 1，RAR 家族固定为 1）</param>
        /// <param name="Width">首卷卷号的位数，决定零填充宽度；数值超出宽度时自然变长</param>
        /// <param name="RarPart">是否为 <c>.partN.rar</c> 命名</param>
        internal readonly record struct Naming(string Directory, string Stem, int StartNumber, int Width, bool RarPart = false)
        {
            /// <summary>
            /// 卷号 → 路径。<c>D{width}</c> 在数值超出宽度时自然变长，与 7-Zip
            /// <c>CSeqName::GetNextName</c>（最高位进位时 <c>InsertAtFront('1')</c>）行为一致：
            /// <c>.999</c> 的下一个卷是 <c>.1000</c>。
            /// </summary>
            public string PathOf(int number) => Path.Combine(
                Directory,
                RarPart
                    ? $"{Stem}.part{number.ToString($"D{Width}")}.rar"
                    : $"{Stem}.{number.ToString($"D{Width}")}");

            /// <summary>卷号 → 文件名（不含目录），用于提示里点名缺失的卷</summary>
            public string NameOf(int number) => Path.GetFileName(PathOf(number));
        }

        /// <summary>
        /// 收集分卷物理文件路径：传入 <c>name.ext.001</c> 时按此目录收集后续卷直至缺失。
        /// 仅当传入的是第一分卷且存在至少两个分卷时返回 true（表示「应当拼流」）。
        /// </summary>
        public static bool TryCollect(string firstPath, out List<string> paths)
        {
            paths = [];

            if (!TryParseNaming(firstPath, out Naming naming))
            {
                return false;
            }

            try
            {
                // 上界用 number >= 0 而不是无限递增：到达 int.MaxValue 后自增变负即退出，
                // 不可能因目录里存在畸形大号而越界
                for (int number = naming.StartNumber; number >= 0; number++)
                {
                    string volume = naming.PathOf(number);
                    if (!File.Exists(volume))
                    {
                        break;
                    }

                    paths.Add(volume);
                }

                if (paths.Count > 1)
                {
                    return true;
                }

                // 契约：返回 false 时 out 列表必须为空，避免调用方误用部分匹配
                paths = [];
                return false;
            }
            catch
            {
                paths = [];
                return false;
            }
        }

        /// <summary>
        /// 首卷所在序列里缺失的第一卷完整路径；无缺口或无法判定时为空串。
        /// 与 <see cref="TryFindMissing"/> 的区别只是「不用先收集一遍」，供开测前的快速判定使用。
        /// </summary>
        public static string FindMissing(string firstPath)
        {
            // collected 只对数字分卷有意义（RAR 的 .partN 由 TryFindMissing 自己重扫）
            _ = TryCollect(firstPath, out List<string> collected);

            return TryFindMissing(firstPath, collected, out string missing) ? missing : string.Empty;
        }

        /// <summary>
        /// 已收集的分卷是否缺了中间的号：收集逻辑遇到第一个不存在的号就停，
        /// 因此缺 <c>.004</c> 时只会拿到 <c>.001</c>–<c>.003</c> 而看上去一切正常。
        /// <para>
        /// 这一步 7-Zip 没有：它的 <c>CSeqName</c> 遇到 <c>GetStream</c> 返回 <c>S_FALSE</c> 就静默停，
        /// 于是缺卷的归档会被当成「完整但内容不完整」，最终把「文件不全」报成「密码不对」。
        /// 保留它是有意的差异。
        /// </para>
        /// <para>
        /// <paramref name="collected"/> 为空也有效：那表示只确认了首卷本身存在（后续卷缺失导致
        /// 拼流没启用）。此时缺口从「首卷 + 1」开始找，于是 <c>.001</c> + <c>.003</c>（缺 <c>.002</c>）
        /// 也能报出具体缺哪一卷，而不是笼统地说「归档不完整」。
        /// </para>
        /// <para>
        /// RAR 的 <c>.partN.rar</c> 不参与拼流（链接由 handler 自己做），因此走另一条判据：
        /// 同目录里同族卷号有断档就报，与数字后缀同样点名具体文件。
        /// </para>
        /// </summary>
        /// <param name="missing">缺失的第一卷完整路径（按编号顺序）</param>
        public static bool TryFindMissing(string firstPath, IReadOnlyList<string> collected, out string missing)
        {
            missing = string.Empty;

            if (TryParseRarPartNaming(firstPath, out Naming rarNaming))
            {
                return TryFindMissingRarPart(rarNaming, out missing);
            }

            if (!TryParseNaming(firstPath, out Naming naming))
            {
                return false;
            }

            try
            {
                // 已收集的是从首卷开始的连续前缀，所以缺口只可能从它的下一个号开始；
                // 目录里存在比它更大的号，就说明那里断过。collected 为空时表示只拿到了首卷
                int expected = naming.StartNumber + Math.Max(collected.Count, 1);

                foreach (string candidate in Directory.EnumerateFiles(naming.Directory, $"{naming.Stem}.*"))
                {
                    if (TryParseNumber(Path.GetFileName(candidate), naming.Stem, out int number) && number > expected)
                    {
                        missing = naming.PathOf(expected);
                        return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// 首卷所在分卷序列的全部卷路径（升序）：数字后缀取 <see cref="TryCollect"/> 收集到的连续前缀，
        /// RAR 的 <c>.partN.rar</c> 按同目录同族卷号汇总，其余就是文件本身。
        /// <para>
        /// 为什么必须按整个序列算：RAR handler 报的打包大小是<b>整份文件</b>的合计，
        /// 只拿首卷长度去比会把每个正常的多卷 RAR 都判成截断，提示里的容量也会是小一号的假数。
        /// </para>
        /// </summary>
        /// <param name="linked">数字后缀拼流是否启用（<see cref="TryCollect"/> 的返回值）</param>
        /// <param name="collected">拼流收集到的卷路径；<paramref name="linked"/> 为 false 时忽略</param>
        public static IReadOnlyList<string> Resolve(string archivePath, bool linked, IReadOnlyList<string> collected)
        {
            if (linked)
            {
                return collected;
            }

            if (TryParseRarPartNaming(archivePath, out Naming naming))
            {
                List<string> parts = EnumerateRarParts(naming);

                if (parts.Count > 1)
                {
                    return parts;
                }
            }

            return [archivePath];
        }

        /// <summary>
        /// 已有最后一卷之后的那一卷路径。命名规则算不出时返回空串（调用方退回通用提示），
        /// 免得把「缺少 xxx」指到用户手上已有的文件。
        /// </summary>
        /// <param name="volumes">当前已有的卷（升序，至少一个）</param>
        public static string NextName(string archivePath, IReadOnlyList<string> volumes)
        {
            if (TryParseRarPartNaming(archivePath, out Naming rarNaming))
            {
                return rarNaming.NameOf(volumes.Count + 1);
            }

            if (TryParseNaming(archivePath, out Naming naming))
            {
                return naming.NameOf(naming.StartNumber + volumes.Count);
            }

            return string.Empty;
        }

        /// <summary>
        /// 解析 <c>name.partN.rar</c> 分卷名。与 <see cref="TryParseNaming"/> 一样只认第一分卷为入口：
        /// 从中间卷开始本来就拼不出完整流。
        /// </summary>
        private static bool TryParseRarPartNaming(string firstPath, out Naming naming)
        {
            naming = default;

            try
            {
                if (!TryParseRarPart(Path.GetFileName(firstPath), out string stem, out int width, out int number)
                    || number != 1)
                {
                    return false;
                }

                naming = new Naming(Path.GetDirectoryName(firstPath)!, stem, 1, width, RarPart: true);
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// 从文件名解析 RAR 分卷号：<c>.rar</c> 结尾，卷号紧跟在最后一个 <c>.part</c> 之后且全为数字。
        /// 位宽由文件名自身给出，因此 <c>part1</c> 与 <c>part01</c> 属于不同序列，不会混在一起。
        /// </summary>
        private static bool TryParseRarPart(string fileName, out string stem, out int width, out int number)
        {
            stem = string.Empty;
            width = 0;
            number = 0;

            if (!fileName.EndsWith(".rar", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            int part = fileName.LastIndexOf(".part", StringComparison.OrdinalIgnoreCase);
            if (part <= 0)
            {
                return false;
            }

            string digits = fileName[(part + ".part".Length)..^".rar".Length];

            if (digits.Length is < 1 or > MaxDigits
                || !digits.All(char.IsAsciiDigit)
                || !int.TryParse(digits, out number))
            {
                return false;
            }

            stem = fileName[..part];
            width = digits.Length;
            return true;
        }

        /// <summary>
        /// 目录里实际存在的全部 RAR 分卷（同名同宽），按卷号升序。分卷求和与断档判定共用这一份，
        /// 免得两处各写一遍「什么算同一族」而出现偏差。
        /// <para>
        /// 只列已有项：尾部整卷缺失时文件名里没有任何证据说明「本该还有第 N 卷」，
        /// 那种残缺由「条目数据越界」负责发现；这里能查的只有中间断档。
        /// </para>
        /// </summary>
        private static List<string> EnumerateRarParts(Naming naming)
        {
            var present = new List<(int Number, string Path)>();

            foreach (string candidate in Directory.EnumerateFiles(naming.Directory, $"{naming.Stem}.part*"))
            {
                if (TryParseRarPart(Path.GetFileName(candidate), out string stem, out int width, out int number)
                    && width == naming.Width
                    && string.Equals(stem, naming.Stem, StringComparison.OrdinalIgnoreCase))
                {
                    present.Add((number, candidate));
                }
            }

            present.Sort((left, right) => left.Number.CompareTo(right.Number));
            return [.. present.Select(item => item.Path)];
        }

        /// <summary>RAR 分卷的断档判定：同一命名家族里卷号从 1 起出现断层即报第一处</summary>
        private static bool TryFindMissingRarPart(Naming naming, out string missing)
        {
            missing = string.Empty;

            try
            {
                List<string> present = EnumerateRarParts(naming);

                // 已存在的卷按卷号升序且同族同宽，所以第 i 个元素的卷号必须是 1 + i。
                // 尾部整卷缺失时文件名里没有任何证据，只能由「条目数据越界」去发现，不在这里猜
                for (int index = 0; index < present.Count; index++)
                {
                    int expected = 1 + index;
                    if (!string.Equals(Path.GetFileName(present[index]), naming.NameOf(expected), StringComparison.OrdinalIgnoreCase))
                    {
                        missing = naming.PathOf(expected);
                        return true;
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// 从文件名解析卷号。不比较位宽：<c>.999</c> 与 <c>.1000</c> 属于同一序列，
        /// 只按「前缀匹配 + 后缀全数字」认。
        /// </summary>
        private static bool TryParseNumber(string fileName, string stem, out int number)
        {
            number = 0;

            if (fileName.Length <= stem.Length + 1 || !fileName.StartsWith($"{stem}.", StringComparison.Ordinal))
            {
                return false;
            }

            string digits = fileName[(stem.Length + 1)..];

            return digits.Length <= MaxDigits
                && digits.All(char.IsAsciiDigit)
                && int.TryParse(digits, out number);
        }

        /// <summary>
        /// 解析 <c>name.ext.001</c> 这类分卷命名。
        /// <para>
        /// 判据对齐 7-Zip 的 <c>CSeqName</c>（<c>CPP/7zip/Archive/SplitHandler.cpp</c>）：最后一个点之后
        /// 必须<b>整段都是数字</b>且长度 ≥ 2，且数值为 0 或 1——7-Zip 的写法是「末两位是 <c>00</c>/<c>01</c>
        /// 且更前面的位全是 <c>0</c>」，与「数值 ∈ {0,1}」完全等价。位宽不设上限：7-Zip 也不限，
        /// <c>.0001</c> 是合法的四位卷号。允许从 0 开始也是对齐它的（Unix <c>split -d</c> 生成 <c>.00</c> 起）。
        /// </para>
        /// <para>
        /// 比 7-Zip 更严的一点：<b>首卷编号必须是 0 或 1</b>。它的 <c>CSeqName</c> 直接拿传入的文件名
        /// 当首卷往下递增，传入 <c>.005</c> 会从 <c>.006</c> 开始收集，得到的是错位的流；
        /// 从中间分卷拼不出完整归档，所以这里直接拒绝。
        /// </para>
        /// </summary>
        private static bool TryParseNaming(string firstPath, out Naming naming)
        {
            naming = default;

            try
            {
                string directory = Path.GetDirectoryName(firstPath)!;
                string name = Path.GetFileName(firstPath);

                int dot = name.LastIndexOf('.');
                if (dot <= 0)
                {
                    return false;
                }

                string digits = name[(dot + 1)..];

                // 长度 ≥ 2：7-Zip 同样拒绝单数字后缀，因为无法与普通扩展名区分
                if (digits.Length is < 2 or > MaxDigits || !digits.All(char.IsAsciiDigit))
                {
                    return false;
                }

                if (!int.TryParse(digits, out int number) || number > 1)
                {
                    return false;
                }

                naming = new Naming(directory, name[..dot], number, digits.Length);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
