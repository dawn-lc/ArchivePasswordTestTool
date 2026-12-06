namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>交给 hashcat 的一组输入：hash 文件 + 字典 + 模式 + 编码约定</summary>
    internal sealed class HashcatInputs
    {
        public required HashcatMode Mode { get; init; }

        /// <summary>含单行 hash 的文件路径</summary>
        public required string HashFilePath { get; init; }

        /// <summary>规范化之后的字典路径</summary>
        public required string DictionaryPath { get; init; }

        /// <summary>字典里的密码数（hashcat 的进度与耗时估算据此显示）</summary>
        public required int PasswordCount { get; init; }

        /// <summary>传给 <c>--encoding-from</c> 的值；恒为 <c>utf-8</c></summary>
        public string? EncodingFrom { get; init; }

        /// <summary>为了能用 hashcat 而做过的调整（字典重写、归档规范化），调用方应如实转告用户</summary>
        public required IReadOnlyList<string> Notes { get; init; }
    }

    /// <summary>
    /// 把归档 + 字典准备成 hashcat 可直接消费的三样东西：hash 文件、字典文件、模式编号。
    /// <para>
    /// 这是 hashcat 后端的「地基」：它不负责下载 hashcat、不负责调用它，只负责保证
    /// <b>交给 hashcat 的输入是对的</b>。这一层做错的表现极其隐蔽（hashcat 不报错，只是找不到密码），
    /// 所以它必须能被单独测试，也必须能在没有 hashcat 的机器上跑。
    /// </para>
    /// </summary>
    internal static class HashcatPreparation
    {
        /// <summary>含单行 hash 的文件名</summary>
        public const string HashFileName = "hash.txt";

        /// <summary>
        /// 尝试准备输入。归档无法导出时返回 <see cref="HashcatExportStatus.Unsupported"/> 且不写任何文件。
        /// </summary>
        public static HashcatExport TryPrepare(
            IReadOnlyList<string> volumePaths,
            ArchiveInfo info,
            string dictionaryPath,
            string outputDirectory,
            out HashcatInputs? inputs)
        {
            inputs = null;

            HashcatExport export = HashcatExporter.TryExport(volumePaths, info);
            if (!export.IsSupported || export.HashLine is null)
            {
                return export;
            }

            Directory.CreateDirectory(outputDirectory);

            string hashPath = Path.Combine(outputDirectory, HashFileName);
            File.WriteAllText(hashPath, export.HashLine + "\n", new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            HashcatDictionaryResult dictionary = HashcatDictionaryFile.Prepare(dictionaryPath, outputDirectory);
            if (dictionary.PasswordCount == 0)
            {
                // 空字典交给 hashcat 只会立刻退出并输出 "Exhausted"，但用户看到的是「跑完了没找到」。
                // 这种情形要单独说清楚是字典本身为空。
                return HashcatExport.Unsupported(HashcatUnsupportedReason.NoVerifiableStream, "字典里没有任何可用密码。");
            }

            var notes = new List<string>(export.Normalizations);
            notes.AddRange(dictionary.Notes);

            inputs = new HashcatInputs
            {
                Mode = export.Mode,
                HashFilePath = hashPath,

                // 必须是绝对路径：hashcat 的工作目录被固定成它自己的安装目录
                // （它按相对路径找 modules/ 与 OpenCL/），用户给的相对路径在那里会解析失败。
                // 干净的 UTF-8 字典不会被重写，返回的就是用户原始路径——正是这一条会踩到。
                DictionaryPath = Path.GetFullPath(dictionary.Path),
                PasswordCount = dictionary.PasswordCount,
                EncodingFrom = dictionary.EncodingFrom,
                Notes = notes,
            };

            return export;
        }
    }
}
