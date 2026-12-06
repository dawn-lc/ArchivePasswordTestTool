namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// hashcat 的压缩包模式编号。数值直接取自 hashcat 的模块编号，不做重映射——
    /// 我们的导出串只有被真实 hashcat 认下来才有意义，多一层间接就多一处对不上的可能。
    /// </summary>
    internal enum HashcatMode
    {
        /// <summary>7-Zip（<c>module_11600</c>）</summary>
        SevenZip = 11600,

        /// <summary>RAR5（<c>module_13000</c>）</summary>
        Rar5 = 13000,

        /// <summary>
        /// RAR4 的<b>头加密</b>（WinRAR <c>-hp</c>，<c>module_12500</c>，hashcat 里叫 <c>RAR3-hp</c>）。
        /// <para>
        /// hashcat 把 RAR 3.x/4.x 这套 KDF 称为「RAR3」，本项目沿用用户手上的归档版本号称呼它 RAR4：
        /// 同一个算法，两套命名，写清楚以免对不上号。
        /// </para>
        /// </summary>
        Rar4Header = 12500,

        /// <summary>RAR4 仅数据加密且条目未压缩（<c>module_23700</c>，<c>RAR3-p (Uncompressed)</c>）</summary>
        Rar4Stored = 23700,

        /// <summary>RAR4 仅数据加密且条目压缩过（<c>module_23800</c>，<c>RAR3-p (Compressed)</c>）</summary>
        Rar4Compressed = 23800,

        /// <summary>WinZip / PKZIP AES（<c>module_13600</c>，hashcat 里叫 <c>WinZip</c>）</summary>
        WinZipAes = 13600,

        /// <summary>
        /// 传统 ZipCrypto 的**压缩**变体（<c>module_17200</c>，hashcat 里叫 <c>PKZIP (Compressed)</c>）。
        /// <para>
        /// 注意 ZipCrypto 按条目是否压缩分成两个模式：压缩用 <c>17200</c>，不压缩（store）用 <c>17210</c>
        /// （<c>PKZIP (Uncompressed)</c>）。导出器按条目实际的压缩方法选模式。
        /// </para>
        /// </summary>
        ZipCrypto = 17200,

        /// <summary>传统 ZipCrypto 的**不压缩**变体（<c>module_17210</c>，<c>PKZIP (Uncompressed)</c>）</summary>
        ZipStored = 17210,
    }

    internal static class HashcatModeExtensions
    {
        /// <summary>传给 <c>hashcat -m</c> 的编号</summary>
        public static int Number(this HashcatMode mode) => (int)mode;

        /// <summary>给人看的名字（界面与提示文案用）</summary>
        public static string DisplayName(this HashcatMode mode) => mode switch
        {
            HashcatMode.SevenZip => "7-Zip",
            HashcatMode.Rar5 => "RAR5",
            HashcatMode.Rar4Header => "RAR4（头部加密）",
            HashcatMode.Rar4Stored => "RAR4（不压缩）",
            HashcatMode.Rar4Compressed => "RAR4（压缩）",
            HashcatMode.WinZipAes => "WinZip AES",
            HashcatMode.ZipCrypto => "PKZIP（压缩）",
            HashcatMode.ZipStored => "PKZIP（不压缩）",
            _ => mode.ToString(),
        };
    }

    /// <summary>
    /// 我们会用到（或计划用到）的模式清单。
    /// <para>
    /// 安装后据此验证「这个版本的 hashcat 支不支持」——所以它必须包含所有导出器可能产出的模式，
    /// 而不只是当前已实现的那些：漏一个，就会出现「导出成功、hashcat 不支持」的组合，
    /// 而用户看到的只是「跑完了没找到」。
    /// </para>
    /// </summary>
    internal static class HashcatModeCatalog
    {
        /// <summary>导出器可能产出、因而必须在安装后确认受支持的模式</summary>
        public static readonly IReadOnlyList<HashcatMode> Exportable =
        [
            HashcatMode.SevenZip,
            HashcatMode.Rar5,
            HashcatMode.Rar4Header,
            HashcatMode.Rar4Stored,
            HashcatMode.Rar4Compressed,
            HashcatMode.WinZipAes,
            HashcatMode.ZipCrypto,
            HashcatMode.ZipStored,
        ];
    }
}
