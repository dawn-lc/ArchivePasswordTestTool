namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>导出结果的二态：能用 / 不能用</summary>
    /// <para>
    /// 曾经还有一个 <c>Normalized</c> 态，用来标注「只抽取了归档里的一个可验证子单元，
    /// 附一大段说明向用户解释」。那些说明对用户没有任何可操作价值（无论是整个包还是加密头流，
    /// 验证的都是同一个密码），只会让输出变噪，因此连状态一起删了。
    /// </para>
    internal enum HashcatExportStatus
    {
        /// <summary>导出了能直接交给 hashcat 的串</summary>
        Supported,

        /// <summary>无法导出（原因见 <see cref="HashcatExport.Reason"/>）</summary>
        Unsupported,
    }

    /// <summary>导不出来的具体原因。枚举而不是字符串，因为调用方要据此决定「要不要建议用户改用别的路径」</summary>
    internal enum HashcatUnsupportedReason
    {
        /// <summary>没有失败（<see cref="HashcatExportStatus.Unsupported"/> 之外的状态恒为此值）</summary>
        None,

        /// <summary>归档未加密：没有密码可找</summary>
        NotEncrypted,

        /// <summary>该格式的导出器还没实现（RAR4 / ZIP 暂属此类）</summary>
        FormatNotImplemented,

        /// <summary>结构读不通（头解析失败、编码头无法展开、分卷不连续）</summary>
        StructureUnreadable,

        /// <summary>结构可读，但没有一个能用 KDF 参数验证密码的加密单元</summary>
        NoVerifiableStream,

        /// <summary>缺少校验值（如 RAR5 的 <c>PswCheck</c> 未置位、7z 的 CRC 未定义），只靠 KDF 无法判定对错</summary>
        MissingChecksum,

        /// <summary>要提交给 hashcat 的密文超过体积上限（hash 行会过长）</summary>
        PayloadTooLarge,

        /// <summary>coder 链不受支持（多级压缩、多输入多输出、未知方法）</summary>
        CoderChainNotSupported,
    }

    /// <summary>
    /// 一次导出尝试的结果。
    /// <para>
    /// <see cref="Status"/> 为 <see cref="HashcatExportStatus.Unsupported"/> 时 <see cref="HashLine"/> 为 <see langword="null"/>——
    /// 宁可什么都不给，也不能给一份「格式合法但跑不出结果」的 hash：那种错误在 hashcat 侧不会报错，
    /// 表现就是跑完字典说没找到，与「密码确实不在字典里」无法区分。
    /// </para>
    /// </summary>
    internal sealed class HashcatExport
    {
        public required HashcatExportStatus Status { get; init; }

        public HashcatMode Mode { get; init; }

        /// <summary>hashcat 可直接消费的 hash 行；未导出时为 <see langword="null"/></summary>
        public string? HashLine { get; init; }

        public HashcatUnsupportedReason Reason { get; init; }

        /// <summary>不可导出时的技术细节（给日志与界面用，不要求用户看懂）</summary>
        public string? Detail { get; init; }

        public bool IsSupported => Status != HashcatExportStatus.Unsupported;

        public static HashcatExport Success(HashcatMode mode, string hashLine) => new()
        {
            Status = HashcatExportStatus.Supported,
            Mode = mode,
            HashLine = hashLine,
        };

        public static HashcatExport Unsupported(HashcatUnsupportedReason reason, string? detail = null) => new()
        {
            Status = HashcatExportStatus.Unsupported,
            Reason = reason,
            Detail = detail,
        };
    }
}
