namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>导出结果的三态</summary>
    internal enum HashcatExportStatus
    {
        /// <summary>归档本身就直接可导出</summary>
        Supported,

        /// <summary>
        /// 归档整体不可导出，但从中抽出了一个可验证的子单元（某个 folder / 加密头 / 某个条目），
        /// 抽出来的东西与原始归档验证的是同一个密码。这就是「规范化」。
        /// </summary>
        Normalized,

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

        /// <summary>
        /// 为了导出做过的规范化动作。空表示归档原样就能用；
        /// 非空时调用方应当把这几条如实告诉用户，否则用户会以为自己拿到的是「整个归档」的 hash。
        /// </summary>
        public IReadOnlyList<string> Normalizations { get; init; } = [];

        public bool IsSupported => Status != HashcatExportStatus.Unsupported;

        public static HashcatExport Success(
            HashcatMode mode,
            string hashLine,
            IReadOnlyList<string>? normalizations = null) => new()
            {
                Status = normalizations is { Count: > 0 }
                    ? HashcatExportStatus.Normalized
                    : HashcatExportStatus.Supported,
                Mode = mode,
                HashLine = hashLine,
                Normalizations = normalizations ?? [],
            };

        public static HashcatExport Unsupported(HashcatUnsupportedReason reason, string? detail = null) => new()
        {
            Status = HashcatExportStatus.Unsupported,
            Reason = reason,
            Detail = detail,
        };
    }
}
