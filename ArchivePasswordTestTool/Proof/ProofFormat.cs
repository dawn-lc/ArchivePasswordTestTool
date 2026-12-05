namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 在线共享的格式编号，直接取自 <c>docs/ONLINE-SHARE-PROOF.md</c> §4 的表。
    /// <para>
    /// 它是 <b>canonical 里那个 u8 字节</b>的取值，不是内部枚举——所以数字一旦发布就不能改，
    /// 新增格式只能追加。这里显式写出数值而不用默认自增，避免有人重排枚举把协议改掉。
    /// </para>
    /// </summary>
    internal enum ProofFormat : byte
    {
        /// <summary>7z</summary>
        SevenZip = 1,

        /// <summary>RAR 4.x（WinRAR 的 -ma4）</summary>
        Rar4 = 2,

        /// <summary>RAR 5.x</summary>
        Rar5 = 3,

        /// <summary>ZIP 传统加密（ZipCrypto）</summary>
        ZipCrypto = 4,

        /// <summary>ZIP AES 加密（WinZip AE-x / 7-Zip 写出的 AE-2）</summary>
        ZipAes = 5,
    }

    /// <summary>材料的尺寸上限（§3.2）。超限即放弃提交，而不是截断——截断会让两侧算出不同 id。</summary>
    internal static class ProofLimits
    {
        /// <summary><c>header</c> 上限：1 MiB</summary>
        public const int HeaderMaxBytes = 1024 * 1024;

        /// <summary>
        /// <c>sample</c> 前缀长度：1024 字节。与末尾 32 字节合并后得到
        /// <see cref="SampleMaxBytes"/> = 1056
        /// </summary>
        public const int SamplePrefixBytes = 1024;

        /// <summary>末块零补校验需要的尾部字节数（一个 AES 块的前驱 + 自身）</summary>
        public const int SampleSuffixBytes = 32;

        /// <summary><c>sample</c> 上限：前 1024 ‖ 末 32</summary>
        public const int SampleMaxBytes = SamplePrefixBytes + SampleSuffixBytes;

        /// <summary>
        /// 流长不超过这个值时 <c>sample</c> 只取一份（前 1024 与末 32 会重叠，重复取会让
        /// 同一份数据有两种表达，破坏 id 的确定性）
        /// </summary>
        public const int SampleSinglePieceMaxBytes = SampleMaxBytes;
    }
}
