namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 一次提交的验证材料：格式 + <c>header</c> + <c>sample</c>，以及由它们决定的 id。
    /// <para>
    /// 材料本身与密码无关（查询时还不知道密码），因此可以在测试开始时提取一次并缓存，
    /// 报告时复用（§3.3）。构造后不可变——中途改写会让 id 与请求内容脱节。
    /// </para>
    /// </summary>
    internal sealed class ProofMaterial
    {
        private ProofMaterial(ProofFormat format, byte[] header, byte[] sample)
        {
            Format = format;
            Header = header;
            Sample = sample;
            Id = ProofCanonical.ComputeId(format, header, sample);
        }

        /// <summary>格式编号（进入 canonical）</summary>
        public ProofFormat Format { get; }

        /// <summary>验证所需的公开结构或密文片段</summary>
        public byte[] Header { get; }

        /// <summary>首个加密数据流的密文样本；该格式不需要时为空数组</summary>
        public byte[] Sample { get; }

        /// <summary>64 个小写十六进制字符（§4）</summary>
        public string Id { get; }

        /// <summary>
        /// 构造材料；任一尺寸超限即返回 <see langword="null"/>（不提交，而不是截断）。
        /// </summary>
        public static ProofMaterial? TryCreate(ProofFormat format, byte[] header, byte[] sample)
        {
            if (header.Length == 0 || header.Length > ProofLimits.HeaderMaxBytes)
            {
                return null;
            }

            if (sample.Length > ProofLimits.SampleMaxBytes)
            {
                return null;
            }

            return new ProofMaterial(format, header, sample);
        }
    }
}
