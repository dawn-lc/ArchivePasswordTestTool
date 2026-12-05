using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 验证材料的规范化与 id 计算（<c>docs/ONLINE-SHARE-PROOF.md</c> §4）。
    /// <para>
    /// 这是整个协议里唯一必须两侧逐字节一致的地方：一旦客户端与服务端算出的 id 不同，
    /// 表现是「100% 查不中」而不是报错，极难发现。所以序列化规则写死在这里，
    /// 并由测试向量（§10）逐字节锁住。
    /// </para>
    /// </summary>
    internal static class ProofCanonical
    {
        /// <summary>
        /// 域分隔串：把本协议的 SHA-256 与其它用途隔开，永不改变。
        /// 末尾那个 0x00 是**值为 0 的字节**，不是反斜杠加字符 '0'。
        /// </summary>
        private static readonly byte[] DomainPrefix = Encoding.ASCII.GetBytes("aptt-proof\0");

        /// <summary>id 的十六进制文本长度</summary>
        public const int IdHexLength = 64;

        /// <summary>按 §4 拼出 canonical 字节串</summary>
        public static byte[] Build(ProofFormat format, ReadOnlySpan<byte> header, ReadOnlySpan<byte> sample)
        {
            int length = DomainPrefix.Length + 1 + 4 + header.Length + 4 + sample.Length;

            byte[] canonical = new byte[length];
            Span<byte> span = canonical;

            DomainPrefix.CopyTo(span);
            int offset = DomainPrefix.Length;

            span[offset++] = (byte)format;

            BinaryPrimitives.WriteUInt32BigEndian(span[offset..], (uint)header.Length);
            offset += 4;
            header.CopyTo(span[offset..]);
            offset += header.Length;

            BinaryPrimitives.WriteUInt32BigEndian(span[offset..], (uint)sample.Length);
            offset += 4;
            sample.CopyTo(span[offset..]);

            return canonical;
        }

        /// <summary>
        /// 算出 id：<c>lowercase_hex(SHA-256(canonical))</c>。
        /// 小写是协议的一部分——大写会让同一个归档得到字符串不同但语义相同的 id。
        /// </summary>
        public static string ComputeId(ProofFormat format, ReadOnlySpan<byte> header, ReadOnlySpan<byte> sample)
        {
            byte[] canonical = Build(format, header, sample);
            byte[] hash = SHA256.HashData(canonical);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        /// <summary>判断一个字符串是否是形状合法的 id（64 个小写十六进制字符）</summary>
        public static bool IsWellFormedId(string? value)
        {
            if (value is null || value.Length != IdHexLength)
            {
                return false;
            }

            foreach (char c in value)
            {
                bool isHex = c is >= '0' and <= '9' or >= 'a' and <= 'f';
                if (!isHex)
                {
                    return false;
                }
            }

            return true;
        }
    }
}
