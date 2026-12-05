using System.Text;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// PoW 的题面构造：<c>seed = "aptt-pow\0" ‖ ASCII(id) ‖ UTF8(password)</c>（<c>docs/ONLINE-SHARE-PROOF.md</c> §8.5）。
    /// <para>
    /// 之所以单独抽出来：这个 seed 会被当成 Argon2 的 password 灌进 <c>H₀</c>，编码错一位就是「两侧静默对不上」而不是报错，所以只能有一份实现。
    /// </para>
    /// </summary>
    internal static class PowSeed
    {
        /// <summary>域分隔串：把 PoW 的哈希用途与 id 的规范化隔开</summary>
        public static readonly byte[] Domain = Encoding.ASCII.GetBytes("aptt-pow\0");

        /// <summary><c>seed = "aptt-pow\0" ‖ ASCII(id) ‖ UTF8(password)</c></summary>
        public static byte[] Build(string id, string password, out int length)
        {
            byte[] idBytes = Encoding.ASCII.GetBytes(id);
            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

            length = Domain.Length + idBytes.Length + passwordBytes.Length;
            byte[] seed = new byte[length];

            Domain.CopyTo(seed, 0);
            idBytes.CopyTo(seed, Domain.Length);
            passwordBytes.CopyTo(seed, Domain.Length + idBytes.Length);
            return seed;
        }
    }
}
