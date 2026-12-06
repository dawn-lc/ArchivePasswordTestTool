using System.Globalization;
using System.Text;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// RAR5 → hashcat <c>$rar5$</c>（<c>-m 13000</c>）。
    /// <para>
    /// 串格式（<c>module_13000.c</c> 的 <c>module_hash_encode</c>）：
    /// <c>$rar5$&lt;salt 长度&gt;$&lt;salt hex&gt;$&lt;kdfCount&gt;$&lt;iv hex&gt;$8$&lt;PswCheck hex&gt;</c>。
    /// </para>
    /// <para>
    /// <b>IV 必须用归档里的真实值。</b>密码校验值是 <c>HMAC-SHA256(派生密钥, IV)</c> 的前 8 字节：
    /// 头加密（<c>-hp</c>）时归档不存 IV，按 16 个零字节算；仅数据加密（<c>-p</c>）时加密记录里存着 16 字节 IV，
    /// 必须原样填进 hash 串——填零算出来的是另一个校验值，永远不会匹配。
    /// </para>
    /// <para>
    /// 这是所有格式里最干净的一个：只需要盐、KDF 次数、PswCheck 三个字段，全是定长，
    /// 不涉及密文长度、压缩链或 CRC。所以它也是唯一能「一眼看出对不对」的导出。
    /// </para>
    /// </summary>
    internal static class Rar5HashExporter
    {
        public static HashcatExport TryExport(Stream stream, long signatureOffset)
        {
            if (!Rar5HeaderReader.TryReadCryptParameters(stream, signatureOffset, out Rar5CryptParameters parameters))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "RAR5 加密记录读取失败（未加密或头部结构异常）。");
            }

            if (!parameters.HasPswCheck)
            {
                // 没有 PswCheck 时只能靠解开数据判错，而 hashcat 的 13000 只算 KDF + 校验值，
                // 拿不到判据。这种情况导出出来的串永远不可能匹配，不如明确拒绝。
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.MissingChecksum,
                    "RAR5 加密记录未包含 PswCheck（flags 的 0x01 位未置），无法只靠密钥派生校验密码。");
            }

            string saltHex = Convert.ToHexStringLower(parameters.Salt);
            string pswCheckHex = Convert.ToHexStringLower(parameters.PswCheck);
            string ivHex = Convert.ToHexStringLower(parameters.Iv);

            // 逐段拼接而不是插值：这里的数字必须用不变文化（几千这种分隔符会直接毁掉 hash 串）
            // 长度字段是<b>字节数</b>：hashcat 的 module_13000 里盐与 IV 的 token 长度固定为 32 个 hex 字符，
            // 而前面那个数字是它们的字节长度（16）。写成 32 会被解析器直接拒掉。
            string hashLine = string.Concat(
                "$rar5$",
                parameters.Salt.Length.ToString(CultureInfo.InvariantCulture),
                "$", saltHex,
                "$", parameters.KdfCount.ToString(CultureInfo.InvariantCulture),
                "$", ivHex,
                "$", parameters.PswCheck.Length.ToString(CultureInfo.InvariantCulture),
                "$", pswCheckHex);

            return HashcatExport.Success(HashcatMode.Rar5, hashLine);
        }
    }
}
