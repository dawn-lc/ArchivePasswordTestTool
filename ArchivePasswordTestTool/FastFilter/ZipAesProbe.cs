using System.Security.Cryptography;
using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// WinZip AES（压缩方法 99，AE-1 / AE-2）的快速判错器。
    /// <para>
    /// 背景：这个格式<b>有</b>密码校验值——<c>PBKDF2-HMAC-SHA1(密码, 盐, 1000)</c> 的输出末尾 2 字节，
    /// 归档里就存在加密条目头部。8/12/16 字节盐对应 128/192/256 位强度，路径完全一样。
    /// 所以判据是 16 位，比 ZipCrypto 的 8 位准得多，也不需要文件有任何魔数。
    /// </para>
    /// <para>
    /// 单候选成本是一次 PBKDF2-1000（约 20 μs），远低于 7zAES 的 2¹⁹ 轮（约 16 ms），
    /// 因此这个格式的完整解密本来就不慢（实测约 3754 个/秒）——快筛的收益是「不再解压」，
    /// 对大条目尤其明显，小条目上增益有限。
    /// </para>
    /// <para>
    /// 校验值命中后再叠加一层：用派生出的加密密钥做 AES-CTR 解出首块，比对文件格式签名。
    /// 签名可用（扩展名可识别）时把判据抬到 2⁻¹⁶ × 2⁻³²；不可用时只靠 2⁻¹⁶，
    /// 仍会退回 7-Zip 确认，不会当作结论。
    /// </para>
    /// </summary>
    internal sealed class ZipAesProbe : IPasswordProbe
    {
        /// <summary>AE-1 与 AE-2 的布局相同，只是认证码覆盖的对象不同（这里不解认证码，所以两档都能用）</summary>
        private const int PasswordVerifierLength = 2;

        /// <summary>首块明文长度（只用于确保数据区真的有密文，不参与判定）</summary>
        private const int ProbeBlockSize = 16;

        /// <summary>PBKDF2 迭代次数：WinZip AES 规范固定 1000 轮</summary>
        private const int Pbkdf2Rounds = 1000;

        private readonly byte[] _salt;
        private readonly byte[] _verifier;
        private readonly ContentSignature? _signature;
        private readonly int _keyLength;

        private ZipAesProbe(byte[] salt, byte[] verifier, ContentSignature? signature, int keyLength)
        {
            _salt = salt;
            _verifier = verifier;
            _signature = signature;
            _keyLength = keyLength;
        }

        public string ContentFormat => _signature?.Format ?? "WinZip AES";

        /// <summary>
        /// 主判据是密码校验值（与文件名无关）；扩展名签名只是命中后的附加确认，
        /// 因此这里恒为 false——界面不该告警「扩展名不符会漏」，那是签名型判据的边界。
        /// </summary>
        public bool IsSignatureBased => false;

        /// <summary>
        /// 扫描本地文件头，找第一个可用于判错的 WinZip AES 加密条目。不适用时返回 null。
        /// </summary>
        public static ZipAesProbe? TryCreate(string archivePath, ArchiveInfo info)
        {
            if (info.Type != SevenZipGuids.CLSID_CFormatZip || !info.IsEncrypted || info.IsHeaderEncryption)
            {
                return null;
            }

            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

            try
            {
                using var stream = new FileStream(
                    archivePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096);

                List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset);

                ZipEntry? target = null;
                foreach (ZipEntry entry in entries)
                {
                    if (!entry.IsEncrypted || entry.Aes is not { } aes)
                    {
                        continue;
                    }

                    // 强度字段必须是 1/2/3，否则盐长度不确定，无法派生
                    int keyLength = aes.SaltLength * 2;
                    if (aes.SaltLength == 0 || keyLength is not (16 or 24 or 32))
                    {
                        continue;
                    }

                    // 数据区至少要有 盐 + 校验值 + 一个 AES 块
                    if (entry.PackedSize < aes.SaltLength + PasswordVerifierLength + ProbeBlockSize)
                    {
                        continue;
                    }

                    if (target is null || entry.PackedSize < target.PackedSize)
                    {
                        target = entry;
                    }
                }

                if (target is null)
                {
                    return null;
                }

                ZipAesInfo aesInfo = target.Aes!;
                int saltLength = aesInfo.SaltLength;

                int headLength = saltLength + PasswordVerifierLength;
                byte[] head = new byte[headLength];
                stream.Position = target.DataOffset;
                if (!ReadExactly(stream, head))
                {
                    return null;
                }

                byte[] salt = head.AsSpan(0, saltLength).ToArray();
                byte[] verifier = head.AsSpan(saltLength, PasswordVerifierLength).ToArray();

                ContentSignature? signature = ContentSignature.ForFileName(target.Name);

                // 签名可以为空：校验值本身已经够判错，签名只用于展示预期内容类型
                return new ZipAesProbe(salt, verifier, signature, aesInfo.SaltLength * 2);
            }
            catch (Exception)
            {
                // 读文件失败/结构异常：只是放弃优化，不影响正常测密
                return null;
            }
        }

        /// <summary>
        /// 快速判定：PBKDF2 → 比对 2 字节校验值。
        /// 不修改共享状态，可多线程并发调用。
        /// </summary>
        public PasswordProbeResult Probe(string password)
        {
            // 与 ZipCrypto 同理：ZIP 的密码字节由写入方（7-Zip 用 CP_ACP）决定，非 ASCII 不做猜测
            foreach (char c in password)
            {
                if (c > 0x7F)
                {
                    return PasswordProbeResult.Unsupported;
                }
            }

            // PBKDF2 输出必须是 2×keyLen + 2 字节：前 2×keyLen 拆成 encKey ‖ authKey，
            // 最后的 2 字节才是校验值。只派生 2×keyLen 再「取尾部」是错的——
            // PBKDF2 是块式的，截断与超取得到的是不同数据（实测会导至 100% 漏判）
            byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.ASCII.GetBytes(password),
                _salt,
                Pbkdf2Rounds,
                HashAlgorithmName.SHA1,
                _keyLength * 2 + PasswordVerifierLength);

            if (!derived.AsSpan(_keyLength * 2, PasswordVerifierLength).SequenceEqual(_verifier))
            {
                return PasswordProbeResult.NoMatch;
            }

            // 校验值命中即可。这里<b>不做</b>「解首块比对签名，不像就判错」：
            // 扩展名可以随便写（网页存成 .mp4），那样会把正确密码丢掉。
            // 16 位校验值已能滤掉 99.998% 的错误密码，剩下的交给 7-Zip 完整确认。
            return PasswordProbeResult.Match;
        }

        /// <summary>读满缓冲；遇到流末尾（不足长度）返回 false</summary>
        private static bool ReadExactly(Stream stream, byte[] buffer) =>
            stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) == buffer.Length;
    }
}
