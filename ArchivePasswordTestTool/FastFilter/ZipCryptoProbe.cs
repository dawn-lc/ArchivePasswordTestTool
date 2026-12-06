using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 传统 Zip 加密（ZipCrypto / PKZIP 2.0）的快速判错器。
    /// <para>
    /// 背景：ZipCrypto 的 12 字节加密头只校验 <b>1 个字节</b>（CRC 高字节，或 flag bit 3 设置时的时间高字节），
    /// 误判率 1/256。剩下 255/256 之外的假阳性都要 7-Zip 完整解压一次，
    /// 200 MB 单文件下吞吐被拖到约 1100 个/秒。这里只解 12 字节头 + 16 字节明文，比对文件格式签名，
    /// 把误判率压到约 2⁻³²。
    /// </para>
    /// <para>
    /// <b>只处理不压缩（store）的条目</b>。deflate 条目曾有一条「解出的数据能否作为 deflate 流解码」的判据，
    /// 实测判据本身有效（6.22 位），但<b>性能上毫无意义</b>：错误密码在 inflate 首个块就失败，
    /// 7-Zip 完整解密本来就只有 0.07 ms/候选，快筛反而因为要跑一遍 inflate 而略慢。
    /// 判据强不等于有加速——完整路径本来就快时，快筛只是额外开销。
    /// </para>
    /// <para>
    /// 适用条件：zip、加密、非 AES（method != 99）、条目未压缩、条目边界可知（中央目录或本地头给出真实大小）、
    /// 扩展名有可识别的文件格式签名。
    /// </para>
    /// </summary>
    internal sealed class ZipCryptoProbe : IPasswordProbe
    {
        /// <summary>12 字节加密头 + 16 字节明文首块</summary>
        private const int ProbeSize = ZipCryptoCipher.HeaderLength + 16;

        private const ushort MethodStored = 0;

        private readonly byte[] _cipher;
        private readonly byte _checkByte;
        private readonly ContentSignature _signature;

        private ZipCryptoProbe(byte[] cipher, byte checkByte, ContentSignature signature)
        {
            _cipher = cipher;
            _checkByte = checkByte;
            _signature = signature;
        }

        /// <summary>判据是文件格式签名，展示给用户的预期内容类型</summary>
        public string ContentFormat => _signature.Format;

        /// <summary>
        /// 扫描条目，找第一个可用于判错的加密 store 条目。不适用时返回 null（退回完整测密）。
        /// <para>
        /// 同类里选压缩后最小的——判据强度与条目大小无关，而小条目读得更少。
        /// </para>
        /// </summary>
        public static ZipCryptoProbe? TryCreate(string archivePath, ArchiveInfo info)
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
                    if (!entry.IsEncrypted || entry.Aes is not null)
                    {
                        continue;
                    }

                    // 只处理 store：压缩条目的完整解密本来就由首块判错，快筛没有收益
                    if (entry.ActualMethod != MethodStored)
                    {
                        continue;
                    }

                    // 条目边界必须可知：有中央目录时 data descriptor / ZIP64 也给了真实大小，
                    // 只有两边都拿不到真值（PackedSize 无效）才跳过
                    if (entry.PackedSize <= ZipCryptoCipher.HeaderLength)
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

                // store 档唯一的附加判据就是文件签名：扩展名未知时无判据可用，直接放弃
                ContentSignature? signature = ContentSignature.ForFileName(target.Name);
                if (signature is null)
                {
                    return null;
                }

                int payloadBytes = (int)Math.Min(
                    target.PackedSize - ZipCryptoCipher.HeaderLength,
                    ProbeSize - ZipCryptoCipher.HeaderLength);

                byte[] cipher = new byte[ZipCryptoCipher.HeaderLength + payloadBytes];
                stream.Position = target.DataOffset;
                if (!ReadExactly(stream, cipher))
                {
                    return null;
                }

                // 校验字节：置了 bit 3（data descriptor）时写入方把 DOS 时间的**高字节**放在这里，
                // 否则放 CRC32 的高字节。两种都由中央目录/本地头提供，取错会让正确密码永远不命中
                byte checkByte = target.HasDataDescriptor
                    ? (byte)(target.DosTime >> 8)
                    : (byte)(target.Crc32 >> 24);

                return new ZipCryptoProbe(cipher, checkByte, signature);
            }
            catch (Exception)
            {
                // 读文件失败/结构异常：只是放弃优化，不影响正常测密
                return null;
            }
        }

        /// <summary>
        /// 快速判定：初始化 ZipCrypto 密钥流 → 解加密头 → 校验字节 → 比对文件格式签名。
        /// 不修改共享状态，可多线程并发调用。
        /// </summary>
        public PasswordProbeResult Probe(string password)
        {
            // 传统 zip 加密的密码字节由 7-Zip 用 CP_ACP（当前机器 ANSI 代码页）转换，所以非 ASCII 密码的字节取决于跑程序的那台机器（docs/ONLINE-SHARE-PROOF.md §5.2），这里不做猜测——交回完整测密，绝不因为编码假设错误而漏掉正确答案
            foreach (char c in password)
            {
                if (c > 0x7F)
                {
                    return PasswordProbeResult.Unsupported;
                }
            }

            var cipher = new ZipCryptoCipher();
            cipher.Reset(Encoding.ASCII.GetBytes(password));

            byte[] plain = new byte[_cipher.Length];
            _cipher.CopyTo(plain, 0);
            cipher.Decrypt(plain);

            // plain[11] = 加密头最后一字节 = 校验值
            if (plain[ZipCryptoCipher.HeaderLength - 1] != _checkByte)
            {
                return PasswordProbeResult.NoMatch;
            }

            return _signature.MatchesFileOrAnyKnownContainer(plain.AsSpan(ZipCryptoCipher.HeaderLength))
                ? PasswordProbeResult.Match
                : PasswordProbeResult.NoMatch;
        }

        /// <summary>读满缓冲；遇到流末尾（不足长度）返回 false</summary>
        private static bool ReadExactly(Stream stream, byte[] buffer) =>
            stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) == buffer.Length;
    }
}
