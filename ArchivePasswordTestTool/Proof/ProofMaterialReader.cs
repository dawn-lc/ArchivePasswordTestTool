using System.Buffers.Binary;
using System.Text;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 从归档里提取在线共享所需的验证材料（<c>docs/ONLINE-SHARE-PROOF.md</c> §3.2）。
    /// <para>
    /// 硬性约束：<b>读多少字节由结构决定，不由文件大小决定</b>。整份材料的上限是 1 MiB + 1056 字节，
    /// 提取一次不会随归档体积增长——这是相对旧契约（整文件 SHA-256）的核心改进。
    /// </para>
    /// <para>
    /// 提取失败一律返回 <see langword="null"/>（不提交）：没有材料就没有 id，
    /// 拿哈希或猜一个去查只会得到无意义的 miss。
    /// </para>
    /// </summary>
    internal static class ProofMaterialReader
    {
        /// <summary>RAR4 头部加密时 <c>header</c> 里留给加密头块的窗口长度（§3.2）</summary>
        private const int Rar4HeaderWindow = 512;

        /// <summary>RAR4 单个头部的合理长度上限（防御畸形文件把窗口撑爆）</summary>
        private const int Rar4MaxHeaderSize = 0x10000;

        private static readonly byte[] Signature7z = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
        private static readonly byte[] SignatureRar4 = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
        private static readonly byte[] SignatureRar5 = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

        private const ushort Rar4MainHeaderType = 0x73;
        private const ushort Rar4FileHeaderType = 0x74;
        private const ushort Rar4MainFlagPassword = 0x0080;
        private const ushort Rar4FileFlagPassword = 0x0004;
        private const ushort Rar4FileFlagSalt = 0x0400;
        private const ushort Rar4FileFlagLarge = 0x0100;
        private const ushort Rar4FileFlagLongBlock = 0x8000;
        private const ushort Rar4FileFlagSplit = 0x0003;

        /// <summary>RAR5 加密头块之后的「16 IV + 16 密文」窗口长度用到的常量</summary>
        private const int Rar5CryptIvSize = 16;

        /// <summary>
        /// 提取材料。<paramref name="formatType"/> 与 <paramref name="signatureOffset"/> 来自
        /// <see cref="ArchiveFormatDetector"/>（并行探测阶段已算过，不要重复探测整个文件）。
        /// <para>
        /// <paramref name="volumePaths"/> 为分卷列表（至少包含首卷）。多卷时按<b>逻辑流</b>读取：
        /// 分卷会把头部与数据流切在卷边界上，单独读第一卷会让 <c>sample</c> 被截断、
        /// 算出与完整归档不同的 id（§3.1）。
        /// </para>
        /// </summary>
        public static ProofMaterial? TryRead(string archivePath, Guid formatType, long signatureOffset) =>
            TryRead([archivePath], formatType, signatureOffset);

        /// <summary>同上，显式给出分卷路径列表</summary>
        public static ProofMaterial? TryRead(IReadOnlyList<string> volumePaths, Guid formatType, long signatureOffset)
        {
            try
            {
                using Stream stream = volumePaths.Count == 1
                    ? new FileStream(volumePaths[0], FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096)
                    : new LogicalFileStream(volumePaths);

                if (signatureOffset < 0 || stream.Length <= signatureOffset)
                {
                    return null;
                }

                return formatType == SevenZipGuids.CLSID_CFormat7z
                    ? ReadSevenZip(stream, signatureOffset)
                    : formatType == SevenZipGuids.CLSID_CFormatRar
                        ? ReadRar4(stream, signatureOffset)
                        : formatType == SevenZipGuids.CLSID_CFormatRar5
                            ? ReadRar5(stream, signatureOffset)
                            : formatType == SevenZipGuids.CLSID_CFormatZip
                                ? ReadZip(stream, signatureOffset)
                                : null;
            }
            catch (Exception)
            {
                // 读文件失败/结构异常：材料提取只是附加能力，不能影响测密本身
                return null;
            }
        }

        // ---------------------------------------------------------------- 7z

        private static ProofMaterial? ReadSevenZip(Stream stream, long signatureOffset)
        {
            SevenZipProofLayout? layout = SevenZipHeaderReader.TryReadProofMaterial(stream, signatureOffset);
            if (layout is null)
            {
                return null;
            }

            byte[] sample = layout.HasSample
                ? ReadStreamSample(stream, layout.SampleOffset, layout.SampleSize)
                : [];

            // §3.3：需要 sample 却没有字节（加密流长度 0）→ 不提交。
            // 服务端拿不到任何密文就无法验算，提交只会换回一个 400
            if (layout.HasSample && sample.Length == 0)
            {
                return null;
            }

            return ProofMaterial.TryCreate(ProofFormat.SevenZip, layout.Header, sample);
        }

        // ---------------------------------------------------------------- RAR4

        private static ProofMaterial? ReadRar4(Stream stream, long signatureOffset)
        {
            if (!HasSignature(stream, signatureOffset, SignatureRar4))
            {
                return null;
            }

            long position = signatureOffset + SignatureRar4.Length;
            if (!TryReadHeader(stream, position, 7, out byte[] mainPrefix) || mainPrefix[2] != (byte)Rar4MainHeaderType)
            {
                return null;
            }

            ushort mainFlags = BinaryPrimitives.ReadUInt16LittleEndian(mainPrefix.AsSpan(3));
            int mainSize = BinaryPrimitives.ReadUInt16LittleEndian(mainPrefix.AsSpan(5));
            if (mainSize < 7 || mainSize > Rar4MaxHeaderSize)
            {
                return null;
            }

            byte[] mainHeader = ReadExactly(stream, position, mainSize);
            if (mainHeader.Length != mainSize)
            {
                return null;
            }

            position += mainSize;

            // 主头置 MHD_PASSWORD（WinRAR 的 -hp）：主头之后每个头都是「8 字节盐 ‖ align16(HeadSize) 密文」。
            // 提取时不知道 HeadSize（要密码才知道），所以取固定窗口，让服务端链式解密。
            if ((mainFlags & Rar4MainFlagPassword) != 0)
            {
                int window = (int)Math.Min(Rar4HeaderWindow, stream.Length - position);
                byte[] encryptedWindow = ReadExactly(stream, position, window);
                if (encryptedWindow.Length < 8 + 16)
                {
                    return null;
                }

                return ProofMaterial.TryCreate(ProofFormat.Rar4, Concat(stream, signatureOffset, SignatureRar4.Length, mainHeader, encryptedWindow), []);
            }

            long scanPosition = position;
            for (int guard = 0; guard < 16; guard++)
            {
                if (!TryReadHeader(stream, scanPosition, 7, out byte[] filePrefix)
                    || filePrefix[2] != (byte)Rar4FileHeaderType)
                {
                    return null;
                }

                ushort fileFlags = BinaryPrimitives.ReadUInt16LittleEndian(filePrefix.AsSpan(3));
                int fileSize = BinaryPrimitives.ReadUInt16LittleEndian(filePrefix.AsSpan(5));

                if (fileSize < 32 || fileSize > Rar4MaxHeaderSize)
                {
                    return null;
                }

                byte[] fileHeader = ReadExactly(stream, scanPosition, fileSize);
                if (fileHeader.Length != fileSize)
                {
                    return null;
                }

                long dataSize = BinaryPrimitives.ReadUInt32LittleEndian(fileHeader.AsSpan(7));
                bool encrypted = (fileFlags & Rar4FileFlagPassword) != 0;

                if (encrypted && (fileFlags & Rar4FileFlagSalt) != 0 && (fileFlags & Rar4FileFlagSplit) == 0)
                {
                    // 大小字段只有 32 位时（未置 LHD_LARGE）才是可信的；置了就走「不提交」
                    if ((fileFlags & Rar4FileFlagLarge) != 0)
                    {
                        return null;
                    }

                    long dataOffset = scanPosition + fileSize;
                    byte[] sample = ReadStreamSample(stream, dataOffset, dataSize);
                    if (sample.Length == 0)
                    {
                        // 空文件：RAR4 对零长度数据不产生密文，没有可验的字节（§3.3）
                        return null;
                    }

                    byte[] header = Concat(stream, signatureOffset, SignatureRar4.Length, mainHeader, fileHeader);
                    return ProofMaterial.TryCreate(ProofFormat.Rar4, header, sample);
                }

                if (!encrypted && (fileFlags & Rar4FileFlagLongBlock) == 0)
                {
                    // 没有数据区，直接下一块
                    scanPosition += fileSize;
                    continue;
                }

                scanPosition += fileSize + dataSize;
                if (scanPosition >= stream.Length)
                {
                    return null;
                }
            }

            return null;
        }

        // ---------------------------------------------------------------- RAR5

        private static ProofMaterial? ReadRar5(Stream stream, long signatureOffset)
        {
            if (!HasSignature(stream, signatureOffset, SignatureRar5))
            {
                return null;
            }

            long position = signatureOffset + SignatureRar5.Length;
            byte[]? mainHeader = null;

            for (int guard = 0; guard < 64; guard++)
            {
                long headerStart = position;
                if (!Rar5HeaderReader.TryReadHeader(stream, headerStart, out Rar5Header header))
                {
                    return null;
                }

                switch (header.Type)
                {
                    case Rar5HeaderReader.HeadCrypt:
                        {
                            // 主头明文只有 16 字节（含 CRC），所以第一个加密头块就是它：取 16 IV + 16 密文
                            byte[] ivAndCipher = ReadExactly(stream, headerStart + header.TotalSize, Rar5CryptIvSize * 2);
                            if (ivAndCipher.Length != Rar5CryptIvSize * 2)
                            {
                                return null;
                            }

                            byte[] hpHeader = Concat(
                                stream, signatureOffset, SignatureRar5.Length, header.Raw, ivAndCipher);
                            return ProofMaterial.TryCreate(ProofFormat.Rar5, hpHeader, []);
                        }

                    case Rar5HeaderReader.HeadMain:
                        mainHeader = header.Raw;
                        position = headerStart + header.TotalSize;
                        break;

                    case Rar5HeaderReader.HeadFile:
                        {
                            position = headerStart + header.TotalSize;
                            if (Rar5HeaderReader.TryFindCryptRecord(header.Extra, out _))
                            {
                                if (mainHeader is null)
                                {
                                    return null;
                                }

                                byte[] headerBytes = Concat(
                                    stream, signatureOffset, SignatureRar5.Length, mainHeader, header.Raw);
                                byte[] sample = header.HasDataSize
                                    ? ReadStreamSample(stream, position, header.DataSize)
                                    : [];

                                // §3.3：加密条目没有数据区（或大小未声明）就没有可验的密文
                                if (sample.Length == 0)
                                {
                                    return null;
                                }

                                return ProofMaterial.TryCreate(ProofFormat.Rar5, headerBytes, sample);
                            }

                            position += header.DataSize;
                            break;
                        }

                    case Rar5HeaderReader.HeadEnd:
                        return null;

                    default:
                        position = headerStart + header.TotalSize + header.DataSize;
                        break;
                }

                if (position >= stream.Length)
                {
                    return null;
                }
            }

            return null;
        }

        // ---------------------------------------------------------------- ZIP

        private static ProofMaterial? ReadZip(Stream stream, long signatureOffset)
        {
            // 走统一的条目读取器：它优先用中央目录，因此 data descriptor 与 ZIP64 条目也能定位。
            // 原先这里自己顺序扫本地头，遇到 bit 3 或 0xFFFFFFFF 占位就只能放弃提交——
            // 而这两类正是流式写入工具（浏览器下载、ZipArchive、Node.js 库）的默认行为
            List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset);
            if (entries.Count == 0)
            {
                return null;
            }

            foreach (ZipEntry entry in entries)
            {
                if (!entry.IsEncrypted)
                {
                    continue;
                }

                // header 只放本地头：两端都按「30 + 文件名 + extra」读，长度由结构决定
                if (entry.HeaderLength > ProofLimits.HeaderMaxBytes)
                {
                    return null;
                }

                byte[] header = ReadExactly(stream, entry.HeaderOffset, entry.HeaderLength);
                if (header.Length != entry.HeaderLength)
                {
                    return null;
                }

                ProofFormat format = entry.Aes is not null ? ProofFormat.ZipAes : ProofFormat.ZipCrypto;

                byte[] sample = ReadStreamSample(stream, entry.DataOffset, entry.PackedSize);

                // §3.3：加密条目没有密文就验不了密码（ZipCrypto 至少还有 12 字节加密头，
                // 所以正常情况下不会是空，这里只是把契约写死）
                if (sample.Length == 0)
                {
                    return null;
                }

                return ProofMaterial.TryCreate(format, header, sample);
            }

            return null;
        }

        /// <summary>
        /// 取一段流的样本：不超 1056 字节时整段照取；更长时取「前 1024 ‖ 末 32」（§3.2）。
        /// 长度不可知时取前 1056 字节——两端执行同一规则，id 仍稳定。
        /// </summary>
        private static byte[] ReadStreamSample(Stream stream, long offset, long length)
        {
            if (offset < 0 || length <= 0 || offset >= stream.Length)
            {
                return [];
            }

            length = Math.Min(length, stream.Length - offset);

            if (length <= ProofLimits.SampleSinglePieceMaxBytes)
            {
                return ReadExactly(stream, offset, (int)length);
            }

            byte[] sample = new byte[ProofLimits.SampleMaxBytes];
            byte[] prefix = ReadExactly(stream, offset, ProofLimits.SamplePrefixBytes);
            prefix.CopyTo(sample, 0);

            byte[] suffix = ReadExactly(stream, offset + length - ProofLimits.SampleSuffixBytes, ProofLimits.SampleSuffixBytes);
            suffix.CopyTo(sample, ProofLimits.SamplePrefixBytes);

            return sample;
        }

        private static byte[] Concat(Stream stream, long signatureOffset, int signatureLength, params byte[][] parts)
        {
            byte[] signature = ReadExactly(stream, signatureOffset, signatureLength);

            int total = signature.Length;
            foreach (byte[] part in parts)
            {
                total += part.Length;
            }

            byte[] result = new byte[total];
            int offset = 0;
            signature.CopyTo(result, offset);
            offset += signature.Length;

            foreach (byte[] part in parts)
            {
                part.CopyTo(result, offset);
                offset += part.Length;
            }

            return result;
        }

        private static bool HasSignature(Stream stream, long offset, byte[] signature)
        {
            byte[] actual = ReadExactly(stream, offset, signature.Length);
            return actual.Length == signature.Length && actual.AsSpan().SequenceEqual(signature);
        }

        private static bool TryReadHeader(Stream stream, long offset, int count, out byte[] bytes)
        {
            bytes = ReadExactly(stream, offset, count);
            return bytes.Length == count;
        }

        private static byte[] ReadExactly(Stream stream, long offset, int count) =>
            Rar5HeaderReader.ReadExactly(stream, offset, count);

        /// <summary>RAR5 的变长整数：与 <see cref="Rar5HeaderReader.TryReadVint"/> 同一实现（ZIP extra 也用同一套编码）</summary>
        private static bool TryReadVint(byte[] source, ref int cursor, out ulong value) =>
            Rar5HeaderReader.TryReadVint(source, ref cursor, out value);
    }
}
