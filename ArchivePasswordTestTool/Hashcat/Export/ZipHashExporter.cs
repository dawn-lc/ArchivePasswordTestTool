using System.Globalization;
using System.Text;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// ZIP → hashcat 的两种模式：
    /// <list type="bullet">
    /// <item>传统 ZipCrypto：<c>-m 17210</c>（Store）与 <c>-m 17200</c>（Deflate），串前缀 <c>$pkzip2$</c></item>
    /// <item>WinZip AES：<c>-m 13600</c>，串前缀 <c>$zip2$</c></item>
    /// </list>
    /// <para>
    /// <b>这两种模式都要把整段加密数据写进 hash 行</b>——ZipCrypto 是流密码、WinZip AES 的认证码
    /// 覆盖整段密文，编译器无法只用一小块验证。hashcat 对 <c>$pkzip2$</c> 的上限是 320 KB 明文数据
    /// （<c>MAX_DATA</c>），对 <c>$zip2$</c> 约 8 MB，超过就必须换条目或明确拒绝。
    /// </para>
    /// <para>
    /// 明确不支持（不是「猜」）：
    /// <list type="number">
    /// <item><b>AE-1</b>：认证码是对<b>明文</b>算的，没有密码拿不到明文；只有 AE-2（对密文认证）可导出。</item>
    /// <item>压缩方法不是 Store / Deflate 的加密条目。</item>
    /// <item>条目密文超过 hashcat 的 <c>MAX_DATA</c>。</item>
    /// </list>
    /// </para>
    /// <para>
    /// <b>data descriptor 与 ZIP64 是支持的</b>：两者的困难都在「拿不到真实大小」，而
    /// <see cref="ZipCentralDirectory"/> 已经从中央目录解出了权威值。只有退回本地头顺序扫描
    /// （中央目录被裁掉）时它们才不可用，此时 <see cref="ZipEntry.SizesFromCentralDirectory"/> 为假。
    /// </para>
    /// </summary>
    internal static class ZipHashExporter
    {
        /// <summary>hashcat <c>module_17200/17210</c> 里 <c>MAX_DATA</c> = 320 KB，超过 <c>data_length</c> 会被直接拒收</summary>
        private const int MaxZipCryptoCipherBytes = 320 * 1024;

        /// <summary><c>$zip2$</c> 的 data 字段上限（hashcat：<c>0x200000 * 4 * 2 - 2</c> 个 hex 字符），这里按 8 MiB 密文保守取值</summary>
        private const int MaxAesCipherBytes = 8 * 1024 * 1024;

        /// <summary>ZipCrypto 的 12 字节加密头（前 11 字节随机、最后 1 字节是校验字节）</summary>
        private const int ZipCryptoHeaderLength = 12;

        private const int AesVerifyLength = 2;
        private const int AesAuthLength = 10;

        private const ushort MethodStored = 0;
        private const ushort MethodDeflate = 8;

        public static HashcatExport TryExport(Stream stream, long signatureOffset)
        {
            List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset);

            if (entries.Count == 0)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "ZIP 中央目录与本地文件头都没有可用的加密条目（结构异常，或本地头位于首个条目之前）。");
            }

            ZipEntry? bestAes = null;
            ZipEntry? bestCrypto = null;
            bool sawEntry = false;
            bool sawDescriptor = false;
            bool sawAe1 = false;
            bool sawTooLarge = false;
            bool sawUnsupportedMethod = false;
            bool sawZip64 = false;

            foreach (ZipEntry entry in entries)
            {
                if (!entry.IsEncrypted)
                {
                    continue;
                }

                sawEntry = true;

                // 数据边界是否可信：中央目录给出的 CRC、大小、DOS 时间都是权威值
                // （data descriptor 与 ZIP64 占位都已在 ZipCentralDirectory 解析完）。
                // 只有退回「本地头顺序扫描」时，那两种形态才真的拿不到边界——
                // 此时大小是 0 或 0xFFFFFFFF 占位，继续算下去会得到错位的密文。
                if (!entry.SizesFromCentralDirectory)
                {
                    if (entry.HasDataDescriptor)
                    {
                        sawDescriptor = true;
                        continue;
                    }

                    if (entry.PackedSize == uint.MaxValue || entry.UnpackedSize == uint.MaxValue)
                    {
                        sawZip64 = true;
                        continue;
                    }
                }

                if (entry.Aes is { } aes)
                {
                    // AE-1 的认证码覆盖明文，没有密码拿不到明文 → 无法导出
                    if (aes.VendorVersion != 2 || aes.SaltLength == 0)
                    {
                        sawAe1 = true;
                        continue;
                    }

                    long cipherLength = entry.PackedSize - aes.SaltLength - AesVerifyLength - AesAuthLength;
                    if (cipherLength <= 0)
                    {
                        continue;
                    }

                    if (cipherLength > MaxAesCipherBytes)
                    {
                        sawTooLarge = true;
                        continue;
                    }

                    if (bestAes is null || entry.PackedSize < bestAes.PackedSize)
                    {
                        bestAes = entry;
                    }

                    continue;
                }

                if (entry.Method is not (MethodStored or MethodDeflate))
                {
                    sawUnsupportedMethod = true;
                    continue;
                }

                if (entry.PackedSize <= ZipCryptoHeaderLength)
                {
                    continue;
                }

                if (entry.PackedSize > MaxZipCryptoCipherBytes)
                {
                    sawTooLarge = true;
                    continue;
                }

                if (bestCrypto is null || entry.PackedSize < bestCrypto.PackedSize)
                {
                    bestCrypto = entry;
                }
            }

            if (!sawEntry)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.NoVerifiableStream,
                    "ZIP 里没有加密条目（未加密？）。");
            }

            // WinZip AES 优先：它的数据上限更宽，且认证码覆盖密文，判定更可靠
            if (bestAes is not null)
            {
                return ExportAes(stream, bestAes);
            }

            if (bestCrypto is not null)
            {
                return ExportZipCrypto(stream, bestCrypto, entries.Count);
            }

            if (sawAe1)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.MissingChecksum,
                    "ZIP 使用的是 WinZip AES 的 AE-1 变体：认证码覆盖明文，没有密码无法取得，因此无法导出。");
            }

            if (sawTooLarge)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.PayloadTooLarge,
                    $"加密条目超过 hash 行能容纳的大小（ZipCrypto {MaxZipCryptoCipherBytes / 1024} KB / WinZip AES {MaxAesCipherBytes / 1024 / 1024} MB）。");
            }

            if (sawDescriptor)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "ZIP 使用 data descriptor，且中央目录不可用，无法确定加密数据边界。");
            }

            if (sawZip64)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "ZIP64 条目的大小字段在 extra 记录里，且中央目录不可用，无法确定加密数据边界。");
            }

            if (sawUnsupportedMethod)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.CoderChainNotSupported,
                    "ZIP 加密条目使用了 Store / Deflate 以外的压缩方法。");
            }

            return HashcatExport.Unsupported(
                HashcatUnsupportedReason.NoVerifiableStream,
                "没有可用于导出 hash 的加密条目。");
        }

        /// <summary>
        /// 传统 ZipCrypto：<c>$pkzip2$1*1*2*0*&lt;压缩后&gt;*&lt;原始&gt;*&lt;CRC&gt;*0*&lt;数据偏移&gt;*&lt;压缩方法&gt;*&lt;数据长&gt;*&lt;CRC 高 16 位&gt;*&lt;DOS 时间&gt;*&lt;密文 hex&gt;*$/pkzip2$</c>
        /// </summary>
        private static HashcatExport ExportZipCrypto(Stream stream, ZipEntry entry, int entryCount)
        {
            byte[] cipher = new byte[(int)entry.PackedSize];
            if (!ReadAt(stream, entry.DataOffset, cipher))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "读取 ZIP 加密数据失败（文件被截断？）。");
            }

            int compressionType = entry.Method == MethodDeflate ? MethodDeflate : MethodStored;

            var builder = new StringBuilder(cipher.Length * 2 + 160);
            _ = builder.Append("$pkzip2$1*1*2*0*");
            _ = builder.Append(entry.PackedSize.ToString("x", CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(entry.UnpackedSize.ToString("x", CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(entry.Crc32.ToString("x", CultureInfo.InvariantCulture));

            // offset / additional_offset 只是元数据（kernel 不读），后者按官方工具的约定放数据相对偏移
            _ = builder.Append("*0*").Append(entry.DataOffset.ToString("x", CultureInfo.InvariantCulture));

            _ = builder.Append('*').Append(compressionType.ToString(CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(entry.PackedSize.ToString("x", CultureInfo.InvariantCulture));

            // checksum_from_crc 是 CRC32 的高 16 位；checksum_from_timestamp 是 DOS 时间原值。
            // kernel 用「加密头最后一个字节」与这两者的高字节比对，任一匹配即继续
            _ = builder.Append('*').Append((entry.Crc32 >> 16).ToString("x4", CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(entry.DosTime.ToString("x4", CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(Convert.ToHexStringLower(cipher));
            _ = builder.Append("*$/pkzip2$");

            var normalizations = new List<string>();

            if (entryCount > 1)
            {
                normalizations.Add(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"ZIP 含 {entryCount} 个条目，只导出了其中一个加密条目；它们验证的是同一个密码。"));
            }

            return HashcatExport.Success(
                compressionType == MethodDeflate ? HashcatMode.ZipCrypto : HashcatMode.ZipStored,
                builder.ToString(),
                normalizations);
        }

        /// <summary>
        /// WinZip AES（AE-2）：<c>$zip2$*0*&lt;强度&gt;*0*&lt;salt hex&gt;*&lt;verify hex&gt;*&lt;密文长 hex&gt;*&lt;密文 hex&gt;*&lt;auth hex&gt;*$/zip2$</c>
        /// <para>
        /// 条目布局：salt(saltLen) + password verification(2) + 密文 + 认证码(10)。
        /// 认证码是 <c>HMAC-SHA1(authKey, 密文)[0..10]</c>，所以密文必须完整写进串里。
        /// </para>
        /// </summary>
        private static HashcatExport ExportAes(Stream stream, ZipEntry entry)
        {
            ZipAesInfo aes = entry.Aes!;
            int saltLength = aes.SaltLength;
            int cipherLength = (int)entry.PackedSize - saltLength - AesVerifyLength - AesAuthLength;

            byte[] raw = new byte[(int)entry.PackedSize];
            if (!ReadAt(stream, entry.DataOffset, raw))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "读取 ZIP 加密数据失败（文件被截断？）。");
            }

            ReadOnlySpan<byte> salt = raw.AsSpan(0, saltLength);
            ReadOnlySpan<byte> verify = raw.AsSpan(saltLength, AesVerifyLength);
            ReadOnlySpan<byte> cipher = raw.AsSpan(saltLength + AesVerifyLength, cipherLength);
            ReadOnlySpan<byte> auth = raw.AsSpan(raw.Length - AesAuthLength, AesAuthLength);

            var builder = new StringBuilder(cipherLength * 2 + 200);
            _ = builder.Append("$zip2$*0*");

            // mode 就是 AES 强度：1 = 128-bit（salt 8）、2 = 192-bit（salt 12）、3 = 256-bit（salt 16）
            _ = builder.Append(aes.Strength.ToString(CultureInfo.InvariantCulture));
            _ = builder.Append("*0*");
            _ = builder.Append(Convert.ToHexStringLower(salt));
            _ = builder.Append('*').Append(Convert.ToHexStringLower(verify));
            _ = builder.Append('*').Append(cipherLength.ToString("x", CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(Convert.ToHexStringLower(cipher));
            _ = builder.Append('*').Append(Convert.ToHexStringLower(auth));
            _ = builder.Append("*$/zip2$");

            return HashcatExport.Success(HashcatMode.WinZipAes, builder.ToString());
        }

        private static bool ReadAt(Stream stream, long offset, Span<byte> buffer)
        {
            stream.Position = offset;

            int read = 0;
            while (read < buffer.Length)
            {
                int chunk = stream.Read(buffer[read..]);
                if (chunk <= 0)
                {
                    return false;
                }

                read += chunk;
            }

            return true;
        }
    }
}
