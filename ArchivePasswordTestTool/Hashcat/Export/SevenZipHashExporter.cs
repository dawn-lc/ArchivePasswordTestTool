using System.Globalization;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// 7z → hashcat <c>$7z$</c>（<c>-m 11600</c>）。
    /// <para>
    /// 串格式（<c>7z2hashcat</c> 的 <c>extract_hash_from_archive</c>）：
    /// <c>$7z$&lt;类型&gt;$&lt;2^n&gt;$&lt;salt 长度&gt;$&lt;salt&gt;$&lt;iv 长度&gt;$&lt;iv&gt;$&lt;CRC32 十进制&gt;$&lt;密文长度&gt;$&lt;解密后长度&gt;$&lt;密文 hex&gt;[$&lt;CRC 覆盖长度&gt;$&lt;coder 属性&gt;]</c>。
    /// 类型为 <c>0</c>（不压缩）时后面那些字段不写。
    /// </para>
    /// <para>
    /// <b>这里就是「规范化」的落点。</b>整个归档通常不能直接交给 hashcat：
    /// 可能有多个 folder、可能有多个文件、文件名被加密（<c>-mhe</c>）。但只要存在<b>一个</b> folder
    /// 满足「链首是 AES + CRC 已定义 + 密文不太大」，就能把它抽出来单独导出——
    /// 一个 7z 归档只有一个密码，所以任何一条加密流的验证结果都是同一个密码的验证结果。
    /// </para>
    /// <para>
    /// 挑选顺序按「CRC 覆盖的明文长度」升序：哈希行长度与它成正比，选最小的既省内存也最短。
    /// 这与 <c>7z2hashcat</c> 的 <c>ANALYZE_ALL_STREAMS_TO_FIND_SHORTEST_DATA_BUF</c> 是同一思路。
    /// </para>
    /// </summary>
    internal static class SevenZipHashExporter
    {
        /// <summary>
        /// 允许写进 hash 行的密文上限。hashcat 的 hash 行上限是 16 MiB，而密文以 hex 写入（两倍膨胀），
        /// 所以实际可用密文是 8 MiB。超过就换一个更小的 folder；全都超就明确拒绝。
        /// </summary>
        private const int MaxCipherBytes = 8 * 1024 * 1024;

        /// <summary>AES-CBC 的块长度：密文必然是它的整数倍</summary>
        private const int AesBlockSize = SevenZipAesKeyDerivation.BlockSize;

        private static readonly byte[] AesMethodId = [0x06, 0xF1, 0x07, 0x01];

        public static HashcatExport TryExport(Stream stream, long signatureOffset)
        {
            SevenZipHashLayout? layout = SevenZipHeaderReader.TryReadHashLayout(stream, signatureOffset);
            if (layout is null)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "7z 头部解析失败（加密头无法展开、结构异常或分卷不连续）。");
            }

            if (layout.Folders.Count == 0)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.NoVerifiableStream,
                    "7z 头部未包含任何压缩流。");
            }

            SevenZipHashFolder? best = null;
            ulong bestCrcLength = ulong.MaxValue;
            bool sawAes = false;
            bool sawTooLarge = false;
            bool sawChainUnsupported = false;
            bool sawMissingChecksum = false;
            int tooLargeIndex = -1;

            for (int i = 0; i < layout.Folders.Count; i++)
            {
                SevenZipHashFolder folder = layout.Folders[i];

                if (!IsAesFirst(folder))
                {
                    continue;
                }

                sawAes = true;

                if (folder.Crc32 is null || folder.CrcDataLength == 0)
                {
                    sawMissingChecksum = true;
                    continue;
                }

                if (folder.PackedSize <= 0 || folder.PackedSize % AesBlockSize != 0)
                {
                    sawChainUnsupported = true;
                    continue;
                }

                if (!TryDescribeChain(folder, out _))
                {
                    sawChainUnsupported = true;
                    continue;
                }

                if (folder.PackedSize > MaxCipherBytes)
                {
                    sawTooLarge = true;
                    tooLargeIndex = i;
                    continue;
                }

                if (folder.CrcDataLength < bestCrcLength)
                {
                    bestCrcLength = folder.CrcDataLength;
                    best = folder;
                }
            }

            if (best is null)
            {
                if (sawTooLarge)
                {
                    return HashcatExport.Unsupported(
                        HashcatUnsupportedReason.PayloadTooLarge,
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"第 {tooLargeIndex} 个压缩流的密文超过 {MaxCipherBytes / 1024 / 1024} MiB 上限，其余压缩流都不可用。"));
                }

                if (sawMissingChecksum)
                {
                    return HashcatExport.Unsupported(
                        HashcatUnsupportedReason.MissingChecksum,
                        "加密压缩流没有定义 CRC32，无法只靠解密结果判定密码对错。");
                }

                if (sawChainUnsupported)
                {
                    return HashcatExport.Unsupported(
                        HashcatUnsupportedReason.CoderChainNotSupported,
                        "压缩流不是「AES + 单一压缩器」的直连链（多级压缩、BCJ2 等暂不支持）。");
                }

                return HashcatExport.Unsupported(
                    sawAes
                        ? HashcatUnsupportedReason.NoVerifiableStream
                        : HashcatUnsupportedReason.StructureUnreadable,
                    sawAes ? "没有可用的加密压缩流。" : "归档里找不到 AES 加密的压缩流（未加密？）。");
            }

            // 到这一步 best 一定可用：上面已经用同样的条件筛选过
            _ = TryDescribeChain(best, out ChainDescription chain);

            if (!SevenZipAesKeyDerivation.TryParseProperties(
                    best.Coders[0].Properties!, out int numCyclesPower, out byte[] salt, out byte[] iv))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "7zAES coder 属性解析失败。");
            }

            byte[] cipher = new byte[(int)best.PackedSize];
            stream.Position = best.PackedOffset;
            if (stream.ReadAtLeast(cipher, cipher.Length, throwOnEndOfStream: false) != cipher.Length)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "读取加密流失败（文件被截断？）。");
            }

            // AES coder 的解压尺寸就是密文去掉 padding 后的长度（CBC 补齐到 16 的倍数）
            ulong decryptedLength = best.CoderUnpackSizes.Length > 0 ? best.CoderUnpackSizes[0] : (ulong)best.PackedSize;
            if (decryptedLength > (ulong)best.PackedSize)
            {
                decryptedLength = (ulong)best.PackedSize;
            }

            var builder = new System.Text.StringBuilder((int)(best.PackedSize * 2) + 128);
            builder.Append("$7z$");
            builder.Append(chain.TypeIndicator.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(numCyclesPower.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(salt.Length.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(Convert.ToHexStringLower(salt));
            builder.Append('$').Append(iv.Length.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(Convert.ToHexStringLower(iv));
            builder.Append('$').Append(best.Crc32!.Value.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(best.PackedSize.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(decryptedLength.ToString(CultureInfo.InvariantCulture));
            builder.Append('$').Append(Convert.ToHexStringLower(cipher));

            if (chain.TypeIndicator != 0)
            {
                builder.Append('$').Append(best.CrcDataLength.ToString(CultureInfo.InvariantCulture));
                builder.Append('$').Append(chain.CoderAttributes);
            }

            var normalizations = new List<string>();

            if (layout.IsEncodedHeader)
            {
                normalizations.Add("归档加密了文件名（-mhe），导出的是加密头流本身：验证的是同一个密码。");
            }

            if (layout.Folders.Count > 1)
            {
                int index = layout.Folders.IndexOf(best);
                normalizations.Add(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"归档含 {layout.Folders.Count} 个压缩流，只导出第 {index + 1} 个（CRC 覆盖 {best.CrcDataLength} 字节）；其余流验证的是同一个密码。"));
            }

            return HashcatExport.Success(HashcatMode.SevenZip, builder.ToString(), normalizations);
        }

        /// <summary>
        /// 链首是否为 AES。<b>允许只有一个 coder</b>：归档头在 <c>-mhe</c> 下常常是「只加密、不压缩」，
        /// 此时 folder 的 coder 链就只有 AES 一个元素（对照 7z2hashcat 的输出类型为 0 / Copy）。
        /// 早先要求 <c>Length &gt;= 2</c> 会把这种最常见的情形直接漏掉。
        /// </summary>
        private static bool IsAesFirst(SevenZipHashFolder folder) =>
            folder.Coders.Length >= 1
            && folder.Coders[0].Method.AsSpan().SequenceEqual(AesMethodId)
            && folder.Coders[0].Properties is not null;

        /// <summary>
        /// 把 AES 之后的 coder 链翻译成 hashcat 的「类型指示 + coder 属性」。
        /// 只接受 0 个（不压缩）或 1 个压缩器：hashcat 的 <c>11600</c> 不支持级联多个压缩器，
        /// 也不支持 AES 之后再套预处理过滤器（BCJ/Delta），后者需要额外的预处理属性字段。
        /// </summary>
        private static bool TryDescribeChain(SevenZipHashFolder folder, out ChainDescription description)
        {
            description = default;

            int remaining = folder.Coders.Length - 1;
            if (remaining > 1)
            {
                return false;
            }

            if (remaining == 0)
            {
                // [AES] 单独一条：解密后就是明文
                description = new ChainDescription(0, string.Empty);
                return true;
            }

            SevenZipHeaderReader.CoderInfo coder = folder.Coders[1];
            int type = DescribeCompressor(coder.Method);
            if (type < 0)
            {
                return false;
            }

            description = new ChainDescription(
                type,
                coder.Properties is { Length: > 0 } properties ? Convert.ToHexStringLower(properties) : string.Empty);

            return true;
        }

        /// <summary>压缩器方法 ID → hashcat 的类型编号；<c>-1</c> 表示不是受支持的压缩器</summary>
        private static int DescribeCompressor(ReadOnlySpan<byte> method) => method switch
        {
            [0x00] => 0,                            // Copy
            [0x03, 0x01, 0x01] => 1,                // LZMA1
            [0x21] => 2,                            // LZMA2
            [0x03, 0x04, 0x01] => 3,                // PPMd
            [0x04, 0x02, 0x02] => 6,                // BZip2
            [0x04, 0x01, 0x08] => 7,                // Deflate
            _ => -1,
        };

        private readonly record struct ChainDescription(int TypeIndicator, string CoderAttributes);
    }
}
