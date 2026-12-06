using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// RAR4（WinRAR <c>-ma4</c>）→ hashcat 的三个模式：
    /// <list type="bullet">
    /// <item>头加密（<c>-hp</c>）：<c>-m 12500</c>（<c>RAR3-hp</c>），串前缀 <c>$RAR3$*0*</c></item>
    /// <item>仅数据加密 + 存储：<c>-m 23700</c>（<c>RAR3-p (Uncompressed)</c>），串前缀 <c>$RAR3$*1*</c></item>
    /// <item>仅数据加密 + 压缩：<c>-m 23800</c>（<c>RAR3-p (Compressed)</c>），串前缀 <c>$RAR3$*1*</c></item>
    /// </list>
    /// <para>
    /// <b>23700 与 23800 的串格式完全相同</b>，唯一的分界是 kernel 怎么判错：存储模式解出的明文可以直接算 CRC32，
    /// 压缩模式必须先解压（<c>check_inflate</c>），所以 hashcat 把它们分成两个模块、两个速度档。
    /// 按条目实际的 <c>METHOD</c> 字节选模块，猜错只是慢，不会错——但仍然要按实际值选，否则大文件会白等。
    /// </para>
    /// <para>
    /// 三个模式的字段布局（都用 <c>--example-hashes</c> 的官方样例核对过）：
    /// <c>$RAR3$*1*&lt;salt hex&gt;*&lt;CRC32&gt;*&lt;压缩后长&gt;*&lt;原始长&gt;*1*&lt;密文 hex&gt;*&lt;method hex&gt;</c>、
    /// <c>$RAR3$*0*&lt;salt hex&gt;*&lt;首个加密头的前 16 字节密文 hex&gt;</c>。
    /// </para>
    /// <para>
    /// 明确不支持（不是「猜」）：
    /// <list type="number">
    /// <item><c>UNP_VER &lt; 29</c>：密码按 ANSI 字节参与 KDF，而 hashcat 一律按 UTF-16LE 编码，导出必然对不上。</item>
    /// <item>没有 <c>LHD_SALT</c> 的 RAR 2.x 旧加密：KDF 输入不同，<c>23700/23800</c> 的盐字段容不下。</item>
    /// <item>分卷、<c>LHD_LARGE</c>（大小字段超出 32 位）、加密的目录项。</item>
    /// <item>压缩后长度不是 16 的倍数：RAR4 的 CBC 一定补零，出现这种值说明头部读取有偏差，不与猜测。</item>
    /// </list>
    /// </para>
    /// </summary>
    internal static class Rar4HashExporter
    {
        /// <summary>hashcat <c>rar3p.c</c> 的 <c>PACK_SIZE_MAX</c>，超过会被直接拒收</summary>
        private const uint MaxPackSize = 327680;

        /// <summary>hashcat <c>rar3p.c</c> 的 <c>UNPACK_SIZE_MAX</c></summary>
        private const uint MaxUnpackSize = 655360;

        /// <summary>头加密时 hashcat 只用首个加密头的第一块做判据</summary>
        private const int HeaderCipherLength = Rar4HeaderReader.BlockSize;

        public static HashcatExport TryExport(Stream stream, long signatureOffset)
        {
            if (!Rar4HeaderReader.TryReadLayout(stream, signatureOffset, out Rar4ArchiveLayout layout))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "RAR4 头部解析失败（结构异常或不是 RAR4 归档）。");
            }

            if (layout.IsHeaderEncrypted)
            {
                if (layout.IsMultiVolume)
                {
                    return HashcatExport.Unsupported(
                        HashcatUnsupportedReason.CoderChainNotSupported,
                        "RAR4 分卷头加密的结束头是 20 字节明文（补零后 32 字节密文），末尾布局与非分卷不同，暂不支持。");
                }

                return ExportHeaderEncrypted(stream);
            }

            var candidates = new List<Rar4FileEntry>();
            bool sawSplit = false;
            bool sawLarge = false;
            bool sawLegacyEncryption = false;
            bool sawLegacyUnpackVersion = false;
            bool sawMisaligned = false;
            bool sawTooLarge = false;
            bool sawUnsupportedMethod = false;

            foreach (Rar4FileEntry file in layout.Files)
            {
                if (!file.IsEncrypted)
                {
                    continue;
                }

                if (file.IsDirectory)
                {
                    continue;
                }

                if (file.IsSplit || layout.IsMultiVolume)
                {
                    sawSplit = true;
                    continue;
                }

                if (file.HasLargeSize)
                {
                    sawLarge = true;
                    continue;
                }

                // 没有盐的是 RAR 2.x 旧加密，KDF 输入不同
                if (file.Salt.Length != Rar4HeaderReader.SaltSize)
                {
                    sawLegacyEncryption = true;
                    continue;
                }

                if (file.UnpackVersion < Rar4HeaderReader.MinUnpackVersionForUtf16)
                {
                    sawLegacyUnpackVersion = true;
                    continue;
                }

                if (file.Method is < Rar4HeaderReader.MethodStored or > Rar4HeaderReader.MethodBest)
                {
                    sawUnsupportedMethod = true;
                    continue;
                }

                if (file.PackSize == 0 || file.PackSize % Rar4HeaderReader.BlockSize != 0)
                {
                    sawMisaligned = true;
                    continue;
                }

                if (file.PackSize > MaxPackSize || file.UnpackSize > MaxUnpackSize)
                {
                    sawTooLarge = true;
                    continue;
                }

                candidates.Add(file);
            }

            if (candidates.Count == 0)
            {
                return ExplainFailure(
                    layout,
                    sawSplit,
                    sawLarge,
                    sawLegacyEncryption,
                    sawLegacyUnpackVersion,
                    sawMisaligned,
                    sawTooLarge,
                    sawUnsupportedMethod);
            }

            // 挑最小的加密条目：hash 行要内嵌全部密文，越小越省内存与 disk
            Rar4FileEntry entry = candidates[0];
            foreach (Rar4FileEntry candidate in candidates)
            {
                if (candidate.PackSize < entry.PackSize)
                {
                    entry = candidate;
                }
            }

            byte[] cipher = new byte[entry.PackSize];
            if (!ReadAt(stream, entry.DataOffset, cipher))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "读取 RAR4 加密数据失败（文件被截断？）。");
            }

            string hashLine = BuildDataHashLine(entry, cipher);

            HashcatMode mode = entry.Method == Rar4HeaderReader.MethodStored
                ? HashcatMode.Rar4Stored
                : HashcatMode.Rar4Compressed;

            var normalizations = new List<string>();

            if (candidates.Count > 1)
            {
                normalizations.Add(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"RAR4 含 {candidates.Count} 个可导出的加密条目，只导出了其中最小的一个；它们验证的是同一个密码。"));
            }

            return HashcatExport.Success(mode, hashLine, normalizations);
        }

        /// <summary>
        /// 头加密：<c>$RAR3$*0*&lt;salt hex&gt;*&lt;结束头的首块密文 hex&gt;</c>
        /// <para>
        /// <b>必须用结束头，不能用文件头。</b>hashcat 的 <c>-m 12500</c> 把「解密后的 16 字节」写死成
        /// <c>c4 3d 7b 00 40 07 00 …</c>——那是结束头的明文（<c>HEAD_TYPE = 0x7B</c>、<c>HEAD_SIZE = 7</c>），
        /// 而结束头的内容对所有归档都一样，只有它能提供固定判据。文件头里是文件名、大小、CRC，
        /// 每个归档都不同，导出出去永远匹配不上，而且 hashcat 不会报任何错。
        /// </para>
        /// <para>
        /// 结束头是头部链的最后一块，密文长度 = <c>align16(7) = 16</c> 字节，所以它在文件末尾占 24 字节
        /// （<c>8 字节盐 + 16 字节密文</c>）。分卷归档的结束头是 20 字节明文 → 32 字节密文，
        /// 末尾布局不同，这里明确拒绝而不靠猜。
        /// </para>
        /// </summary>
        private static HashcatExport ExportHeaderEncrypted(Stream stream)
        {
            long blockStart = stream.Length - (Rar4HeaderReader.SaltSize + HeaderCipherLength);
            long minimumStart = Rar4HeaderReader.SignatureSize + Rar4HeaderReader.MainHeaderBaseSize;
            if (blockStart < minimumStart)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "RAR4 头加密归档过短，找不到结束头。");
            }

            byte[] block = new byte[Rar4HeaderReader.SaltSize + HeaderCipherLength];
            if (!ReadAt(stream, blockStart, block))
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "读取 RAR4 结束头失败（文件被截断？）。");
            }

            string hashLine = string.Concat(
                "$RAR3$*0*",
                Convert.ToHexStringLower(block.AsSpan(0, Rar4HeaderReader.SaltSize)),
                "*",
                Convert.ToHexStringLower(block.AsSpan(Rar4HeaderReader.SaltSize)));

            return HashcatExport.Success(HashcatMode.Rar4Header, hashLine);
        }

        /// <summary>
        /// 仅数据加密：<c>$RAR3$*1*&lt;salt&gt;*&lt;CRC32&gt;*&lt;压缩后长&gt;*&lt;原始长&gt;*1*&lt;密文 hex&gt;*&lt;method&gt;</c>
        /// <para>
        /// CRC 与 method 两个字段都写成<b>小端字节序</b>的十六进制：hashcat 把这段 hex 直接
        /// <c>hex_decode</c> 进 <c>u32</c> / <c>u8</c> 字段再按机器字节序解释，写成大端会得到字节反转的值，
        /// 表现为「字典里明明有密码却报 exhausted」——不报任何错。
        /// </para>
        /// <para>
        /// <c>pack_size</c> 与 <c>unpack_size</c> 是十进制，其余全是十六进制。23700 与 23800 共用这个函数：
        /// 两个模块的串格式完全同构，只差 <c>method</c> 字节与 kernel 是否解压。
        /// </para>
        /// </summary>
        internal static string BuildDataHashLine(Rar4FileEntry entry, byte[] cipher)
        {
            Span<byte> crcBytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(crcBytes, entry.Crc32);

            var builder = new StringBuilder(cipher.Length * 2 + 160);
            _ = builder.Append("$RAR3$*1*");
            _ = builder.Append(Convert.ToHexStringLower(entry.Salt));
            _ = builder.Append('*').Append(Convert.ToHexStringLower(crcBytes));
            _ = builder.Append('*').Append(entry.PackSize.ToString(CultureInfo.InvariantCulture));
            _ = builder.Append('*').Append(entry.UnpackSize.ToString(CultureInfo.InvariantCulture));
            _ = builder.Append("*1*");
            _ = builder.Append(Convert.ToHexStringLower(cipher));
            _ = builder.Append('*').Append(entry.Method.ToString("x2", CultureInfo.InvariantCulture));

            return builder.ToString();
        }

        private static HashcatExport ExplainFailure(
            Rar4ArchiveLayout layout,
            bool sawSplit,
            bool sawLarge,
            bool sawLegacyEncryption,
            bool sawLegacyUnpackVersion,
            bool sawMisaligned,
            bool sawTooLarge,
            bool sawUnsupportedMethod)
        {
            if (sawSplit)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.CoderChainNotSupported,
                    "RAR4 使用了分卷：单个 hash 只能描述一个完整条目的密文。");
            }

            if (sawLarge)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.PayloadTooLarge,
                    "RAR4 条目的原始大小超过 4 GB（LHD_LARGE），大小字段在头部之外，暂不解析。");
            }

            if (sawLegacyUnpackVersion)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.CoderChainNotSupported,
                    $"RAR4 条目的 UNP_VER 低于 {Rar4HeaderReader.MinUnpackVersionForUtf16}：密码按 ANSI 字节参与派生，与 hashcat 的 UTF-16LE 约定不符。");
            }

            if (sawLegacyEncryption)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.MissingChecksum,
                    "RAR4 条目使用 RAR 2.x 旧加密（没有 LHD_SALT），派生方式与 hashcat 的模式不兼容。");
            }

            if (sawTooLarge)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.PayloadTooLarge,
                    $"RAR4 加密条目超过 hash 行能容纳的大小（压缩后 {MaxPackSize} 字节 / 原始 {MaxUnpackSize} 字节）。");
            }

            if (sawMisaligned)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "RAR4 条目的压缩后长度不是 16 的倍数（CBC 一定补零），头部读取可能有偏差。");
            }

            if (sawUnsupportedMethod)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.CoderChainNotSupported,
                    "RAR4 加密条目使用了 0x30–0x35 以外的压缩方法。");
            }

            if (layout.Files.Count == 0)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.NoVerifiableStream,
                    "RAR4 头部里没有文件条目（未加密？）。");
            }

            return HashcatExport.Unsupported(
                HashcatUnsupportedReason.NoVerifiableStream,
                "RAR4 里没有可用于导出 hash 的加密条目。");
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
