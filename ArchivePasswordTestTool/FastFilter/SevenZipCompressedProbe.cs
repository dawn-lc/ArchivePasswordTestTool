using System.Security.Cryptography;
using System.Text;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 7z「压缩编码 + 仅数据加密」压缩包的快速判错器，覆盖 <b>LZMA1 / LZMA2 / BZip2</b> 三种内容编码。
    /// <para>
    /// 与 <see cref="SevenZipStoreProbe"/> 的分工：那边处理 Copy（不压缩）编码，判据是文件格式签名；
    /// 这边处理压缩编码，判据是<b>压缩流自身的语法</b>——不需要文件有任何魔数，
    /// 因此 <c>.txt</c>／<c>.log</c> 这类条目也能快筛。
    /// </para>
    /// <para>
    /// 三档的判据强度（全部实测，见 <c>LzmaStructuralGateTests</c> / <c>Lzma2StructuralGateTests</c>）：
    /// <list type="bullet">
    /// <item><b>LZMA1</b>：解密首块后用 LZMA1 语法校验（range decoder 的距离/状态约束）。
    /// 随机数据在 4 KiB 输出口径下 <b>0/200000</b> 通过，远强于 deflate 的 6 位。</item>
    /// <item><b>LZMA2</b>：先解析首块头，再校验块内 LZMA1。前提是首块声明「重置状态 + 新属性」——
    /// 7-Zip 总是如此，否则块内解码器不能从全新状态开始（这种归档直接不启用，而不是放行）。</item>
    /// <item><b>BZip2</b>：首 10 字节是 <c>BZh&lt;1-9&gt;</c> + 块魔数，约 75 位固定值。</item>
    /// </list>
    /// </para>
    /// <para>
    /// 适用条件：7z、加密但未加密文件名、单文件、明文头、编码链恰为 [AES, 压缩器]、
    /// 单打包流、打包长度按 16 对齐。任一不满足即返回 null（退回完整测密）。
    /// </para>
    /// </summary>
    internal sealed class SevenZipCompressedProbe : IPasswordProbe
    {
        private const int BlockSize = SevenZipAesKeyDerivation.BlockSize;

        /// <summary>密码超过这个字符数时长度开销已可忽略，直接拒绝以免 KDF 记录过大</summary>
        private const int MaxPasswordChars = 1024;

        /// <summary>
        /// 解密多少字节的打包流。取 4 KiB（256 个 AES 块）：LZMA1 的判据在「解到 4 KiB 输出」
        /// 口径下才达到 0/200000，密文少于这个量会给不出足够约束
        /// </summary>
        private const int MaxCipherBytes = 4096;

        /// <summary>LZMA1 校验时尝试解出的输出字节数</summary>
        private const int ValidateOutputBytes = 4096;

        /// <summary>方法 ID：LZMA1 = <c>03 01 01</c></summary>
        private static readonly byte[] Lzma1MethodId = [0x03, 0x01, 0x01];

        /// <summary>方法 ID：LZMA2 = <c>21</c></summary>
        private static readonly byte[] Lzma2MethodId = [0x21];

        /// <summary>方法 ID：BZip2 = <c>04 02 02</c></summary>
        private static readonly byte[] BZip2MethodId = [0x04, 0x02, 0x02];

        /// <summary>BZip2 块头：<c>BZh&lt;1-9&gt;</c> + 块魔数 <c>0x314159265359</c></summary>
        private static readonly byte[] BZip2BlockMagic = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];

        [ThreadStatic]
        private static Aes? _aes;

        [ThreadStatic]
        private static byte[]? _keyBuffer;

        [ThreadStatic]
        private static byte[]? _plainBuffer;

        [ThreadStatic]
        private static byte[]? _passwordBuffer;

        private readonly ContentKind _kind;
        private readonly int _numCyclesPower;
        private readonly byte[] _salt;
        private readonly byte[] _iv;
        private readonly byte[] _cipher;
        private readonly byte[] _lzma1Properties;

        private SevenZipCompressedProbe(
            ContentKind kind,
            int numCyclesPower,
            byte[] salt,
            byte[] iv,
            byte[] cipher,
            byte[] lzma1Properties)
        {
            _kind = kind;
            _numCyclesPower = numCyclesPower;
            _salt = salt;
            _iv = iv;
            _cipher = cipher;
            _lzma1Properties = lzma1Properties;
        }

        /// <summary>内容编码类型</summary>
        private enum ContentKind
        {
            Lzma1,
            Lzma2,
            BZip2,
        }

        /// <summary>展示用：判据是压缩流语法，与归档内文件名无关</summary>
        public string ContentFormat => _kind switch
        {
            ContentKind.Lzma1 => "LZMA",
            ContentKind.Lzma2 => "LZMA2",
            _ => "BZip2",
        };

        /// <summary>压缩流语法与文件名无关，所以界面不该告警「扩展名不符会漏」</summary>
        public bool IsSignatureBased => false;

        /// <summary>
        /// 尝试为当前归档建立快速判错器。不适用时返回 null，调用方应退回完整测密。
        /// </summary>
        public static SevenZipCompressedProbe? TryCreate(string archivePath, ArchiveInfo info)
        {
            if (info.Type != SevenZipGuids.CLSID_CFormat7z)
            {
                return null;
            }

            if (!info.IsEncrypted || info.IsHeaderEncryption)
            {
                return null;
            }

            // 多文件时首个文件的编码不代表后续文件；存在未加密条目时也不适用
            if (info.FileCount != 1 || info.SupportsQuickTest)
            {
                return null;
            }

            if (!SevenZipAesKeyDerivation.IsAvailable)
            {
                return null;
            }

            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

            SevenZipStoreLayout? layout = SevenZipHeaderReader.TryRead(archivePath, signatureOffset);
            if (layout is null)
            {
                return null;
            }

            ContentKind kind;
            byte[] lzma1Properties = [];

            if (layout.ContentMethod.AsSpan().SequenceEqual(Lzma1MethodId))
            {
                // LZMA1 的属性是 5 字节（lc/lp/pb + 字典大小），没有它就无法解析流
                if (layout.ContentProperties is not { Length: >= 5 } properties)
                {
                    return null;
                }

                kind = ContentKind.Lzma1;
                lzma1Properties = properties;
            }
            else if (layout.ContentMethod.AsSpan().SequenceEqual(Lzma2MethodId))
            {
                kind = ContentKind.Lzma2;
            }
            else if (layout.ContentMethod.AsSpan().SequenceEqual(BZip2MethodId))
            {
                kind = ContentKind.BZip2;
            }
            else
            {
                // Copy 由 SevenZipStoreProbe 负责，其余（PPMd / Deflate64 / BCJ2…）暂无判据
                return null;
            }

            if (!SevenZipAesKeyDerivation.TryParseProperties(
                    layout.AesProperties, out int numCyclesPower, out byte[] salt, out byte[] iv))
            {
                return null;
            }

            try
            {
                using var stream = new FileStream(
                    archivePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096);

                // 打包流可能比窗口短；按实际可读长度取，并按 16 字节对齐（CBC 必须以块为单位解密）
                int length = (int)Math.Min(layout.PackedSize, MaxCipherBytes) / BlockSize * BlockSize;
                if (length < BlockSize)
                {
                    return null;
                }

                byte[] cipher = new byte[length];
                stream.Position = layout.PackedOffset;
                if (stream.ReadAtLeast(cipher, length, throwOnEndOfStream: false) != length)
                {
                    return null;
                }

                return new SevenZipCompressedProbe(kind, numCyclesPower, salt, iv, cipher, lzma1Properties);
            }
            catch (Exception)
            {
                // 读文件失败/越界：只是放弃优化，不影响正常测密
                return null;
            }
        }

        /// <summary>
        /// 快速判定：派生 7zAES 密钥 → 解密打包流首段 → 按编码类型做语法校验。
        /// 不修改任何共享状态，可被多线程并发调用。
        /// </summary>
        public PasswordProbeResult Probe(string password)
        {
            if (password.Length > MaxPasswordChars)
            {
                return PasswordProbeResult.Unsupported;
            }

            ReadOnlySpan<byte> plain = Decrypt(password);
            if (plain.IsEmpty)
            {
                return PasswordProbeResult.Unsupported;
            }

            return ValidateContent(plain);
        }

        /// <summary>解密打包流首段。返回的 Span 指向线程缓存，必须立即用完</summary>
        private ReadOnlySpan<byte> Decrypt(string password)
        {
            byte[] passwordBuffer = _passwordBuffer ??= new byte[MaxPasswordChars * 2];
            int passwordByteCount = Encoding.Unicode.GetBytes(password, passwordBuffer);

            byte[] key = _keyBuffer ??= new byte[SevenZipAesKeyDerivation.KeySize];
            byte[] plain = _plainBuffer ??= new byte[MaxCipherBytes];

            SevenZipAesKeyDerivation.DeriveKey(
                _salt, passwordBuffer.AsSpan(0, passwordByteCount), _numCyclesPower, key);

            Aes aes = _aes ??= CreateAes();
            aes.Key = key;

            Span<byte> output = plain.AsSpan(0, _cipher.Length);
            _ = aes.DecryptCbc(_cipher, _iv, output, PaddingMode.None);
            return output;
        }

        /// <summary>按内容编码类型判断解密结果是否自洽</summary>
        private PasswordProbeResult ValidateContent(ReadOnlySpan<byte> plain) => _kind switch
        {
            ContentKind.Lzma1 => LzmaDecoder.TryValidatePrefix(_lzma1Properties, plain, ValidateOutputBytes)
                ? PasswordProbeResult.Match
                : PasswordProbeResult.NoMatch,
            ContentKind.Lzma2 => ValidateLzma2(plain),
            _ => IsPlausibleBZip2(plain) ? PasswordProbeResult.Match : PasswordProbeResult.NoMatch,
        };

        /// <summary>
        /// 按 LZMA2 语法判断解密结果。抽成 static 供测试直接度量，避免测试里再写一份判据。
        /// </summary>
        internal static PasswordProbeResult ValidateLzma2(ReadOnlySpan<byte> plain)
        {
            if (!Lzma2HeaderReader.TryReadFirstBlock(plain, out Lzma2FirstBlock block, out bool insufficient))
            {
                // 数据不足以读出块头 → 不能判错
                return insufficient ? PasswordProbeResult.Match : PasswordProbeResult.NoMatch;
            }

            if (!block.IsCompressed)
            {
                // 首个块就是未压缩块（control 0x01/0x02）：内容不可压缩时真实归档确实长这样，
                // 但没有压缩语法可校验 → 退回完整测密
                return PasswordProbeResult.Unsupported;
            }

            if (!block.HasProperties)
            {
                // 流的首块必须带新属性（resetMode ≥ 2）才能从全新状态独立解码；
                // resetMode 0/1 依赖「此前已建立的字典/状态」，在流起点不可能出现，
                // 7-Zip 的解码器同样直接报错 → 可以确定判错
                return PasswordProbeResult.NoMatch;
            }

            if (block.PayloadOffset >= plain.Length)
            {
                // 只有块头、负载一个字节都没拿到：不能判错
                return PasswordProbeResult.Match;
            }

            return LzmaDecoder.TryValidatePrefix(
                block.Properties, plain[block.PayloadOffset..], ValidateOutputBytes)
                ? PasswordProbeResult.Match
                : PasswordProbeResult.NoMatch;
        }

        private static bool IsPlausibleBZip2(ReadOnlySpan<byte> plain)
        {
            // BZh<1-9>：4 字节固定 + 1 位范围
            if (plain.Length < 10 || plain[0] != (byte)'B' || plain[1] != (byte)'Z' || plain[2] != (byte)'h')
            {
                return false;
            }

            if (plain[3] < (byte)'1' || plain[3] > (byte)'9')
            {
                return false;
            }

            return plain.Slice(4, 6).SequenceEqual(BZip2BlockMagic);
        }

        private static Aes CreateAes()
        {
            Aes aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            return aes;
        }
    }
}
