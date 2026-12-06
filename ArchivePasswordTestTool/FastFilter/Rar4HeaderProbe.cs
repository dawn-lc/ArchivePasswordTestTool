using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// RAR4「头部加密」（WinRAR 的 <c>-hp</c>）压缩包的快速判错器。
    /// <para>
    /// 背景：<c>-hp</c> 时 7-Zip 连一个条目都看不到（<c>FileCount == 0</c>），因此每个候选密码都必须
    /// 派生密钥、解密全部头部、再解压整个数据才能靠文件尾 CRC 判错。1.2 GB 单文件下每候选要以秒计，
    /// 250 万字典根本跑不完。
    /// </para>
    /// <para>
    /// 但头部本身就有判据：RAR4 的每个加密头都是 <c>8 字节盐 + CBC 补零密文</c>，CBC 在每个头重启，
    /// 而解密后的头必须自洽——<c>HEAD_CRC</c> 等于 <c>CRC32(HEAD_TYPE..HEAD_SIZE 之后)</c>、
    /// <c>HEAD_TYPE</c> 取 <c>0x74/0x7A/0x7B</c> 之一。错误密码解出的是随机字节，
    /// 三条同时成立的概率约 <c>2⁻³¹</c>。因此只要派生密钥 + 解一个头块就能排除错误密码，
    /// 完全不需要碰数据区。
    /// </para>
    /// <para>
    /// 与 <see cref="Rar4StoreProbe"/> 的关系：两者共用同一套 RAR4 KDF 与头部字节规则
    /// （<see cref="Rar4HeaderReader"/>），区别只在判据——那边比「数据首块的文件格式签名」，
    /// 这边比「头部自校验」。判据来源不同，所以都不能省略。
    /// </para>
    /// </summary>
    internal sealed class Rar4HeaderProbe : IPasswordProbe
    {
        private const int BlockSize = Rar4HeaderReader.BlockSize;

        /// <summary>
        /// 头部密文的最长缓存：<c>HEAD_SIZE</c> 是 16 位字段，补零到 16 的倍数后最长 65536 字节，
        /// 因此取 64 KB 就覆盖了它的<b>全部合法取值</b>。
        /// <para>
        /// 这里必须覆盖全域而不能只给一个「常见的几千字节」：错误密码解出的 <c>HEAD_SIZE</c> 是随机 16 位值，
        /// 若缓存不够、又把「超出缓存」当成 <see cref="PasswordProbeResult.Unsupported"/> 处理，
        /// 那么 94% 以上的错误密码都会退回完整测密，快筛等于没开。
        /// 缓存覆盖全域后，「超出缓存」只可能是密码错，于是可以放心判 NoMatch。
        /// </para>
        /// </summary>
        private const int MaxHeaderBytes = 64 * 1024;

        /// <summary>最小头部长度：<c>HEAD_CRC(2) + TYPE(1) + FLAGS(2) + SIZE(2)</c></summary>
        private const int MinHeaderSize = 7;

        // 允许的头部类型：文件头 / 子块（注释、ACL、恢复记录等）/ 结束头。
        // 主头 0x73 永远不加密（否则读不到 MHD_PASSWORD），因此不在允许集里
        private const byte TypeFile = 0x74;
        private const byte TypeSub = 0x7A;
        private const byte TypeEnd = 0x7B;

        [ThreadStatic]
        private static Aes? _aes;

        [ThreadStatic]
        private static byte[]? _keyBuffer;

        [ThreadStatic]
        private static byte[]? _ivBuffer;

        [ThreadStatic]
        private static byte[]? _plainBuffer;

        [ThreadStatic]
        private static byte[]? _passwordBuffer;

        private readonly byte[] _salt;
        private readonly byte[] _cipher;

        private Rar4HeaderProbe(byte[] salt, byte[] cipher)
        {
            _salt = salt;
            _cipher = cipher;
        }

        /// <summary>判据是头部自校验，与归档内文件名无关（<c>-hp</c> 时文件名本身也加密了）</summary>
        public bool IsSignatureBased => false;

        public string ContentFormat => "RAR4";

        /// <summary>
        /// 尝试为当前归档建立快速判错器。不适用时返回 null，调用方应退回完整测密。
        /// </summary>
        /// <param name="archivePath">压缩包路径</param>
        /// <param name="info">已探测的归档信息（必须来自真实打开成功的归档）</param>
        public static Rar4HeaderProbe? TryCreate(string archivePath, ArchiveInfo info)
        {
            // 只处理 RAR4 的头部加密；RAR5 是完全另一套 KDF（由 7-Zip 的 PswCheck 快速判错）
            if (info.Type != SevenZipGuids.CLSID_CFormatRar)
            {
                return null;
            }

            if (!info.IsEncrypted || !info.IsHeaderEncryption)
            {
                return null;
            }

            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

            try
            {
                using var stream = File.OpenRead(archivePath);

                if (!Rar4HeaderReader.TryReadLayout(stream, signatureOffset, out Rar4ArchiveLayout layout))
                {
                    return null;
                }

                // 分卷时首个加密头的密文可能跨卷，单文件读取会拿到错误的字节——放弃优化
                if (!layout.IsHeaderEncrypted || layout.IsMultiVolume)
                {
                    return null;
                }

                // 只缓存整块：CBC 必须以 16 字节为单位解密
                int length = Math.Min(layout.HeaderCipherAvailable, MaxHeaderBytes) / BlockSize * BlockSize;
                if (length < BlockSize)
                {
                    return null;
                }

                byte[] cipher = new byte[length];
                stream.Position = layout.HeaderCipherOffset;
                stream.ReadExactly(cipher);

                return new Rar4HeaderProbe(layout.HeaderSalt, cipher);
            }
            catch (Exception)
            {
                // 读文件失败/越界：只是放弃优化，不影响正常测密
                return null;
            }
        }

        /// <summary>
        /// 快速判定：派生 RAR4 密钥 → 解首个头块 → 校验 <c>HEAD_SIZE</c> / <c>HEAD_TYPE</c> / <c>HEAD_CRC</c>。
        /// 不修改任何共享状态，可被多线程并发调用。
        /// </summary>
        public PasswordProbeResult Probe(string password)
        {
            // 密码超过 28 个字符时记录超过 64 字节，会触发 7-Zip 的 RAR 3.5 兼容分支，本实现不支持
            if (password.Length > Rar4KeyDerivation.MaxPasswordChars)
            {
                return PasswordProbeResult.Unsupported;
            }

            // 密码字节是 UTF-16LE（UNP_VER ≥ 29，7-Zip 逐 wchar 取低/高字节）。
            // 缓冲按线程复用：这是每候选都要执行的热路径，避免逐次分配
            byte[] passwordBuffer = _passwordBuffer ??= new byte[Rar4KeyDerivation.MaxPasswordChars * 2];
            int passwordByteCount = Encoding.Unicode.GetBytes(password, passwordBuffer);

            byte[] key = _keyBuffer ??= new byte[BlockSize];
            byte[] iv = _ivBuffer ??= new byte[BlockSize];
            byte[] plain = _plainBuffer ??= new byte[MaxHeaderBytes];

            Rar4KeyDerivation.DeriveKey(passwordBuffer.AsSpan(0, passwordByteCount), _salt, key, iv);

            Aes aes = _aes ??= CreateAes();
            aes.Key = key;

            // 第一块就够拿到 HEAD_TYPE 与 HEAD_SIZE（偏移 2 与 5）。
            // 先判这两项能挡掉 99% 以上的错误密码，连 CRC 都不必算
            _ = aes.DecryptCbc(_cipher.AsSpan(0, BlockSize), iv, plain.AsSpan(0, BlockSize), PaddingMode.None);

            int headSize = BinaryPrimitives.ReadUInt16LittleEndian(plain.AsSpan(5));
            if (headSize < MinHeaderSize)
            {
                return PasswordProbeResult.NoMatch;
            }

            byte type = plain[2];
            if (type is not (TypeFile or TypeSub or TypeEnd))
            {
                return PasswordProbeResult.NoMatch;
            }

            // 头部跨块时 HEAD_CRC 覆盖的字节还没全部解开。
            // 缓存已覆盖 HEAD_SIZE 的全域，所以走到这里说明这个「头长」超出了归档里实际可读的密文——
            // 正确密码不可能如此（归档必然自洽），只能是密码错。
            // 这里绝不能返回 Unsupported：那会让随机头长的错误密码批量退回完整测密
            int blocks = (headSize + BlockSize - 1) / BlockSize;
            if (blocks * BlockSize > _cipher.Length)
            {
                return PasswordProbeResult.NoMatch;
            }

            if (blocks > 1)
            {
                _ = aes.DecryptCbc(_cipher.AsSpan(0, blocks * BlockSize), iv, plain.AsSpan(0, blocks * BlockSize), PaddingMode.None);
            }

            // HEAD_CRC 是 CRC32 的低 16 位，覆盖 HEAD_TYPE 起到头部末尾的全部字节
            ushort stored = BinaryPrimitives.ReadUInt16LittleEndian(plain);
            ushort computed = (ushort)Crc32.Compute(plain.AsSpan(2, headSize - 2));

            return stored == computed ? PasswordProbeResult.Match : PasswordProbeResult.NoMatch;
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
