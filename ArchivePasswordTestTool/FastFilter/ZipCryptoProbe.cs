using System.IO.Compression;
using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 传统 Zip 加密（ZipCrypto / PKZIP 2.0）的快速判错器，覆盖 <b>store 与 deflate 两档</b>。
    /// <para>
    /// 背景：ZipCrypto 的 12 字节加密头只校验 **1 个字节**（CRC 高字节，或 flag bit 3 设置时的时间高字节），
    /// 误判率 1/256。每个假阳性都要 7-Zip 完整解压一次，200 MB 单文件下吞吐被拖到约 1100 个/秒。
    /// </para>
    /// <para>
    /// 两档的附加判据不同，但都指向同一件事——正确密码解出的数据必须<b>在结构上自洽</b>：
    /// <list type="bullet">
    /// <item><b>store</b>：加密头之后就是明文，解 16 字节比对文件格式签名（2⁻³² 级）。</item>
    /// <item><b>deflate</b>：加密头之后是 deflate 流。错误密码解出的是随机字节，
    /// 作为 deflate 流几乎立即非法（块类型、Huffman 表、码长分配都过不去）；正确密码的流必然合法。
    /// 所以判据是「能不能解出至少一个字节」——它<b>不需要</b>知道文件内容是什么，
    /// 因此对 <c>.txt</c>／<c>.csv</c> 这类没有魔数的纯文本同样有效。</item>
    /// </list>
    /// </para>
    /// <para>
    /// 适用条件：zip、加密、非 AES（method != 99）、条目置了加密标志、未使用 data descriptor
    /// （本地头里的大小与 CRC 可靠）、store 档还要求扩展名有签名。
    /// </para>
    /// </summary>
    internal sealed class ZipCryptoProbe : IPasswordProbe
    {
        /// <summary>12 字节加密头 + 16 字节明文首块</summary>
        private const int StoreProbeSize = ZipCryptoCipher.HeaderLength + 16;

        /// <summary>
        /// deflate 档解出的密文上限。取 1 KiB：足够让首块 Huffman 表与若干符号解码完成，
        /// 又不至于让每个候选都处理一大段数据（错误密码通常在头几个字节就出局）。
        /// </summary>
        private const int MaxDeflateCipherBytes = 1024;

        /// <summary>每次从输入流最多交付的字节数：约束 inflate 的输入粒度，见 <see cref="InflateIsStructurallySound"/></summary>
        private const int InputChunkSize = 64;

        private readonly byte[] _cipher;
        private readonly byte _checkByte;
        private readonly ContentSignature? _signature;
        private readonly bool _isDeflate;

        private ZipCryptoProbe(byte[] cipher, byte checkByte, ContentSignature? signature, bool isDeflate)
        {
            _cipher = cipher;
            _checkByte = checkByte;
            _signature = signature;
            _isDeflate = isDeflate;
        }

        /// <summary>判据是压缩流结构或文件签名时，展示给用户的预期内容类型</summary>
        public string ContentFormat => _signature?.Format ?? "Deflate";

        /// <summary>
        /// deflate 档的主判据是「deflate 流是否自洽」，与扩展名无关；
        /// store 档依赖扩展名推断的文件格式签名，扩展名撒谎时会漏，界面文案必须据此切换。
        /// </summary>
        public bool IsSignatureBased => !_isDeflate;

        /// <summary>
        /// 扫描本地文件头，找第一个可用于判错的加密条目。不适用时返回 null（退回完整测密）。
        /// <para>
        /// <b>优先选 deflate 条目</b>：它的判据（流结构）不依赖文件名，比 store 的签名判据更稳。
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

                ZipEntry? bestDeflate = null;
                ZipEntry? bestStore = null;

                foreach (ZipEntry entry in entries)
                {
                    if (!entry.IsEncrypted || entry.Aes is not null)
                    {
                        continue;
                    }

                    // 条目边界必须可知：有中央目录时 data descriptor / ZIP64 也给了真实大小，
                    // 只有两边都拿不到真值（PackedSize 无效）才跳过
                    if (entry.PackedSize <= ZipCryptoCipher.HeaderLength)
                    {
                        continue;
                    }

                    if (entry.ActualMethod == MethodDeflate)
                    {
                        if (bestDeflate is null || entry.PackedSize < bestDeflate.PackedSize)
                        {
                            bestDeflate = entry;
                        }
                    }
                    else if (entry.ActualMethod == MethodStored)
                    {
                        if (bestStore is null || entry.PackedSize < bestStore.PackedSize)
                        {
                            bestStore = entry;
                        }
                    }
                }

                ZipEntry? target = bestDeflate ?? bestStore;
                if (target is null)
                {
                    return null;
                }

                bool isDeflate = target == bestDeflate;

                // 扩展名未知时签名不可用：store 档没有别的判据，直接放弃；
                // deflate 档仍可只靠流结构判错，照常启用
                ContentSignature? signature = ContentSignature.ForFileName(target.Name);
                if (signature is null && !isDeflate)
                {
                    return null;
                }

                int payloadBytes = isDeflate
                    ? (int)Math.Min(target.PackedSize - ZipCryptoCipher.HeaderLength, MaxDeflateCipherBytes)
                    : (int)Math.Min(target.PackedSize - ZipCryptoCipher.HeaderLength, StoreProbeSize - ZipCryptoCipher.HeaderLength);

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

                return new ZipCryptoProbe(cipher, checkByte, signature, isDeflate);
            }
            catch (Exception)
            {
                // 读文件失败/结构异常：只是放弃优化，不影响正常测密
                return null;
            }
        }

        /// <summary>
        /// 快速判定：初始化 ZipCrypto 密钥流 → 解加密头 → 校验字节 → 按档位做附加判据。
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

            ReadOnlySpan<byte> payload = plain.AsSpan(ZipCryptoCipher.HeaderLength);

            // 扩展名推断的签名优先（成本为零，且能立刻确认）
            if (_signature is not null && _signature.MatchesFileOrAnyKnownContainer(payload))
            {
                return PasswordProbeResult.Match;
            }

            // store 档到此为止：没有别的判据了
            if (!_isDeflate)
            {
                return PasswordProbeResult.NoMatch;
            }

            // deflate 档：正确密码解出的明文必然构成合法 deflate 流，错误密码几乎必然不合法。
            // 这是本档唯一不依赖文件内容的判据，对纯文本条目同样有效
            byte[] payloadBytes = payload.ToArray();
            return InflateIsStructurallySound(payloadBytes)
                ? PasswordProbeResult.Match
                : PasswordProbeResult.NoMatch;
        }

        private const ushort MethodStored = 0;
        private const ushort MethodDeflate = 8;

        /// <summary>
        /// 判断一段字节能否作为 deflate 流的开头被解码。
        /// <para>
        /// <b>为什么必须限制输入粒度</b>：<see cref="DeflateStream"/> 在一次 <c>Read</c> 里会把底层流读到满足需求为止。
        /// 如果一次性把 1 KiB 交给它、而这段密文其实是<b>被截断的</b>正确流，它会在内部抛异常，
        /// 已经解出的部分不会交给我们——正确密码就被误判成错误。把单次交付量压到 64 字节后，
        /// 只要流能产出哪怕一个字节就会先返回，我们立刻判定为合法并停止。
        /// </para>
        /// <para>
        /// 反过来，错误密码的随机字节在块类型、Huffman 表或码长分配上几乎必然非法，抛异常且一个字节都没产出。
        /// 实测强度见 <c>ZipCryptoInflateGateTests</c>。
        /// </para>
        /// </summary>
        internal static bool InflateIsStructurallySound(byte[] data)
        {
            if (data.Length == 0)
            {
                return false;
            }

            try
            {
                using var input = new BoundedReadStream(data, InputChunkSize);
                using var inflate = new DeflateStream(input, CompressionMode.Decompress);

                Span<byte> buffer = stackalloc byte[64];
                for (int round = 0; round < 16; round++)
                {
                    int read = inflate.Read(buffer);
                    if (read > 0)
                    {
                        return true;
                    }

                    // 返回 0 表示流正常结束（合法的空流 / 恰好停在块边界），
                    // 也可能是输入耗尽——两种都不是「非法」，保守判合法交给 7-Zip 确认
                    if (input.IsExhausted)
                    {
                        return true;
                    }
                }

                // 反复返回 0 但输入仍有剩余：无法判断，保守判合法
                return true;
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (IOException)
            {
                // 底层读取异常与密码无关，不要因此丢弃候选
                return true;
            }
        }

        /// <summary>读满缓冲；遇到流末尾（不足长度）返回 false</summary>
        private static bool ReadExactly(Stream stream, byte[] buffer) =>
            stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) == buffer.Length;

        /// <summary>
        /// 每次 <c>Read</c> 最多交付 <paramref name="chunkSize"/> 字节的内存流。
        /// 只为了让 inflate 的<b>输入粒度可控</b>，不提供其它语义。
        /// </summary>
        private sealed class BoundedReadStream(byte[] data, int chunkSize) : Stream
        {
            private int _position;

            public bool IsExhausted => _position >= data.Length;

            public override int Read(Span<byte> buffer)
            {
                int count = Math.Min(Math.Min(chunkSize, buffer.Length), data.Length - _position);
                if (count <= 0)
                {
                    return 0;
                }

                data.AsSpan(_position, count).CopyTo(buffer);
                _position += count;
                return count;
            }

            public override int Read(byte[] buffer, int offset, int count) =>
                Read(buffer.AsSpan(offset, count));

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

            public override long Length => data.Length;

            public override long Position
            {
                get => _position;
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
