using System.Buffers.Binary;
using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>RAR4 文件头（<c>HEAD_TYPE = 0x74</c>）的解析结果</summary>
    internal readonly struct Rar4FileEntry
    {
        /// <summary>归档内文件名（<c>LHD_UNICODE</c> 时是 ANSI 部分，扩展名为 ASCII）</summary>
        public required string Name { get; init; }

        /// <summary>加密后的数据长度（CBC 补零到 16 的倍数）</summary>
        public required uint PackSize { get; init; }

        /// <summary>原始数据长度</summary>
        public required uint UnpackSize { get; init; }

        /// <summary>原始数据的 CRC32（自定义写法的三个模式都靠它判错）</summary>
        public required uint Crc32 { get; init; }

        /// <summary><c>UNP_VER</c>：≥ 29 时密码按 UTF-16LE 参与密钥派生</summary>
        public required byte UnpackVersion { get; init; }

        /// <summary>压缩方法：<c>0x30</c> = 存储，<c>0x31</c>–<c>0x35</c> = 从最快到最好</summary>
        public required byte Method { get; init; }

        /// <summary>数据区在流中的起始偏移</summary>
        public required long DataOffset { get; init; }

        /// <summary>8 字节盐；<c>LHD_SALT</c> 未置（RAR 2.x 旧加密）时为空</summary>
        public required byte[] Salt { get; init; }

        public required bool IsDirectory { get; init; }

        public required bool IsSplit { get; init; }

        /// <summary>大小字段超出 32 位，真实值在 <c>HIGH_PACK_SIZE</c> / <c>HIGH_UNP_SIZE</c> 里</summary>
        public required bool HasLargeSize { get; init; }

        /// <summary><c>LHD_PASSWORD</c>：数据被加密</summary>
        public required bool IsEncrypted { get; init; }
    }

    /// <summary>
    /// RAR4 归档的头部布局：主头标志与全部文件头。
    /// <para>
    /// 头加密（WinRAR 的 <c>-hp</c>）时主头之后的所有头部都是 <c>8 字节盐 + CBC 密文</c>，
    /// 连 <c>HEAD_SIZE</c> 都读不到，因此这一档拿不到任何文件条目——但它仍然给出了
    /// 「第一个加密头」的全部原料（盐 + 密文窗口），这正是快速判错所需的最小信息：
    /// 用候选密码解出第一块，就能校验 <c>HEAD_CRC</c> 与 <c>HEAD_TYPE</c> 是否自洽。
    /// </para>
    /// </summary>
    internal readonly struct Rar4ArchiveLayout
    {
        public required bool IsHeaderEncrypted { get; init; }

        public required bool IsMultiVolume { get; init; }

        /// <summary>头未加密时能读到的文件头（头加密时为空）</summary>
        public required IReadOnlyList<Rar4FileEntry> Files { get; init; }

        /// <summary>头加密时第一个加密头前面的 8 字节盐；否则为空</summary>
        public required byte[] HeaderSalt { get; init; }

        /// <summary>头加密时第一个加密头密文在流中的绝对偏移；否则为 -1</summary>
        public required long HeaderCipherOffset { get; init; }

        /// <summary>头加密时从 <see cref="HeaderCipherOffset"/> 起可安全读取的字节数；否则为 0</summary>
        public required int HeaderCipherAvailable { get; init; }
    }

    /// <summary>
    /// RAR4（WinRAR <c>-ma4</c>）头块读取：主头、文件头链、头加密参数。
    /// <para>
    /// 从 <see cref="Rar4StoreProbe"/> 抽出，因为「快速判错」与「hashcat hash 导出」都要按同一套字节规则走一遍头部；
    /// 两份实现必然会在某次格式细节修正时分叉，而分叉的表现是「快筛说没问题、导出的 hash 却永远匹配不上」——
    /// 这类错不会报任何异常，只会安静地把正确答案漏掉。
    /// </para>
    /// <para>
    /// 头部长度字段（<c>HEAD_SIZE</c>）是 <b>无符号 16 位</b>，且文件名的数据跟在头后面，
    /// 所以遍历必须同时跳过两段：头部本身与 <c>PACK_SIZE</c> 字节的数据区。
    /// </para>
    /// </summary>
    internal static class Rar4HeaderReader
    {
        /// <summary>RAR4 签名（RAR5 的最后两字节是 <c>01 00</c>）</summary>
        public static readonly byte[] Signature = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

        /// <summary>主头（<c>MHD_*</c>）</summary>
        public const byte TypeMain = 0x73;

        /// <summary>文件头（<c>LHD_*</c>）</summary>
        public const byte TypeFile = 0x74;

        /// <summary>结束头</summary>
        public const byte TypeEnd = 0x7B;

        public const ushort MhdMultVolume = 0x0001;
        public const ushort MhdPassword = 0x0080;

        public const ushort LhdSplitBefore = 0x0001;
        public const ushort LhdSplitAfter = 0x0002;
        public const ushort LhdPassword = 0x0004;
        public const ushort LhdDirectory = 0x00E0;
        public const ushort LhdLarge = 0x0100;
        public const ushort LhdSalt = 0x0400;

        public const int SignatureSize = 7;

        /// <summary>主头最小长度：<c>HEAD_CRC(2) + TYPE(1) + FLAGS(2) + SIZE(2) + HighPosAV(2) + PosAV(4)</c></summary>
        public const int MainHeaderBaseSize = 13;

        /// <summary>文件头在文件名之前的固定长度</summary>
        public const int FileHeaderBaseSize = 32;

        /// <summary>RAR4 的 CBC 块长（盐长度恰好也由它决定）</summary>
        public const int BlockSize = 16;

        public const int SaltSize = Rar4KeyDerivation.SaltSize;

        /// <summary>
        /// 密码按 UTF-16LE 参与 KDF 的最低 <c>UNP_VER</c>。更早的版本用 ANSI 字节，
        /// 而 hashcat 的 <c>23700/23800</c> 一律按 UTF-16LE 编码密码，导出必然对不上。
        /// </summary>
        public const byte MinUnpackVersionForUtf16 = 29;

        public const byte MethodStored = 0x30;
        public const byte MethodBest = 0x35;

        /// <summary>头部读取窗口：文件名异常长时放弃，调用方退回全线测密</summary>
        private const int ReadWindow = 64 * 1024;

        /// <summary>防御畸形文件：头块数量上限</summary>
        private const int MaxHeaders = 4096;

        /// <summary>
        /// 读取归档的头部布局。不是 RAR4、或结构读不通时返回 <see langword="false"/>。
        /// </summary>
        public static bool TryReadLayout(Stream stream, long signatureOffset, out Rar4ArchiveLayout layout)
        {
            layout = default;

            long available = stream.Length - signatureOffset;
            if (signatureOffset < 0 || available < SignatureSize + MainHeaderBaseSize)
            {
                return false;
            }

            int window = (int)Math.Min(available, ReadWindow);
            byte[] head = new byte[window];
            stream.Position = signatureOffset;
            stream.ReadExactly(head);

            // ---- 主头 ----
            int p = SignatureSize;
            if (head[p + 2] != TypeMain)
            {
                return false;
            }

            ushort mainFlags = ReadUInt16(head, p + 3);
            ushort mainSize = ReadUInt16(head, p + 5);
            if (mainSize < MainHeaderBaseSize)
            {
                return false;
            }

            p += mainSize;

            // ---- 头加密：主头之后就是「盐 + 首个加密头」，条目不司读 ----
            if ((mainFlags & MhdPassword) != 0)
            {
                int cipherStart = p + SaltSize;
                if (cipherStart + BlockSize > head.Length)
                {
                    return false;
                }

                layout = new Rar4ArchiveLayout
                {
                    IsHeaderEncrypted = true,
                    IsMultiVolume = (mainFlags & MhdMultVolume) != 0,
                    Files = [],
                    HeaderSalt = head.AsSpan(p, SaltSize).ToArray(),
                    HeaderCipherOffset = signatureOffset + cipherStart,
                    HeaderCipherAvailable = head.Length - cipherStart,
                };

                return true;
            }

            // ---- 明文头：逐个走文件头 ----
            var files = new List<Rar4FileEntry>();
            for (int guard = 0; guard < MaxHeaders && p + 7 <= head.Length; guard++)
            {
                byte type = head[p + 2];
                if (type == TypeEnd)
                {
                    break;
                }

                ushort flags = ReadUInt16(head, p + 3);
                ushort size = ReadUInt16(head, p + 5);
                if (size < 7)
                {
                    return false;
                }

                // 头块越过读取窗口（例如名字过长）：已经读到的文件头仍然可信
                if (p + size > head.Length)
                {
                    break;
                }

                if (type != TypeFile)
                {
                    // 子块的数据区包含在 HEAD_SIZE 内，直接跳到下一个头
                    p += size;
                    continue;
                }

                if (size < FileHeaderBaseSize)
                {
                    return false;
                }

                uint packSize = ReadUInt32(head, p + 7);
                uint unpackSize = ReadUInt32(head, p + 11);
                uint crc = ReadUInt32(head, p + 16);
                byte unpackVersion = head[p + 24];
                byte method = head[p + 25];
                ushort nameSize = ReadUInt16(head, p + 26);

                int nameOffset = p + FileHeaderBaseSize;
                if (nameOffset + nameSize > p + size)
                {
                    return false;
                }

                // 文件名可能是 LHD_UNICODE 编码，但扩展名部分总是 ASCII，按 Latin1 读取即可
                string name = Encoding.Latin1.GetString(head, nameOffset, nameSize);

                bool hasSalt = (flags & LhdSalt) != 0;
                int saltOffset = nameOffset + nameSize;
                byte[] salt = hasSalt && saltOffset + SaltSize <= p + size
                    ? head.AsSpan(saltOffset, SaltSize).ToArray()
                    : [];

                files.Add(new Rar4FileEntry
                {
                    Name = name,
                    PackSize = packSize,
                    UnpackSize = unpackSize,
                    Crc32 = crc,
                    UnpackVersion = unpackVersion,
                    Method = method,
                    DataOffset = signatureOffset + p + size,
                    Salt = salt,
                    IsDirectory = (flags & LhdDirectory) != 0,
                    IsSplit = (flags & (LhdSplitBefore | LhdSplitAfter)) != 0,
                    HasLargeSize = (flags & LhdLarge) != 0,
                    IsEncrypted = (flags & LhdPassword) != 0,
                });

                p += size;

                // 数据区可能把指针推出读取窗口（大文件很正常）：后续头不可见，已读到的仍然可信。
                // 用 long 累加，避免 PACK_SIZE 接近 4 GB 时 int 溢出成负数、把循环带回文件头部
                long next = (long)p + packSize;
                if (next > head.Length)
                {
                    break;
                }

                p = (int)next;
            }

            layout = new Rar4ArchiveLayout
            {
                IsHeaderEncrypted = false,
                IsMultiVolume = (mainFlags & MhdMultVolume) != 0,
                Files = files,
                HeaderSalt = [],
                HeaderCipherOffset = -1,
                HeaderCipherAvailable = 0,
            };

            return true;
        }

        private static ushort ReadUInt16(byte[] buffer, int offset) =>
            BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset));

        private static uint ReadUInt32(byte[] buffer, int offset) =>
            BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(offset));
    }
}
