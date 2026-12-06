using System.Buffers.Binary;
using System.Text;

namespace ArchivePasswordTestTool
{
    /// <summary>WinZip AES（压缩方法 99）条目在 extra 记录 0x9901 里携带的参数</summary>
    internal sealed class ZipAesInfo
    {
        /// <summary>AE-1 = 1（认证码对明文） / AE-2 = 2（认证码对密文）</summary>
        public required ushort VendorVersion { get; init; }

        /// <summary>AES 强度：1 = 128-bit、2 = 192-bit、3 = 256-bit</summary>
        public required byte Strength { get; init; }

        /// <summary>真实压缩方法（0 = Store、8 = Deflate）</summary>
        public required ushort ActualMethod { get; init; }

        /// <summary>该强度对应的 salt 长度：8 / 12 / 16</summary>
        public int SaltLength => Strength switch
        {
            1 => 8,
            2 => 12,
            3 => 16,
            _ => 0,
        };
    }

    /// <summary>
    /// 一个 ZIP 条目。
    /// <para>
    /// 字段可能来自两处，而两者的可信度不同：
    /// <list type="bullet">
    /// <item><b>中央目录</b>（首选，见 <see cref="ZipCentralDirectory"/>）：CRC、压缩后/原始大小、
    /// DOS 时间都是权威值，data descriptor 与 ZIP64 占位已在那边解析完。此时
    /// <see cref="SizesFromCentralDirectory"/> 为真。</item>
    /// <item><b>本地头顺序扫描</b>（中央目录被裁掉时的回退）：这是历史实现，两边都有真实字段时可用，
    /// 但 data descriptor 条目的大小是 0、ZIP64 条目是 <c>0xFFFFFFFF</c> 占位，
    /// 数据边界不可知。此时 <see cref="SizesFromCentralDirectory"/> 为假。</item>
    /// </list>
    /// 消费方必须看这个标志，不能假定字段一定可信。
    /// </para>
    /// </summary>
    internal sealed class ZipEntry
    {
        public const ushort FlagEncrypted = 0x0001;
        public const ushort FlagDataDescriptor = 0x0008;

        public required string Name { get; init; }

        public required ushort Flags { get; init; }

        public required ushort Method { get; init; }

        public required ushort DosTime { get; init; }

        public required uint Crc32 { get; init; }

        public required long PackedSize { get; init; }

        public required long UnpackedSize { get; init; }

        /// <summary>该条目的加密数据在归档里的起始偏移</summary>
        public required long DataOffset { get; init; }

        /// <summary>本地文件头在归档里的绝对起始偏移</summary>
        public required long HeaderOffset { get; init; }

        /// <summary>本地文件头长度：30 + 文件名 + extra</summary>
        public required int HeaderLength { get; init; }

        /// <summary>WinZip AES 参数；普通条目为 <see langword="null"/></summary>
        public ZipAesInfo? Aes { get; init; }

        /// <summary>
        /// CRC 与大小是否取自中央目录（权威值）。
        /// <para>
        /// 为真时 <see cref="Crc32"/> / <see cref="PackedSize"/> / <see cref="UnpackedSize"/> /
        /// <see cref="DosTime"/> 都是真实值，即便条目同时置了 data descriptor 标志；
        /// 为假（本地头扫描的回退路径）时，data descriptor 条目的大小是 0、ZIP64 是占位值，
        /// 因而不能拿来算数据边界。
        /// </para>
        /// </summary>
        public bool SizesFromCentralDirectory { get; init; }

        public bool IsEncrypted => (Flags & FlagEncrypted) != 0;

        public bool HasDataDescriptor => (Flags & FlagDataDescriptor) != 0;

        /// <summary>真实压缩方法：AES 条目要取 extra 里的值，普通条目就是本地头的 method</summary>
        public ushort ActualMethod => Aes?.ActualMethod ?? Method;
    }

    /// <summary>
    /// ZIP 本地文件头的顺序扫描器（纯托管）。
    /// <para>
    /// 用于导出器与探针共用：两者都要「找到第一个能满足条件的加密条目」。这里只做结构解析，
    /// 不做任何判定——判定属于各自的调用方。
    /// </para>
    /// </summary>
    internal static class ZipEntryReader
    {
        private const uint LocalFileHeaderSignature = 0x04034B50;
        private const int LocalHeaderSize = 30;

        /// <summary>WinZip AES 的 extra 记录 id</summary>
        private const ushort AesExtraId = 0x9901;

        /// <summary>压缩方法 99 = WinZip AES（真实方法在 extra 里）</summary>
        private const ushort MethodAes = 99;

        /// <summary>
        /// 读取条目：<b>优先中央目录</b>，不可用时退回本地头顺序扫描。
        /// <para>
        /// 中央目录能给出 data descriptor 与 ZIP64 条目的真实大小，而本地头不能——
        /// 后者在这两种情形里要么是 0、要么是 <c>0xFFFFFFFF</c> 占位，顺序扫描只能停下，
        /// 后面的条目全部不可见。退回顺序扫描是为了兼容「中央目录被裁掉」的残缺包。
        /// </para>
        /// </summary>
        /// <param name="stream">归档流（分卷需由调用方传入拼接后的逻辑流）</param>
        /// <param name="signatureOffset">归档在文件里的起始偏移（跳前置 stub）</param>
        /// <param name="maxEntries">最多解析多少个条目，防止异常文件把内存吃光</param>
        public static List<ZipEntry> ReadEntries(Stream stream, long signatureOffset, int maxEntries = 4096)
        {
            List<ZipEntry> entries = ZipCentralDirectory.ReadEntries(stream, signatureOffset, maxEntries);

            return entries.Count > 0 ? entries : ScanLocalHeaders(stream, signatureOffset, maxEntries);
        }

        /// <summary>本地头顺序扫描（无中央目录时的退路，也是历史实现）</summary>
        private static List<ZipEntry> ScanLocalHeaders(Stream stream, long signatureOffset, int maxEntries)
        {
            var entries = new List<ZipEntry>();
            long position = signatureOffset;
            byte[] header = new byte[LocalHeaderSize];

            while (position + LocalHeaderSize <= stream.Length && entries.Count < maxEntries)
            {
                stream.Position = position;
                if (!ReadExactly(stream, header))
                {
                    break;
                }

                if (BinaryPrimitives.ReadUInt32LittleEndian(header) != LocalFileHeaderSignature)
                {
                    break; // 中央目录或尾部杂数据
                }

                ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(6));
                ushort method = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(8));
                ushort dosTime = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(10));
                uint crc32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(14));
                uint packedSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(18));
                uint unpackedSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(22));
                ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(26));
                ushort extraLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28));

                long nameOffset = position + LocalHeaderSize;
                long dataOffset = nameOffset + nameLength + extraLength;

                if (dataOffset > stream.Length)
                {
                    break;
                }

                byte[] nameBytes = new byte[nameLength];
                stream.Position = nameOffset;
                if (!ReadExactly(stream, nameBytes))
                {
                    break;
                }

                byte[] extra = new byte[extraLength];
                if (extraLength > 0)
                {
                    stream.Position = nameOffset + nameLength;
                    if (!ReadExactly(stream, extra))
                    {
                        break;
                    }
                }

                // 文件名按 UTF-8 标志取编码，否则按 CP437（Latin1 近似）——只用于展示与扩展名匹配
                string name = ((flags & 0x0800) != 0 ? Encoding.UTF8 : Encoding.Latin1).GetString(nameBytes);

                ZipAesInfo? aes = method == MethodAes ? ParseAesExtra(extra) : null;

                // ZIP64：字段为 0xFFFFFFFF 时真实值在 extra 里。我们只处理非 ZIP64 条目
                bool zip64 = packedSize32 == uint.MaxValue || unpackedSize32 == uint.MaxValue;

                if (!zip64)
                {
                    entries.Add(new ZipEntry
                    {
                        Name = name,
                        Flags = flags,
                        Method = method,
                        DosTime = dosTime,
                        Crc32 = crc32,
                        PackedSize = packedSize32,
                        UnpackedSize = unpackedSize32,
                        DataOffset = dataOffset,
                        HeaderOffset = position,
                        HeaderLength = LocalHeaderSize + nameLength + extraLength,
                        Aes = aes,
                    });
                }

                // data descriptor 条目的本地头大小字段为 0，无法可靠跳到下一个头
                if ((flags & ZipEntry.FlagDataDescriptor) != 0 || zip64)
                {
                    break;
                }

                position = dataOffset + packedSize32;
            }

            return entries;
        }

        private static ZipAesInfo? ParseAesExtra(byte[] extra)
        {
            int position = 0;

            while (position + 4 <= extra.Length)
            {
                ushort id = BinaryPrimitives.ReadUInt16LittleEndian(extra.AsSpan(position));
                ushort size = BinaryPrimitives.ReadUInt16LittleEndian(extra.AsSpan(position + 2));

                if (position + 4 + size > extra.Length)
                {
                    return null;
                }

                if (id == AesExtraId && size >= 7)
                {
                    ReadOnlySpan<byte> body = extra.AsSpan(position + 4);
                    ushort version = BinaryPrimitives.ReadUInt16LittleEndian(body);
                    byte strength = body[4];
                    ushort actualMethod = BinaryPrimitives.ReadUInt16LittleEndian(body[5..]);

                    return new ZipAesInfo
                    {
                        VendorVersion = version,
                        Strength = strength,
                        ActualMethod = actualMethod,
                    };
                }

                position += 4 + size;
            }

            return null;
        }

        private static bool ReadExactly(Stream stream, Span<byte> buffer)
        {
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
