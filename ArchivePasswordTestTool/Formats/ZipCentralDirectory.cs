using System.Buffers.Binary;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// ZIP <b>中央目录</b>（Central Directory）解析：给出每个条目的真实大小、偏移与 CRC，
    /// 即使本地头里这些字段是 0（data descriptor）或被 <c>0xFFFFFFFF</c> 占位（ZIP64）。
    /// <para>
    /// 为什么需要它：本地头是「顺序扫描」的唯一信息来源，但它有两个天生缺口——
    /// 流式写入的归档把 CRC 与大小放在数据<b>之后</b>（bit 3），ZIP64 把它们放在 extra 里。
    /// 这两种情况下本地头读不出条目边界，顺序扫描只能停下，于是后面的条目全部不可见。
    /// 中央目录在文件尾部，把这些值一次给全。
    /// </para>
    /// <para>
    /// 只解析需要的字段：不做 CRC 校验、不读注释、不建目录树。所有偏移都以<b>归档起点</b>
    /// （<paramref name="signatureOffset"/>）为基准，SFX 与分卷由调用方传入的逻辑流处理。
    /// </para>
    /// </summary>
    internal static class ZipCentralDirectory
    {
        private const uint EndOfCentralDirectorySignature = 0x06054B50;
        private const uint Zip64EndOfCentralDirectorySignature = 0x06064B50;
        private const uint Zip64LocatorSignature = 0x07064B50;
        private const uint CentralHeaderSignature = 0x02014B50;

        /// <summary>EOCD 固定部分（注释长度字段之前）</summary>
        private const int EndOfCentralDirectorySize = 22;

        /// <summary>ZIP64 定位器长度</summary>
        private const int Zip64LocatorSize = 20;

        /// <summary>中央目录项在变长字段之前的固定长度</summary>
        private const int CentralHeaderSize = 46;

        /// <summary>本地文件头固定长度</summary>
        private const int LocalHeaderSize = 30;

        /// <summary>
        /// 尾部搜索窗口。EOCD 之后最多只有 65535 字节注释，加上自身 22 字节；
        /// 取 128 KiB 覆盖最坏情况且不让一次探测读太多。
        /// </summary>
        private const int SearchWindow = 128 * 1024;

        private const ushort Zip64ExtraId = 0x0001;
        private const ushort AesExtraId = 0x9901;

        /// <summary>
        /// 读中央目录里的全部条目。读不到（没有 EOCD、结构异常、超过上限）时返回空列表，
        /// 由调用方决定是否退回本地头顺序扫描。
        /// </summary>
        /// <param name="stream">归档流（分卷需由调用方传入拼接后的逻辑流）</param>
        /// <param name="signatureOffset">归档在文件里的起始偏移（跳前置 stub）</param>
        /// <param name="maxEntries">条目数上限，防御畸形文件</param>
        public static List<ZipEntry> ReadEntries(Stream stream, long signatureOffset, int maxEntries = 100_000)
        {
            var entries = new List<ZipEntry>();

            if (!TryLocate(stream, signatureOffset, out long directoryOffset, out long directorySize, out long entryCount))
            {
                return entries;
            }

            long position = directoryOffset;
            long limit = Math.Min(directoryOffset + directorySize, stream.Length);

            while (position + CentralHeaderSize <= limit && entries.Count < maxEntries)
            {
                byte[] header = new byte[CentralHeaderSize];
                if (!ReadAt(stream, position, header)
                    || BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralHeaderSignature)
                {
                    break;
                }

                ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(8));
                ushort method = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(10));
                ushort dosTime = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(12));
                uint crc32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16));
                uint packedSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20));
                uint unpackedSize32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(24));
                ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28));
                ushort extraLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30));
                ushort commentLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(32));
                uint localHeaderOffset32 = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(42));

                byte[] nameBytes = new byte[nameLength];
                if (nameLength > 0 && !ReadAt(stream, position + CentralHeaderSize, nameBytes))
                {
                    break;
                }

                byte[] extra = new byte[extraLength];
                if (extraLength > 0 && !ReadAt(stream, position + CentralHeaderSize + nameLength, extra))
                {
                    break;
                }

                string name = ((flags & 0x0800) != 0 ? System.Text.Encoding.UTF8 : System.Text.Encoding.Latin1)
                    .GetString(nameBytes);

                // ZIP64 extra 按「哪些字段被占位」的顺序依次给出 8 字节值
                long packedSize = packedSize32;
                long unpackedSize = unpackedSize32;
                long localHeaderOffset = localHeaderOffset32;

                if (packedSize32 == uint.MaxValue || unpackedSize32 == uint.MaxValue || localHeaderOffset32 == uint.MaxValue)
                {
                    if (!TryParseZip64Extra(extra, unpackedSize32, packedSize32, localHeaderOffset32,
                            ref unpackedSize, ref packedSize, ref localHeaderOffset))
                    {
                        // 占位了却拿不到真值：这条不可用，跳过（不猜）
                        position += CentralHeaderSize + nameLength + extraLength + commentLength;
                        continue;
                    }
                }

                ZipAesInfo? aes = method == 99 ? ParseAesExtra(extra) : null;

                // 中央目录只给本地头的偏移，数据起点还要加上本地头的定长部分与两个变长字段。
                // 这两个长度必须以本地头为准：中央目录里的 length 是它自己的 name/extra，理论上一致，
                // 但「以实际读取的字节为准」能让本地头被改写过的归档也得到正确的数据边界
                if (TryReadLocalDataOffset(stream, signatureOffset + localHeaderOffset, out long dataOffset, out int headerLength))
                {
                    entries.Add(new ZipEntry
                    {
                        Name = name,
                        Flags = flags,
                        Method = method,
                        DosTime = dosTime,
                        Crc32 = crc32,
                        PackedSize = packedSize,
                        UnpackedSize = unpackedSize,
                        DataOffset = dataOffset,
                        HeaderOffset = signatureOffset + localHeaderOffset,
                        HeaderLength = headerLength,
                        Aes = aes,
                        SizesFromCentralDirectory = true,
                    });
                }

                position += CentralHeaderSize + nameLength + extraLength + commentLength;
            }

            return entries;
        }

        /// <summary>
        /// 定位 EOCD（必要时再定位 ZIP64 EOCD），返回中央目录的偏移与长度。
        /// </summary>
        private static bool TryLocate(Stream stream, long signatureOffset, out long directoryOffset, out long directorySize, out long entryCount)
        {
            directoryOffset = 0;
            directorySize = 0;
            entryCount = 0;

            long end = stream.Length;
            int window = (int)Math.Min(SearchWindow, end - signatureOffset);
            if (window < EndOfCentralDirectorySize)
            {
                return false;
            }

            long windowStart = end - window;
            byte[] buffer = new byte[window];
            if (!ReadAt(stream, windowStart, buffer))
            {
                return false;
            }

            // 从后往前找：注释可能包含任意字节，只有最后一个才是真的 EOCD
            int eocdIndex = -1;
            for (int i = window - EndOfCentralDirectorySize; i >= 0; i--)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(i)) == EndOfCentralDirectorySignature)
                {
                    int commentLength = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(i + 20));

                    // 注释长度必须正好补齐到文件末尾，否则只是数据区里碰巧出现的字节
                    if (windowStart + i + EndOfCentralDirectorySize + commentLength == end)
                    {
                        eocdIndex = i;
                        break;
                    }
                }
            }

            if (eocdIndex < 0)
            {
                return false;
            }

            long eocdPosition = windowStart + eocdIndex;
            entryCount = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(eocdIndex + 10));
            directorySize = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(eocdIndex + 12));
            directoryOffset = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(eocdIndex + 16));

            bool zip64 = entryCount == ushort.MaxValue
                || directorySize == uint.MaxValue
                || directoryOffset == uint.MaxValue;

            if (!zip64)
            {
                directoryOffset += signatureOffset;
                return directorySize > 0;
            }

            // ZIP64 定位器紧挨在 EOCD 之前
            long locatorPosition = eocdPosition - Zip64LocatorSize;
            if (locatorPosition < signatureOffset)
            {
                return false;
            }

            byte[] locator = new byte[Zip64LocatorSize];
            if (!ReadAt(stream, locatorPosition, locator)
                || BinaryPrimitives.ReadUInt32LittleEndian(locator) != Zip64LocatorSignature)
            {
                return false;
            }

            long zip64EocdOffset = (long)BinaryPrimitives.ReadUInt64LittleEndian(locator.AsSpan(8));

            byte[] zip64Eocd = new byte[56];
            if (!ReadAt(stream, signatureOffset + zip64EocdOffset, zip64Eocd)
                || BinaryPrimitives.ReadUInt32LittleEndian(zip64Eocd) != Zip64EndOfCentralDirectorySignature)
            {
                return false;
            }

            entryCount = (long)BinaryPrimitives.ReadUInt64LittleEndian(zip64Eocd.AsSpan(32));
            directorySize = (long)BinaryPrimitives.ReadUInt64LittleEndian(zip64Eocd.AsSpan(40));
            directoryOffset = (long)BinaryPrimitives.ReadUInt64LittleEndian(zip64Eocd.AsSpan(48)) + signatureOffset;

            return directorySize > 0;
        }

        /// <summary>
        /// 从本地头取出数据区起点与头部长度。<paramref name="localHeaderPosition"/> 已是绝对偏移。
        /// </summary>
        private static bool TryReadLocalDataOffset(
            Stream stream,
            long localHeaderPosition,
            out long dataOffset,
            out int headerLength)
        {
            dataOffset = 0;
            headerLength = 0;

            byte[] header = new byte[LocalHeaderSize];
            if (!ReadAt(stream, localHeaderPosition, header)
                || BinaryPrimitives.ReadUInt32LittleEndian(header) != 0x04034B50)
            {
                return false;
            }

            ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(26));
            ushort extraLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28));

            headerLength = LocalHeaderSize + nameLength + extraLength;
            dataOffset = localHeaderPosition + headerLength;
            return dataOffset <= stream.Length;
        }

        /// <summary>
        /// 解析 ZIP64 extra（id <c>0x0001</c>）。字段按「中央目录里被占位的那些」依次出现，
        /// 顺序固定为 <c>原始大小 ‖ 压缩后大小 ‖ 本地头偏移 ‖ 磁盘号</c>，未占位的不出现。
        /// </summary>
        private static bool TryParseZip64Extra(
            ReadOnlySpan<byte> extra,
            uint unpackedSize32,
            uint packedSize32,
            uint localHeaderOffset32,
            ref long unpackedSize,
            ref long packedSize,
            ref long localHeaderOffset)
        {
            int cursor = 0;
            while (cursor + 4 <= extra.Length)
            {
                ushort id = BinaryPrimitives.ReadUInt16LittleEndian(extra[cursor..]);
                ushort size = BinaryPrimitives.ReadUInt16LittleEndian(extra[(cursor + 2)..]);
                int bodyStart = cursor + 4;

                if (bodyStart + size > extra.Length)
                {
                    return false;
                }

                if (id == Zip64ExtraId)
                {
                    int position = bodyStart;
                    int end = bodyStart + size;

                    if (unpackedSize32 == uint.MaxValue)
                    {
                        if (position + 8 > end)
                        {
                            return false;
                        }

                        unpackedSize = (long)BinaryPrimitives.ReadUInt64LittleEndian(extra[position..]);
                        position += 8;
                    }

                    if (packedSize32 == uint.MaxValue)
                    {
                        if (position + 8 > end)
                        {
                            return false;
                        }

                        packedSize = (long)BinaryPrimitives.ReadUInt64LittleEndian(extra[position..]);
                        position += 8;
                    }

                    if (localHeaderOffset32 == uint.MaxValue)
                    {
                        if (position + 8 > end)
                        {
                            return false;
                        }

                        localHeaderOffset = (long)BinaryPrimitives.ReadUInt64LittleEndian(extra[position..]);
                    }

                    return true;
                }

                cursor = bodyStart + size;
            }

            return false;
        }

        private static ZipAesInfo? ParseAesExtra(ReadOnlySpan<byte> extra)
        {
            int cursor = 0;
            while (cursor + 4 <= extra.Length)
            {
                ushort id = BinaryPrimitives.ReadUInt16LittleEndian(extra[cursor..]);
                ushort size = BinaryPrimitives.ReadUInt16LittleEndian(extra[(cursor + 2)..]);
                int bodyStart = cursor + 4;

                if (bodyStart + size > extra.Length)
                {
                    return null;
                }

                if (id == AesExtraId && size >= 7)
                {
                    ReadOnlySpan<byte> body = extra[bodyStart..];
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

                cursor = bodyStart + size;
            }

            return null;
        }

        private static bool ReadAt(Stream stream, long offset, byte[] buffer)
        {
            if (offset < 0 || offset + buffer.Length > stream.Length)
            {
                return false;
            }

            stream.Position = offset;
            return stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) == buffer.Length;
        }
    }
}
