using System.Buffers.Binary;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 合成最小的 <b>ZIP64</b> 加密存档（单条目、Store + ZipCrypto），仅供测试使用。
/// <para>
/// 为什么要自建：ZIP64 不是「文件大于 4 GB 才会出现」的形态。只要写入方保守（比如部分 Java / Go 库
/// 对未知输出长度一律写 ZIP64 占位），几 KB 的归档也会带 ZIP64 记录。这类归档的本地头与中央目录里
/// 大小字段都是 <c>0xFFFFFFFF</c> 占位，真值在 <c>0x0001</c> extra 里——7-Zip 打开没问题，
/// 但「顺序扫描本地头」的解析器一律读不出边界。
/// </para>
/// <para>
/// 布局（三段式 EOCD 是 ZIP64 的强制形态，缺一不可）：
/// <c>本地头 + 0x0001 extra</c> → <c>密文</c> → <c>中央目录 + 0x0001 extra</c> →
/// <c>ZIP64 EOCD(0x06064B50)</c> → <c>ZIP64 EOCD 定位器(0x07064B50)</c> → <c>普通 EOCD</c>。
/// 普通 EOCD 里的条目数与偏移必须保持占位值，否则读方会走 32 位分支而看不到 ZIP64 记录。
/// </para>
/// </summary>
internal static class Zip64ArchiveWriter
{
    private const uint LocalHeaderSignature = 0x04034B50;
    private const uint CentralHeaderSignature = 0x02014B50;
    private const uint EndOfCentralDirectorySignature = 0x06054B50;
    private const uint Zip64EndOfCentralDirectorySignature = 0x06064B50;
    private const uint Zip64LocatorSignature = 0x07064B50;

    private const ushort Zip64ExtraId = 0x0001;

    private const ushort FlagEncrypted = 0x0001;
    private const ushort MethodStored = 0;

    /// <summary>ZIP64 要求版本号至少 4.5</summary>
    private const ushort VersionZip64 = 45;

    private const ushort DosDate1980 = 0x0021;

    /// <summary>32 位字段的 ZIP64 占位值</summary>
    private const uint Placeholder32 = 0xFFFFFFFF;

    private const int Zip64EocdSize = 56;
    private const int Zip64LocatorSize = 20;

    /// <summary>
    /// 写入一个「ZIP64 + ZipCrypto + Store」加密条目。
    /// 12 字节加密头与 <see cref="ZipCryptoArchiveWriter"/> 一致，第 12 字节为 <c>CRC32 &gt;&gt; 24</c>。
    /// </summary>
    public static void CreateZip64StoredCrypto(string path, string entryName, byte[] plaintext, ReadOnlySpan<byte> passwordBytes, byte headerSeed = 0x60)
    {
        byte[] name = Encoding.ASCII.GetBytes(entryName);
        uint crc = ZipCryptoCipher.ComputeCrc32(plaintext);

        // 头(11) + 校验字节(1) 与数据一起加密
        byte[] plain = new byte[ZipCryptoCipher.HeaderLength + plaintext.Length];
        for (int i = 0; i < ZipCryptoCipher.HeaderLength - 1; i++)
        {
            plain[i] = (byte)(headerSeed + i);
        }

        plain[ZipCryptoCipher.HeaderLength - 1] = (byte)(crc >> 24);
        plaintext.CopyTo(plain, ZipCryptoCipher.HeaderLength);

        var cipher = new ZipCryptoCipher();
        cipher.Reset(passwordBytes);

        byte[] encrypted = new byte[plain.Length];
        for (int i = 0; i < plain.Length; i++)
        {
            encrypted[i] = cipher.Encrypt(plain[i]);
        }

        // 本地头 extra：0x0001 只保留「原始大小 + 压缩后大小」两个 8 字节值。
        // 数据偏移在本地头里不需要给（那是中央目录的事），因此 local header offset 不占位
        byte[] localExtra = new byte[4 + 16];
        BinaryPrimitives.WriteUInt16LittleEndian(localExtra, Zip64ExtraId);
        BinaryPrimitives.WriteUInt16LittleEndian(localExtra.AsSpan(2), 16);
        BinaryPrimitives.WriteUInt64LittleEndian(localExtra.AsSpan(4), (ulong)plaintext.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(localExtra.AsSpan(12), (ulong)encrypted.Length);

        // 中央目录 extra：0x0001 按「被占位的字段顺序」给出：原始大小、压缩后大小、本地头偏移
        byte[] centralExtra = new byte[4 + 24];
        BinaryPrimitives.WriteUInt16LittleEndian(centralExtra, Zip64ExtraId);
        BinaryPrimitives.WriteUInt16LittleEndian(centralExtra.AsSpan(2), 24);
        BinaryPrimitives.WriteUInt64LittleEndian(centralExtra.AsSpan(4), (ulong)plaintext.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(centralExtra.AsSpan(12), (ulong)encrypted.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(centralExtra.AsSpan(20), 0);  // 本地头在偏移 0

        using var output = new MemoryStream();

        WriteUInt32(output, LocalHeaderSignature);
        WriteUInt16(output, VersionZip64);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodStored);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);

        // CRC 是 32 位字段，没有占位概念；大小字段一律写占位，真值在 extra 里
        WriteUInt32(output, crc);
        WriteUInt32(output, Placeholder32);
        WriteUInt32(output, Placeholder32);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, (ushort)localExtra.Length);
        output.Write(name);
        output.Write(localExtra);
        output.Write(encrypted);

        long centralDirectoryOffset = output.Length;
        WriteUInt32(output, CentralHeaderSignature);
        WriteUInt16(output, VersionZip64);
        WriteUInt16(output, VersionZip64);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodStored);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);
        WriteUInt32(output, crc);
        WriteUInt32(output, Placeholder32);
        WriteUInt32(output, Placeholder32);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, (ushort)centralExtra.Length);
        WriteUInt16(output, 0);   // comment 长度
        WriteUInt16(output, 0);   // 起始磁盘号
        WriteUInt16(output, 0);   // 内部属性
        WriteUInt32(output, 0);   // 外部属性
        WriteUInt32(output, Placeholder32);  // 本地头偏移占位 → 真值在 extra
        output.Write(name);
        output.Write(centralExtra);

        long centralDirectorySize = output.Length - centralDirectoryOffset;
        long zip64EocdOffset = output.Length;

        WriteUInt32(output, Zip64EndOfCentralDirectorySignature);
        WriteUInt64(output, Zip64EocdSize - 12);  // 「记录长度」不含签名与自身这 8 字节
        WriteUInt16(output, VersionZip64);        // version made by
        WriteUInt16(output, VersionZip64);        // version needed
        WriteUInt32(output, 0);                   // this disk
        WriteUInt32(output, 0);                   // disk with central directory
        WriteUInt64(output, 1);                   // entries on this disk
        WriteUInt64(output, 1);                   // total entries
        WriteUInt64(output, (ulong)centralDirectorySize);
        WriteUInt64(output, (ulong)centralDirectoryOffset);

        WriteUInt32(output, Zip64LocatorSignature);
        WriteUInt32(output, 0);                   // disk holding ZIP64 EOCD
        WriteUInt64(output, (ulong)zip64EocdOffset);
        WriteUInt32(output, 1);                   // total disks

        // 普通 EOCD：字段全部保持占位/最大值，读方据此判定「有 ZIP64 记录」
        WriteUInt32(output, EndOfCentralDirectorySignature);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt16(output, ushort.MaxValue);
        WriteUInt16(output, ushort.MaxValue);
        WriteUInt32(output, Placeholder32);
        WriteUInt32(output, Placeholder32);
        WriteUInt16(output, 0);

        File.WriteAllBytes(path, output.ToArray());
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> buffer = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
        stream.Write(buffer);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
        stream.Write(buffer);
    }

    private static void WriteUInt64(Stream stream, ulong value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buffer, value);
        stream.Write(buffer);
    }
}
