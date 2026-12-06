using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 合成最小的 ZipCrypto 存档（单条目、存储模式、带完整中央目录），仅供测试使用。
/// <para>
/// 这里收的是**密码字节**而不是密码字符串，这一点与其它写入器不同：ZIP 的密码编码由写入方决定，
/// 7-Zip 读归档时用 <c>WideCharToMultiByte(CP_ACP, …)</c> 把密码字符串转成字节
/// （docs/ONLINE-SHARE-PROOF.md §5.2）。要复现「同一串密码、只有字节不同」的对照实验，
/// 就必须把编码这一层留给调用方。
/// </para>
/// <para>
/// 为什么要自建：7-Zip 自己拒绝创建非 ASCII 密码的 ZIP（<c>7z a -tzip -p&lt;非 ASCII&gt;</c> 报
/// <c>System ERROR: 参数错误</c>，exit 2），拿不到官方样本。
/// </para>
/// </summary>
internal static class ZipCryptoArchiveWriter
{
    private const uint LocalHeaderSignature = 0x04034B50;
    private const uint CentralHeaderSignature = 0x02014B50;
    private const uint EndOfCentralDirectorySignature = 0x06054B50;
    private const uint DataDescriptorSignature = 0x08074B50;

    private const ushort FlagEncrypted = 0x0001;
    private const ushort FlagDataDescriptor = 0x0008;
    private const ushort MethodStored = 0;
    private const ushort MethodDeflate = 8;
    private const ushort Version = 20;

    /// <summary>DOS 日期 1980-01-01（时间字段为 0）</summary>
    private const ushort DosDate1980 = 0x0021;

    /// <summary>
    /// 写入一个加密条目。12 字节加密头的前 11 字节由 <paramref name="headerSeed"/> 递推得到（保证可重复），
    /// 第 12 字节是校验值 <c>CRC32 >> 24</c>——7-Zip 就是拿它判密码对错的。
    /// </summary>
    public static void CreateStoredCrypto(string path, string entryName, byte[] plaintext, ReadOnlySpan<byte> passwordBytes, byte headerSeed = 0x40)
        => Create(path, entryName, plaintext, plaintext, MethodStored, passwordBytes, headerSeed, useDataDescriptor: false);

    /// <summary>
    /// 写入一个「Deflate 压缩 + ZipCrypto」条目（对应 hashcat <c>-m 17200</c>）。
    /// <para>
    /// CRC 是<b>原始数据</b>的 CRC32（不是压缩后的），加密头第 12 字节取它的高 8 位——
    /// 写错则 7-Zip 与 hashcat 都会将正确密码判为错。
    /// </para>
    /// </summary>
    public static void CreateDeflateCrypto(string path, string entryName, byte[] plaintext, ReadOnlySpan<byte> passwordBytes, byte headerSeed = 0x40)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(plaintext);
        }

        Create(path, entryName, plaintext, buffer.ToArray(), MethodDeflate, passwordBytes, headerSeed, useDataDescriptor: false);
    }

    /// <summary>
    /// 写入一个「仓库里不存在的形态」：<c>data descriptor</c> 条目（通用标志 bit 3）。
    /// <para>
    /// 流式写入的 ZIP（浏览器下载、<c>System.IO.Compression.ZipArchive</c> 的某些配置、Node.js 库）
    /// 在写本地头时还不知道 CRC 与大小，于是把它们置 0、置 bit 3，把真值放在数据区之后的
    /// <c>PK\x07\x08</c> 记录里。这类归档的本地头<b>无法顺序扫描</b>（跳不过数据区），
    /// 只能靠中央目录定位——这正是本轮要消除的在线共享盲点。
    /// </para>
    /// </summary>
    public static void CreateStoredCryptoWithDescriptor(string path, string entryName, byte[] plaintext, ReadOnlySpan<byte> passwordBytes, byte headerSeed = 0x40)
        => Create(path, entryName, plaintext, plaintext, MethodStored, passwordBytes, headerSeed, useDataDescriptor: true);

    private static void Create(
        string path,
        string entryName,
        byte[] plaintext,
        byte[] packed,
        ushort method,
        ReadOnlySpan<byte> passwordBytes,
        byte headerSeed,
        bool useDataDescriptor)
    {
        byte[] name = Encoding.ASCII.GetBytes(entryName);
        uint crc = ZipCryptoCipher.ComputeCrc32(plaintext);

        // bit 3 置位时，加密头第 12 字节写的是 DOS 时间高字节（规范如此），而不是 CRC 高字节
        ushort flags = useDataDescriptor ? (ushort)(FlagEncrypted | FlagDataDescriptor) : FlagEncrypted;
        byte checkValue = useDataDescriptor ? (byte)(DosDate1980 >> 8) : (byte)(crc >> 24);

        byte[] encrypted = EncryptPayload(packed, checkValue, passwordBytes, headerSeed);

        using var output = new MemoryStream();

        // 本地文件头：bit 3 时三个真值字段写 0
        WriteUInt32(output, LocalHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, flags);
        WriteUInt16(output, method);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);
        WriteUInt32(output, useDataDescriptor ? 0u : crc);
        WriteUInt32(output, useDataDescriptor ? 0u : (uint)encrypted.Length);
        WriteUInt32(output, useDataDescriptor ? 0u : (uint)plaintext.Length);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, 0);
        output.Write(name);
        output.Write(encrypted);

        if (useDataDescriptor)
        {
            // data descriptor（带可选签名）：PK\x07\x08 + CRC + 压缩后 + 原始
            WriteUInt32(output, DataDescriptorSignature);
            WriteUInt32(output, crc);
            WriteUInt32(output, (uint)encrypted.Length);
            WriteUInt32(output, (uint)plaintext.Length);
        }

        // 中央目录：这里必须写真值，否则读取方无从判断边界
        uint centralDirectoryOffset = (uint)output.Length;
        WriteUInt32(output, CentralHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, Version);
        WriteUInt16(output, flags);
        WriteUInt16(output, method);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);
        WriteUInt32(output, crc);
        WriteUInt32(output, (uint)encrypted.Length);
        WriteUInt32(output, (uint)plaintext.Length);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt32(output, 0);
        WriteUInt32(output, 0);
        output.Write(name);

        uint centralDirectorySize = (uint)output.Length - centralDirectoryOffset;

        // 中央目录结束记录
        WriteUInt32(output, EndOfCentralDirectorySignature);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt16(output, 1);
        WriteUInt16(output, 1);
        WriteUInt32(output, centralDirectorySize);
        WriteUInt32(output, centralDirectoryOffset);
        WriteUInt16(output, 0);

        File.WriteAllBytes(path, output.ToArray());
    }

    /// <summary>
    /// 拼出「12 字节加密头 + 数据」的明文并整体加密。
    /// <para>
    /// ZipCrypto 是流密码，12 字节加密头参与密钥流，因此<b>头和数据必须一起加密</b>；
    /// 分两次加密会从第 13 字节起密钥流错位。头的前 11 字节由 <paramref name="headerSeed"/> 递推（保证可重复），
    /// 第 12 字节是校验值：普通条目取 <c>CRC32 &gt;&gt; 24</c>，data descriptor 条目取 DOS 时间高字节。
    /// </para>
    /// </summary>
    private static byte[] EncryptPayload(byte[] packed, byte checkValue, ReadOnlySpan<byte> passwordBytes, byte headerSeed)
    {
        byte[] plain = new byte[ZipCryptoCipher.HeaderLength + packed.Length];
        for (int i = 0; i < ZipCryptoCipher.HeaderLength - 1; i++)
        {
            plain[i] = (byte)(headerSeed + i);
        }

        plain[ZipCryptoCipher.HeaderLength - 1] = checkValue;
        packed.CopyTo(plain, ZipCryptoCipher.HeaderLength);

        var cipher = new ZipCryptoCipher();
        cipher.Reset(passwordBytes);

        byte[] encrypted = new byte[plain.Length];
        for (int i = 0; i < plain.Length; i++)
        {
            encrypted[i] = cipher.Encrypt(plain[i]);
        }

        return encrypted;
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
}
