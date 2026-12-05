using System.Buffers.Binary;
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

    private const ushort FlagEncrypted = 0x0001;
    private const ushort MethodStored = 0;
    private const ushort Version = 20;

    /// <summary>DOS 日期 1980-01-01（时间字段为 0）</summary>
    private const ushort DosDate1980 = 0x0021;

    /// <summary>
    /// 写入一个加密条目。12 字节加密头的前 11 字节由 <paramref name="headerSeed"/> 递推得到（保证可重复），
    /// 第 12 字节是校验值 <c>CRC32 >> 24</c>——7-Zip 就是拿它判密码对错的。
    /// </summary>
    public static void CreateStoredCrypto(string path, string entryName, byte[] plaintext, ReadOnlySpan<byte> passwordBytes, byte headerSeed = 0x40)
    {
        byte[] name = Encoding.ASCII.GetBytes(entryName);
        uint crc = ZipCryptoCipher.ComputeCrc32(plaintext);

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

        using var output = new MemoryStream();

        // 本地文件头
        WriteUInt32(output, LocalHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodStored);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);
        WriteUInt32(output, crc);
        WriteUInt32(output, (uint)encrypted.Length);
        WriteUInt32(output, (uint)plaintext.Length);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, 0);
        output.Write(name);
        output.Write(encrypted);

        // 中央目录
        uint centralDirectoryOffset = (uint)output.Length;
        WriteUInt32(output, CentralHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, Version);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodStored);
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
