using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 合成最小的 WinZip AES（AE-2）存档（单条目、256 位、带完整中央目录），仅供测试使用。
/// <para>
/// 7-Zip 能创建 AES ZIP（<c>7z a -tzip -p… -mem=AES256</c>），但样本写进仓库就得入库二进制，
/// 而且只有固定密码，改参数要重做。这里按 <c>APPNOTE 6.3</c> 的 AE-2 规定合成，
/// 密码、盐、明文长度都能随手改。
/// </para>
/// <para>
/// 布局：<c>salt(16)</c> + <c>passwordVerifier(2)</c> + <c>AES-CTR 密文</c> + <c>HMAC-SHA1 前十字节(10)</c>。
/// 密钥派生是 <c>PBKDF2-HMAC-SHA1(password, salt, 1000)</c>，输出 <c>encKey(32) ‖ authKey(32)</c>；
/// 校验值取派生结果的第 32、33 字节。**AE-2 不写 CRC**（认证码覆盖密文，CRC 会被置 0）。
/// </para>
/// </summary>
internal static class ZipAesArchiveWriter
{
    private const uint LocalHeaderSignature = 0x04034B50;
    private const uint CentralHeaderSignature = 0x02014B50;
    private const uint EndOfCentralDirectorySignature = 0x06054B50;

    private const ushort FlagEncrypted = 0x0001;
    private const ushort MethodAes = 99;
    private const ushort Version = 51;

    /// <summary>AE-2：认证码覆盖<b>密文</b>，因此导出 hash 时不需要明文</summary>
    private const ushort AesVendorVersion = 2;

    /// <summary>AES 强度：1 = 128 位，2 = 192 位，3 = 256 位</summary>
    private const byte Strength256 = 3;

    private const int KeyLength = 32;
    private const int SaltLength = 16;
    private const int VerifierLength = 2;
    private const int AuthLength = 10;
    private const int Pbkdf2Rounds = 1000;

    private const ushort DosDate1980 = 0x0021;

    /// <summary>写入一个「Deflate 压缩 + WinZip AES-256」条目（对应 hashcat <c>-m 13600</c>）</summary>
    public static void CreateDeflateAes(string path, string entryName, byte[] plaintext, string password, byte[] salt)
    {
        if (salt.Length != SaltLength)
        {
            throw new ArgumentException($"盐必须为 {SaltLength} 字节", nameof(salt));
        }

        byte[] packed = Deflate(plaintext);
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

        // WinZip 规定 PBKDF2 输出 2×keyLen + 2 字节：前 2×keyLen 拆成 encKey ‖ authKey，
        // 最后的 2 字节就是 password verification value。少要这 2 字节再「取尾部」是错的——
        // PBKDF2 是块式的，截断到 64 字节与取第 65/66 字节得到的是不同数据。
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
            passwordBytes, salt, Pbkdf2Rounds, HashAlgorithmName.SHA1, KeyLength * 2 + VerifierLength);

        byte[] encKey = derived.AsSpan(0, KeyLength).ToArray();
        byte[] authKey = derived.AsSpan(KeyLength, KeyLength).ToArray();
        byte[] verifier = derived.AsSpan(KeyLength * 2, VerifierLength).ToArray();

        byte[] cipher = AesCtr(packed, encKey);
        byte[] auth = HMACSHA1.HashData(authKey, cipher).AsSpan(0, AuthLength).ToArray();

        byte[] name = Encoding.ASCII.GetBytes(entryName);

        // extra field 0x9901：version(2) + "AE"(2) + strength(1) + actualMethod(2)
        const int ExtraLength = 4 + 7;
        byte[] extra = new byte[ExtraLength];
        BinaryPrimitives.WriteUInt16LittleEndian(extra, 0x9901);
        BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(2), 7);
        BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(4), AesVendorVersion);
        extra[6] = (byte)'A';
        extra[7] = (byte)'E';
        extra[8] = Strength256;
        BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(9), 8);  // actual method = deflate

        int packedLength = SaltLength + VerifierLength + cipher.Length + AuthLength;

        using var output = new MemoryStream();

        WriteUInt32(output, LocalHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodAes);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);

        // AE-2：CRC 与「压缩后大小」在本地头里是 0，真实值在中央目录；
        // 但 hashcat 与大多数解析器从本地头取大小，所以这里两边写一致，避免读方各自猜
        WriteUInt32(output, 0);
        WriteUInt32(output, (uint)packedLength);
        WriteUInt32(output, (uint)plaintext.Length);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, (ushort)extra.Length);
        output.Write(name);
        output.Write(extra);

        output.Write(salt);
        output.Write(verifier);
        output.Write(cipher);
        output.Write(auth);

        uint centralDirectoryOffset = (uint)output.Length;
        WriteUInt32(output, CentralHeaderSignature);
        WriteUInt16(output, Version);
        WriteUInt16(output, Version);
        WriteUInt16(output, FlagEncrypted);
        WriteUInt16(output, MethodAes);
        WriteUInt16(output, 0);
        WriteUInt16(output, DosDate1980);
        WriteUInt32(output, 0);
        WriteUInt32(output, (uint)packedLength);
        WriteUInt32(output, (uint)plaintext.Length);
        WriteUInt16(output, (ushort)name.Length);
        WriteUInt16(output, (ushort)extra.Length);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt16(output, 0);
        WriteUInt32(output, 0);
        WriteUInt32(output, 0);
        output.Write(name);
        output.Write(extra);

        uint centralDirectorySize = (uint)output.Length - centralDirectoryOffset;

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
    /// WinZip 的 AES 是 CTR 模式，但计数器是<b>整个 16 字节块的小端整数</b>（从 1 开始递增），
    /// 不是 TLS 那种「前 8 字节固定 + 后 8 字节递增」。
    /// </summary>
    private static byte[] AesCtr(byte[] data, byte[] key)
    {
        byte[] output = new byte[data.Length];
        using Aes aes = Aes.Create();
        aes.Key = key;

        Span<byte> counter = stackalloc byte[16];
        Span<byte> keystream = stackalloc byte[16];
        ulong block = 0;

        for (int offset = 0; offset < data.Length; offset += 16)
        {
            block++;
            counter.Clear();
            BinaryPrimitives.WriteUInt64LittleEndian(counter, block);
            _ = aes.EncryptEcb(counter, keystream, PaddingMode.None);

            int chunk = Math.Min(16, data.Length - offset);
            for (int i = 0; i < chunk; i++)
            {
                output[offset + i] = (byte)(data[offset + i] ^ keystream[i]);
            }
        }

        return output;
    }

    private static byte[] Deflate(byte[] data)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(data);
        }

        return buffer.ToArray();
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
