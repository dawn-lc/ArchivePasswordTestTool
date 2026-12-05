using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Xunit.Abstractions;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// RAR4 <c>-hp</c>（头部与数据都加密）的实测标定。
/// <para>
/// WinRAR 7 已不支持 <c>-ma4</c>（<c>Rar.exe a -ma4 …</c> 报 <c>ERROR: Unknown option: ma4</c>），
/// 拿不到官方样本，所以样本由 <see cref="Rar4ArchiveWriter.CreateHeaderEncrypted"/> 按 UnRAR 源码布局合成。
/// 布局的独立性由外部保证：同一份存档交给 7-Zip 26.00 与 WinRAR 7.21 都能用同一密码解开，
/// 错误密码则在<b>头部阶段</b>被拒（7-Zip：<c>Cannot open encrypted archive</c>；WinRAR：<c>Checksum error in the encrypted file</c>）。
/// </para>
/// </summary>
public sealed class Rar4HeaderEncryptionTests(ITestOutputHelper output)
{
    private const string Password = "Secret123";

    /// <summary>
    /// 服务端要做的链式解密：主头之后逐个「8 字节盐 ‖ align16(HeadSize) 密文」，
    /// 每块独立派生密钥、独立验 HEAD_CRC。
    /// </summary>
    [Fact]
    public void ChainWalkValidatesTwoHeaders()
    {
        byte[] archive = CreateSample();

        ChainWalkResult result = ChainWalk(archive, Password);

        Assert.Equal(2, result.HeadersValidated);
        Assert.Equal(new byte[] { 0x74, 0x7B }, result.Types);
        Assert.Equal(archive.Length, result.EndPosition);
        output.WriteLine($"headers={result.HeadersValidated} types={string.Join(',', result.Types.Select(t => $"0x{t:x2}"))} end={result.EndPosition}/{archive.Length}");

        // 同一串材料在错密码下必须一个头都验不过
        Assert.Equal(0, ChainWalk(archive, "WrongPass").HeadersValidated);
    }

    /// <summary>
    /// 单头判据由三部分组成：16 位 HEAD_CRC + 类型取值 + HeadSize 落在窗口内。
    /// 这里测后两项在随机字节下的命中概率，CRC 项单独测（<see cref="MeasureHeadCrcGate"/>）。
    /// </summary>
    [Fact]
    public void MeasureSingleHeaderGate()
    {
        const int trials = 2_000_000;
        int typeHits = 0;
        int sizeHits = 0;
        var random = new Random(20261106);
        byte[] buffer = new byte[16];

        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            byte type = buffer[2];
            if (type is 0x74 or 0x7A or 0x7B)
            {
                typeHits++;
            }

            int headSize = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(5));
            if (headSize is >= 32 and < 512)
            {
                sizeHits++;
            }
        }

        double typeBits = -Math.Log2((double)typeHits / trials);
        double sizeBits = -Math.Log2((double)sizeHits / trials);
        output.WriteLine($"typeHits={typeHits}/{trials} -> {typeBits:F2} bits");
        output.WriteLine($"sizeHits={sizeHits}/{trials} -> {sizeBits:F2} bits");
        output.WriteLine($"singleHeader={16 + typeBits + sizeBits:F2} bits");

        Assert.InRange(typeBits, 6.0, 6.7);    // 3/256 = 2^-6.42
        Assert.InRange(sizeBits, 7.0, 7.5);    // 480/65536 = 2^-7.09
    }

    /// <summary>
    /// HEAD_CRC 的实测命中率：固定 headSize、随机内容，200k 次应命中约 3 次（2^-16）。
    /// </summary>
    [Fact]
    public void MeasureHeadCrcGate()
    {
        const int trials = 200_000;
        const int headSize = 50;
        var random = new Random(20261107);
        byte[] header = new byte[headSize];
        int hits = 0;

        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(header);
            ushort stored = BinaryPrimitives.ReadUInt16LittleEndian(header);
            ushort computed = (ushort)Crc32.Compute(header.AsSpan(2, headSize - 2));
            if (stored == computed)
            {
                hits++;
            }
        }

        output.WriteLine($"crcHits={hits}/{trials}");
        Assert.InRange(hits, 0, 12);
    }

    private static byte[] CreateSample()
    {
        string path = Path.Combine(Path.GetTempPath(), "aptt-rar4hp-sample.rar");
        byte[] plaintext = Encoding.ASCII.GetBytes("ArchivePasswordTestTool rar4 header encryption probe payload.");
        Rar4ArchiveWriter.CreateHeaderEncrypted(path, "sample.bin", plaintext, Password, 0x3C);
        return File.ReadAllBytes(path);
    }

    private sealed record ChainWalkResult(int HeadersValidated, List<byte> Types, int EndPosition);

    private static ChainWalkResult ChainWalk(byte[] archive, string password)
    {
        byte[] passwordBytes = Encoding.Unicode.GetBytes(password);
        var types = new List<byte>();

        // 签名 7 字节 + 主头（明文，含 MHD_PASSWORD）
        int mainHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(archive.AsSpan(7 + 5));
        int position = 7 + mainHeaderSize;

        for (int guard = 0; guard < 8; guard++)
        {
            if (position + 8 + 16 > archive.Length)
            {
                break;
            }

            byte[] salt = archive[position..(position + 8)];
            byte[] key = new byte[16];
            byte[] iv = new byte[16];
            Rar4KeyDerivation.DeriveKey(passwordBytes, salt, key, iv);

            // 头长写在密文里，所以先解一块拿到 HeadSize
            byte[] firstBlock = Decrypt(archive[(position + 8)..(position + 8 + 16)], key, iv);
            int headSize = BinaryPrimitives.ReadUInt16LittleEndian(firstBlock.AsSpan(5));
            if (headSize < 7)
            {
                break;
            }

            int padded = (headSize + 15) / 16 * 16;
            if (position + 8 + padded > archive.Length)
            {
                break;
            }

            byte[] header = padded == 16 ? firstBlock : Decrypt(archive[(position + 8)..(position + 8 + padded)], key, iv);
            ushort storedCrc = BinaryPrimitives.ReadUInt16LittleEndian(header);
            ushort computedCrc = (ushort)Crc32.Compute(header.AsSpan(2, headSize - 2));
            if (storedCrc != computedCrc)
            {
                break;
            }

            byte type = header[2];
            types.Add(type);

            if (type == 0x7B)
            {
                position += 8 + padded;
                break;
            }

            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(3));

            // 与 UnRAR 一致：文件/服务头的 DataSize 无条件存在；其余类型看 LHD_LONG_BLOCK
            bool hasDataSize = type is 0x74 or 0x7A || (flags & 0x8000) != 0;
            int dataSize = hasDataSize ? (int)BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(7)) : 0;
            position += 8 + padded + dataSize;
        }

        return new ChainWalkResult(types.Count, types, position);
    }

    private static byte[] Decrypt(byte[] cipher, byte[] key, byte[] iv)
    {
        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        aes.IV = iv;
        using ICryptoTransform decryptor = aes.CreateDecryptor();
        return decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
    }
}
