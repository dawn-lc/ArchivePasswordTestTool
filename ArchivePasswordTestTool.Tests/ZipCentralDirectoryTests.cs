using System.Text;
using ArchivePasswordTestTool.Proof;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// ZIP 中央目录解析：消除「data descriptor / ZIP64 条目定位不了」这个在线共享盲点。
/// <para>
/// 盲点原文（<c>docs/ONLINE-SHARE-PROOF.md</c> §3.3）：ZIP 里首个加密条目之前若有
/// 「未加密且大小未知」的条目，后面的条目定位不了，只能不提交。
/// 而这类归档不是边角料——浏览器下载、<c>System.IO.Compression.ZipArchive</c> 的流式用法、
/// 一堆 Node.js 库都默认写 data descriptor。
/// </para>
/// <para>
/// 中央目录在文件尾部，把这类条目的真实大小、偏移、CRC 一次给全，因此它们可以被正常提交。
/// 断言分两层：结构层验证解析出的字段，端到端层验证同一条路径上的 ZIP 快筛也能用上它们。
/// </para>
/// </summary>
public sealed class ZipCentralDirectoryTests
{
    private const string CorrectPassword = "Correct123!";

    private static readonly byte[] PasswordBytes = Encoding.ASCII.GetBytes(CorrectPassword);

    /// <summary>
    /// data descriptor 条目的本地头里 CRC 与大小都是 0，中央目录必须给出真值。
    /// </summary>
    [Fact]
    public void DataDescriptorEntryGetsRealSizesFromCentralDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZipCd{Guid.NewGuid():N}.zip");
        byte[] plaintext = CreateMp4LikePlaintext();

        try
        {
            ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(path, "Sample.mp4", plaintext, PasswordBytes);

            using var stream = File.OpenRead(path);
            List<ZipEntry> entries = ZipCentralDirectory.ReadEntries(stream, signatureOffset: 0);

            ZipEntry entry = Assert.Single(entries);

            Assert.True(entry.HasDataDescriptor, "样本必须真的置了 bit 3，否则这条测试测不到目标");
            Assert.Equal(plaintext.Length, entry.UnpackedSize);
            Assert.Equal(ZipCryptoCipher.HeaderLength + plaintext.Length, entry.PackedSize);
            Assert.NotEqual(0u, entry.Crc32);
            Assert.Equal(0, entry.HeaderOffset);

            // 数据区应该正好是「加密头 + 密文」，偏移算错的话后续读取会拿到错字节
            stream.Position = entry.DataOffset;
            byte[] first = new byte[ZipCryptoCipher.HeaderLength];
            Assert.Equal(first.Length, stream.ReadAtLeast(first, first.Length, throwOnEndOfStream: false));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 本地头顺序扫描在 data descriptor 条目上必然停下（跳不过数据区），
    /// 但统一入口必须仍然拿得到条目——它优先走中央目录。
    /// </summary>
    [Fact]
    public void UnifiedReaderFallsBackToCentralDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZipCd{Guid.NewGuid():N}.zip");

        try
        {
            ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(
                path, "Sample.mp4", CreateMp4LikePlaintext(), PasswordBytes);

            using var stream = File.OpenRead(path);
            List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset: 0);

            Assert.Single(entries);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// ZIP64 条目的大小字段是 <c>0xFFFFFFFF</c> 占位，真值在 <c>0x0001</c> extra 里。
    /// 解析器必须解出真值，且不能把占位值当大小（那样会算出负数或读到文件尾之外）。
    /// </summary>
    [Fact]
    public void Zip64EntryGetsRealSizesFromCentralDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZip64{Guid.NewGuid():N}.zip");
        byte[] plaintext = CreateMp4LikePlaintext();

        try
        {
            Zip64ArchiveWriter.CreateZip64StoredCrypto(path, "Sample.mp4", plaintext, PasswordBytes);

            using var stream = File.OpenRead(path);
            List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset: 0);

            ZipEntry entry = Assert.Single(entries);

            Assert.True(entry.SizesFromCentralDirectory, "ZIP64 的真值只能来自中央目录，标志必须为真");
            Assert.Equal(plaintext.Length, entry.UnpackedSize);
            Assert.Equal(ZipCryptoCipher.HeaderLength + plaintext.Length, entry.PackedSize);
            Assert.NotEqual(0u, entry.Crc32);

            // 数据区起点 + 大小必须正好落在中央目录之前，多一字节少一字节都说明 extra 解错了
            Assert.True(entry.DataOffset + entry.PackedSize <= stream.Length);
            stream.Position = entry.DataOffset + entry.PackedSize;
            Span<byte> next = stackalloc byte[4];
            Assert.Equal(next.Length, stream.ReadAtLeast(next, next.Length, throwOnEndOfStream: false));
            Assert.Equal(0x02014B50u, System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(next));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 没有中央目录时（包被裁掉尾部）仍能退回本地头顺序扫描——不能因为新路径而丢掉旧能力。
    /// </summary>
    [Fact]
    public void ArchiveWithoutCentralDirectoryStillScans()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZipCd{Guid.NewGuid():N}.zip");

        try
        {
            ZipCryptoArchiveWriter.CreateStoredCrypto(
                path, "Sample.mp4", CreateMp4LikePlaintext(), PasswordBytes);

            // 砍掉中央目录与 EOCD：只剩签名 + 本地头 + 数据
            byte[] full = File.ReadAllBytes(path);
            byte[] truncated = CutCentralDirectory(full);
            File.WriteAllBytes(path, truncated);

            using var stream = File.OpenRead(path);
            List<ZipEntry> entries = ZipEntryReader.ReadEntries(stream, signatureOffset: 0);

            Assert.Single(entries);
            Assert.Equal("Sample.mp4", entries[0].Name);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 端到端：data descriptor 的 ZIP 现在能被在线共享的材料提取器接受（此前直接返回 null）。
    /// </summary>
    [Fact]
    public void ProofMaterialCanBeReadFromDataDescriptorArchive()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZipCd{Guid.NewGuid():N}.zip");

        try
        {
            ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(
                path, "Sample.mp4", CreateMp4LikePlaintext(), PasswordBytes);

            ProofMaterial? material = ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormatZip, signatureOffset: 0);

            Assert.NotNull(material);
            Assert.Equal(ProofFormat.ZipCrypto, material!.Format);
            Assert.NotEmpty(material.Sample);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 端到端：data descriptor 的条目现在也能走快筛。
    /// 校验字节必须取 DOS 时间高字节（规范如此），取错会让正确密码永远不命中。
    /// </summary>
    [Fact]
    public void FastFilterHandlesDataDescriptorEntry()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttZipCd{Guid.NewGuid():N}.zip");

        try
        {
            ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(
                path, "Sample.mp4", CreateMp4LikePlaintext(), PasswordBytes);

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormatZip,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };

            var probe = ZipCryptoProbe.TryCreate(path, info);

            Assert.NotNull(probe);
            Assert.Equal(PasswordProbeResult.Match, probe!.Probe(CorrectPassword));
            Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>去掉从「中央目录签名」到文件末尾的全部内容</summary>
    private static byte[] CutCentralDirectory(byte[] archive)
    {
        for (int i = archive.Length - 22; i >= 0; i--)
        {
            // 0x02014B50 小端字节序
            if (archive[i] == 0x50 && archive[i + 1] == 0x4B && archive[i + 2] == 0x01 && archive[i + 3] == 0x02)
            {
                return archive.AsSpan(0, i).ToArray();
            }
        }

        return archive;
    }

    private static byte[] CreateMp4LikePlaintext()
    {
        byte[] plaintext = new byte[2048];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(plaintext, 0x18);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(plaintext, 4);
        Encoding.ASCII.GetBytes("isom").CopyTo(plaintext, 8);
        for (int i = 12; i < plaintext.Length; i++)
        {
            plaintext[i] = (byte)(i * 7 + 3);
        }

        return plaintext;
    }
}
