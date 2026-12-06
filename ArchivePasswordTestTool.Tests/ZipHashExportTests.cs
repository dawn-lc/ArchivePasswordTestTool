using System.Text;
using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// ZIP 导出器的结构断言。
/// <para>
/// 这里只锁「串的形状」与「模式选择」，不依赖 hashcat：字段错一位时 hashcat 不会报错，
/// 只会跑完字典说没找到，因此能离线检查的部分必须全部离线检查。
/// 真 hashcat 能破解的标定见 <see cref="HashcatCalibrationTests"/>。
/// </para>
/// <para>
/// 必须归入 <see cref="TestDataCollection"/>：样本是测试前现生成的，不声明依赖就会
/// 在全新 checkout 上抢在生成之前去读（实测拿不到文件，而且失败会被格式检测缓存记住）。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class ZipHashExportTests(TestDataFixture fx)
{
    private HashcatExport Export(string archiveName)
    {
        string path = fx.Archive(archiveName);

        // 归档信息由测试自己拼装：导出器只依赖「格式 + 起始偏移 + 是否加密」，
        // 不需要为此打开 7z.dll，测试因此不依赖原生环境
        var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(path);

        var info = new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormatZip,
            SignatureOffset = signatureOffset,
            IsEncrypted = true,
        };

        using var stream = File.OpenRead(path);
        return ZipHashExporter.TryExport(stream, info.SignatureOffset);
    }

    /// <summary>Store + ZipCrypto 必须用 17210（不是 17200），否则 hashcat 会按 deflate 解而失败</summary>
    [Fact]
    public void StoredZipUsesUncompressedMode()
    {
        HashcatExport export = Export("SecretZip.zip");

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.ZipStored, export.Mode);
        Assert.Equal(17210, export.Mode.Number());

        Assert.NotNull(export.HashLine);
        Assert.StartsWith("$pkzip2$", export.HashLine, StringComparison.Ordinal);
        Assert.EndsWith("*$/pkzip2$", export.HashLine, StringComparison.Ordinal);
    }

    /// <summary>
    /// 字段布局：<c>$pkzip2$1*1*2*0*压缩后*原始*CRC*偏移*附加偏移*压缩方法*数据长*CRC高16位*DOS时间*密文*$</c>
    /// </summary>
    [Fact]
    public void StoredZipHashLineHasExpectedFieldLayout()
    {
        HashcatExport export = Export("SecretZip.zip");
        string line = export.HashLine!;

        // 去掉前后的 $pkzip2$ 标记后按 * 切分
        string body = line["$pkzip2$".Length..^"*$/pkzip2$".Length];
        string[] fields = body.Split('*');

        Assert.Equal(14, fields.Length);

        Assert.Equal("1", fields[0]);   // hash_count
        Assert.Equal("1", fields[1]);   // checksum_size
        Assert.Equal("2", fields[2]);   // data_type_enum
        Assert.Equal("0", fields[3]);   // magic_type_enum
        Assert.Equal("0", fields[9]);   // compression_type = store
        Assert.Equal(4, fields[11].Length); // checksum_from_crc（%04x）
        Assert.Equal(4, fields[12].Length); // checksum_from_timestamp（DOS 时间 %04x）
        Assert.Equal(fields[4], fields[10]); // data_length == compressed_length
    }

    /// <summary>密文必须是完整的加密数据（ZipCrypto 是流密码，缺一块就无法算 CRC）</summary>
    [Fact]
    public void StoredZipCipherIsComplete()
    {
        HashcatExport export = Export("SecretZip.zip");
        string body = export.HashLine!["$pkzip2$".Length..^"*$/pkzip2$".Length];
        string[] fields = body.Split('*');

        int compressedLength = Convert.ToInt32(fields[4], 16);
        string cipherHex = fields[13];

        Assert.Equal(compressedLength * 2, cipherHex.Length);
    }

    /// <summary>未加密的 ZIP 必须明确拒绝，而不是导出一个验证不了的空串</summary>
    [Fact]
    public void PlainZipIsRejected()
    {
        string path = Path.Combine(Path.GetTempPath(), $"aptt-plain-{Guid.NewGuid():N}.zip");

        try
        {
            File.WriteAllBytes(path, Convert.FromBase64String("UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA=="));

            using var stream = File.OpenRead(path);
            HashcatExport export = ZipHashExporter.TryExport(stream, 0);

            Assert.False(export.IsSupported);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// data descriptor 条目必须能导出：本地头里的大小是 0，但中央目录给了权威值。
    /// <para>
    /// 这里验证的是「不因为 bit 3 就拒收」，字段正确性由 <see cref="HashcatCalibrationTests"/> 里的
    /// 真 hashcat 标定负责——字段错位时本测试照样通过。
    /// </para>
    /// </summary>
    [Fact]
    public void DataDescriptorEntryIsExported()
    {
        string path = Path.Combine(Path.GetTempPath(), $"aptt-descriptor-{Guid.NewGuid():N}.zip");
        byte[] plaintext = CreatePayload();

        try
        {
            Infrastructure.ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(
                path, "probe.bin", plaintext, Encoding.ASCII.GetBytes("Correct123!"));

            using var stream = File.OpenRead(path);
            HashcatExport export = ZipHashExporter.TryExport(stream, 0);

            Assert.True(export.IsSupported, export.Detail);
            Assert.Equal(HashcatMode.ZipStored, export.Mode);
            AssertCipherMatchesPackedSize(export);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>ZIP64 条目同理：<c>0xFFFFFFFF</c> 占位已由中央目录的 <c>0x0001</c> extra 解出真值</summary>
    [Fact]
    public void Zip64EntryIsExported()
    {
        string path = Path.Combine(Path.GetTempPath(), $"aptt-zip64-{Guid.NewGuid():N}.zip");
        byte[] plaintext = CreatePayload();

        try
        {
            Infrastructure.Zip64ArchiveWriter.CreateZip64StoredCrypto(
                path, "probe.bin", plaintext, Encoding.ASCII.GetBytes("Correct123!"));

            using var stream = File.OpenRead(path);
            HashcatExport export = ZipHashExporter.TryExport(stream, 0);

            Assert.True(export.IsSupported, export.Detail);
            Assert.Equal(HashcatMode.ZipStored, export.Mode);
            AssertCipherMatchesPackedSize(export);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static byte[] CreatePayload()
        => Enumerable.Range(0, 2048).Select(v => (byte)(v * 7 + 3)).ToArray();

    /// <summary>压缩后大小字段与实际写出的密文长度必须一致，否则 hashcat 会按错长度切数据</summary>
    private static void AssertCipherMatchesPackedSize(HashcatExport export)
    {
        string body = export.HashLine!["$pkzip2$".Length..^"*$/pkzip2$".Length];
        string[] fields = body.Split('*');

        int compressedLength = Convert.ToInt32(fields[4], 16);

        Assert.Equal(compressedLength * 2, fields[13].Length);
        Assert.Equal(fields[4], fields[10]);
    }
}
