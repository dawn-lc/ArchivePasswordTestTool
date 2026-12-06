using System.Security.Cryptography;
using System.Text;
using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// hash 导出器测试。
/// <para>
/// 这里的断言不是「我们的实现符不符合自己的预期」，而是<b>与 7z2hashcat 2.0 的输出逐字段对齐</b>——
/// 导出器写错一位，hashcat 不会报错，只会跑完字典说没找到，与「密码不在字典里」完全无法区分。
/// 所以必须有一个外部权威作为标定源；这个标定源就是 <c>7z2hashcat64-2.0.exe</c> 的实际输出。
/// </para>
/// <para>
/// 每条参照都记录了完整字段（类型 / KDF 次数 / 盐 / IV / CRC / 密文长度 / 解密长度 / CRC 覆盖长度 / coder 属性）
/// 以及密文的 SHA-256。只比字段不比密文是不够的：字段对而密文偏移错位，hashcat 同样跑不出结果。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class HashcatExportTests(TestDataFixture fx, ITestOutputHelper output)
{
    /// <summary>7z 导出串按 <c>$</c> 拆分后的字段数（含签名前的空串，以及末尾的 coder 属性）</summary>
    private const int SevenZipFieldCount = 14;

    [Theory]
    // 普通单文件 7z（LZMA2）
    [InlineData("Secret.7z", "2", "44487a70d5c8e08248332ec90935578c", 2612501852u, 51216, 51207, "51200", "08",
        "45ac83a2ff79541e724274c1301887f98cf2248253c7bb0995480afe8704117c")]
    // -mhe（加密文件名）：导出的是加密头流本身，类型退化成 Copy
    [InlineData("SecretHeader.7z", "0", "b4510e3b6a9b70825035ae7f18356213", 1948600843u, 144, 130, null, null,
        "95ec18fd471ca2262e2db98ca779707c26dd663f1db86806ba21a374c610d4dc")]
    // SFX：签名偏移非 0，打包流位置必须按实际偏移换算
    [InlineData("SecretSfx.exe", "2", "3f7d34fd30836989f59532a8718dbe6a", 2612501852u, 51216, 51207, "51200", "08",
        "2a02a144f3f76a00a89643a09ffa46693693f6dcedd05df7093f66587c353a4b")]
    // SFX + -mhe
    [InlineData("SecretSfxHeader.exe", "0", "b7143522e6c1a43f2fc3eec2b89b7bf6", 907769913u, 144, 130, null, null,
        "a685d0e91861d632b0013e22c7cae02ea174904d07af7dff0d47fd8b1f3f59f4")]
    public void SevenZipExportMatchesSevenZip2Hashcat(
        string fileName,
        string expectedType,
        string expectedIv,
        uint expectedCrc,
        int expectedPackedLength,
        int expectedDecryptedLength,
        string? expectedCrcLength,
        string? expectedCoderAttributes,
        string expectedCipherSha256)
    {
        string path = fx.Archive(fileName);

        HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormat7z));

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.SevenZip, export.Mode);

        string hashLine = Assert.IsType<string>(export.HashLine);
        string[] fields = hashLine.Split('$');

        // 类型 0（Copy）不写末尾的「CRC 覆盖长度 / coder 属性」两段，所以只有 12 个字段
        Assert.Equal(expectedType == "0" ? 12 : SevenZipFieldCount, fields.Length);
        Assert.Equal(string.Empty, fields[0]);
        Assert.Equal("7z", fields[1]);

        Assert.Equal(expectedType, fields[2]);
        Assert.Equal("19", fields[3]);                               // 2^19 次 KDF
        Assert.Equal("0", fields[4]);                                // 这四份样本都没有盐
        Assert.Equal(string.Empty, fields[5]);
        Assert.Equal("16", fields[6]);
        Assert.Equal(expectedIv, fields[7]);
        Assert.Equal(expectedCrc.ToString(), fields[8]);
        Assert.Equal(expectedPackedLength.ToString(), fields[9]);
        Assert.Equal(expectedDecryptedLength.ToString(), fields[10]);

        byte[] cipher = Convert.FromHexString(fields[11]);
        Assert.Equal(expectedPackedLength, cipher.Length);
        Assert.Equal(expectedCipherSha256, Convert.ToHexStringLower(SHA256.HashData(cipher)));

        // 类型 0（Copy）不写后面两段；其余类型必须有
        if (expectedType != "0")
        {
            Assert.Equal(expectedCrcLength, fields[12]);
            Assert.Equal(expectedCoderAttributes, fields[13]);
        }
        else
        {
            // 越界访问会直接抛异常，这里显式断言「确实没有这两段」
            Assert.Equal(12, fields.Length);
        }

        output.WriteLine($"{fileName}: cipher={cipher.Length}B crc={fields[8]} fields={fields.Length}");
    }

    /// <summary>-mhe 的归档应该被标记成「规范化过」，否则用户会以为拿到的是整包数据流的 hash</summary>
    [Fact]
    public void EncodedHeaderExportReportsNormalization()
    {
        string path = fx.Archive("SecretHeader.7z");

        HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormat7z));

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatExportStatus.Normalized, export.Status);
        Assert.Contains(export.Normalizations, note => note.Contains("-mhe", StringComparison.Ordinal));
    }

    /// <summary>未加密的归档没有密码可找，必须明确拒绝而不是导出一份「跑不出结果」的 hash</summary>
    [Fact]
    public void UnencryptedSevenZipIsRefused()
    {
        string path = fx.Archive("MultiPlain.7z");

        HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormat7z));

        Assert.False(export.IsSupported);
        Assert.Equal(HashcatUnsupportedReason.NotEncrypted, export.Reason);
        Assert.Null(export.HashLine);
    }

    /// <summary>
    /// RAR5 导出。断言方式与 7z 不同：RAR5 的串只有四个字段，没有密文，所以要验证的是
    /// <b>「把串里的物料按 hashcat 的算法重算一遍，能得到串里那个校验值」</b>——
    /// 这恰好就是 hashcat 在 GPU 上做的事，也就是我们能做的最强验证。
    /// </summary>
    [Fact]
    public void Rar5ExportCarriesMaterialThatReproducesThePasswordCheck()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttHashcatRar5{Guid.NewGuid():N}.rar");
        const string password = "Correct123!";
        byte[] salt = Enumerable.Range(0x40, 16).Select(v => (byte)v).ToArray();
        byte[] iv = Enumerable.Range(0x80, 16).Select(v => (byte)v).ToArray();

        Rar5ArchiveWriter.Create(path, new Rar5WriterOptions
        {
            EntryName = "probe.bin",
            Plaintext = Encoding.ASCII.GetBytes("hashcat rar5 export probe"),
            Password = password,
            DataSalt = salt,
            DataIv = iv,
            IncludePswCheck = true,
            KdfCount = 12,
        });

        try
        {
            HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormatRar5));

            Assert.True(export.IsSupported, export.Detail);
            Assert.Equal(HashcatMode.Rar5, export.Mode);

            string[] fields = Assert.IsType<string>(export.HashLine).Split('$');

            // $rar5$16$<salt>$<kdf>$<iv>$8$<pswcheck>
            Assert.Equal(8, fields.Length);
            Assert.Equal(string.Empty, fields[0]);
            Assert.Equal("rar5", fields[1]);
            Assert.Equal("16", fields[2]);
            Assert.Equal(Convert.ToHexStringLower(salt), fields[3]);
            Assert.Equal("12", fields[4]);
            Assert.Equal(Convert.ToHexStringLower(iv), fields[5]);
            Assert.Equal("8", fields[6]);

            // 关键：按 unrar 的算法重算校验值，必须等于串里的那 8 字节
            Assert.Equal(
                Convert.ToHexStringLower(Rar5ArchiveWriter.ComputePswCheck(password, salt, iv, 12)),
                fields[7]);

            output.WriteLine($"hash={export.HashLine}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>没有 PswCheck 的 RAR5 只能靠解数据判错，hashcat 的 13000 无从判定，必须明确拒绝</summary>
    [Fact]
    public void Rar5WithoutPswCheckIsRefused()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttHashcatRar5NoCheck{Guid.NewGuid():N}.rar");

        Rar5ArchiveWriter.CreateStoredEncrypted(
            path,
            "probe.bin",
            Encoding.ASCII.GetBytes("hashcat rar5 no pswcheck probe"),
            "Correct123!",
            salt: Enumerable.Range(0x40, 16).Select(v => (byte)v).ToArray(),
            iv: Enumerable.Range(0x80, 16).Select(v => (byte)v).ToArray());

        try
        {
            HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormatRar5));

            Assert.False(export.IsSupported);
            Assert.Equal(HashcatUnsupportedReason.MissingChecksum, export.Reason);
            Assert.Null(export.HashLine);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 归档信息由测试自己拼装：导出器只依赖「格式 + 起始偏移 + 是否加密」，
    /// 不需要为此打开 7z.dll，这让测试在没有原生依赖的环境里也能跑。
    /// </summary>
    private static ArchiveInfo CreateInfo(string archivePath, Guid format)
    {
        var (detected, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

        return new ArchiveInfo
        {
            Type = format == Guid.Empty ? detected : format,
            SignatureOffset = signatureOffset,
            IsEncrypted = !Path.GetFileName(archivePath).Contains("Plain", StringComparison.OrdinalIgnoreCase),
        };
    }
}
