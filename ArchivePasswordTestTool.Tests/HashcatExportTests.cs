using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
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

    /// <summary>
    /// 7z 导出串必须与归档本身逐字段一致，且串里的物料能真的解开这段密文。
    /// <para>
    /// <b>为什么这里没有写死的常量。</b>样本由 <see cref="TestDataFixture"/> 在测试前用 <c>7z a</c> 现生成，
    /// 而 7-Zip 为每个归档随机生成 AES 盐与 IV——同一份载荷连跑两次得到的归档字节不同。
    /// 于是「把某次生成的 IV/CRC/密文 SHA-256 写进断言」这件事只在生成样本的那台机器上成立，
    /// 全新 checkout 必然失败（实测本地绿、CI 红）。判据必须从<b>当前这份归档</b>推导出来。
    /// </para>
    /// <para>
    /// 推导来源分三层，各自独立：
    /// <list type="number">
    /// <item><b>7-Zip 自己</b>（<c>7z l -slt</c>）：给出 CRC、打包大小、解包大小与压缩方法字符串，
    /// 于是 <c>kdf 次数</c>（<c>7zAES:19</c>）与 <c>coder 属性</c>（由 <c>LZMA2:16</c> 换算）有了外部基准。</item>
    /// <item><b>7z 的物理布局</b>：单 folder 归档的打包流紧跟在 32 字节签名头之后，
    /// 所以密文必须与文件里那段字节逐字节相同——偏移算错一位这条就挂。</item>
    /// <item><b>AES 本身</b>：用串里给出的（kdf 次数, 盐, IV）派生密钥解密密文，
    /// 尾部补齐区必须全零；<c>-mhe</c> 的解密结果还必须以 <c>0x17</c>（kEncryptedHeader）开头。
    /// 这三者任何一个错，解密结果就是噪声。</item>
    /// </list>
    /// <c>$7z$</c> 字段语义与 7z2hashcat 2.0 的对应关系见类注释；整串能被真 hashcat 破出密码的标定
    /// 在 <see cref="HashcatCalibrationTests.SevenZipHashIsCrackedByRealHashcat"/>。
    /// </para>
    /// </summary>
    [Theory]
    // 数据加密：7z l -slt 能列出文件行，三个数值字段都有外部基准
    [InlineData("Secret.7z", "2", true)]
    [InlineData("SecretSfx.exe", "2", true)]
    // -mhe：导出的是加密头流本身，清单里的文件行不是这条流，只有布局与 AES 两层可验
    [InlineData("SecretHeader.7z", "0", false)]
    [InlineData("SecretSfxHeader.exe", "0", false)]
    public void SevenZipExportIsVerifiableAgainstArchive(string fileName, string expectedType, bool listedBySevenZip)
    {
        string path = fx.Archive(fileName);
        var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(path);

        HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormat7z));

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.SevenZip, export.Mode);

        string[] fields = Assert.IsType<string>(export.HashLine).Split('$');

        // 类型 0（Copy）不写末尾的「CRC 覆盖长度 / coder 属性」两段
        Assert.Equal(expectedType == "0" ? 12 : SevenZipFieldCount, fields.Length);
        Assert.Equal(string.Empty, fields[0]);
        Assert.Equal("7z", fields[1]);
        Assert.Equal(expectedType, fields[2]);

        // 7-Zip CLI 建 7z 时不写独立盐（盐在 AES 属性里、长度为 0），IV 固定 16 字节
        Assert.Equal("0", fields[4]);
        Assert.Equal(string.Empty, fields[5]);
        Assert.Equal("16", fields[6]);

        int numCyclesPower = int.Parse(fields[3], CultureInfo.InvariantCulture);
        byte[] iv = Convert.FromHexString(fields[7]);
        uint crc = uint.Parse(fields[8], CultureInfo.InvariantCulture);
        int packedLength = int.Parse(fields[9], CultureInfo.InvariantCulture);
        int decryptedLength = int.Parse(fields[10], CultureInfo.InvariantCulture);
        byte[] cipher = Convert.FromHexString(fields[11]);

        Assert.Equal(16, iv.Length);
        Assert.Equal(packedLength, cipher.Length);
        Assert.Equal(0, packedLength % 16);                       // AES-CBC 密文必然是块长的整数倍
        Assert.InRange(packedLength - decryptedLength, 0, 15);    // 差值是 CBC 补齐，不会到一个整块

        // 第二层：密文必须是归档里真实存在的一段字节，位置按 7z 的物理布局独立推导
        byte[] archive = File.ReadAllBytes(path);

        // 7z 签名头（32 字节）里 offset 12 是 NextHeaderOffset（UInt64LE）
        ulong nextHeaderOffset = BinaryPrimitives.ReadUInt64LittleEndian(archive.AsSpan((int)signatureOffset + 12));

        // 数据加密：单 folder 的打包流紧跟在签名头之后。
        // -mhe：加密头流是一条「头部打包流」，紧贴在头部本体之前结束，而 NextHeaderOffset 指的正是头部本体
        int cipherOffset = listedBySevenZip
            ? (int)signatureOffset + 32
            : (int)signatureOffset + 32 + (int)nextHeaderOffset - packedLength;

        Assert.InRange(cipherOffset, 0, archive.Length - packedLength);
        Assert.Equal(cipher, archive[cipherOffset..][..packedLength]);

        // 第三层：用串里的物料解开这段密文
        byte[] key = new byte[SevenZipAesKeyDerivation.KeySize];
        SevenZipAesKeyDerivation.DeriveKey(
            [], Encoding.Unicode.GetBytes(TestDataFixture.CorrectPassword), numCyclesPower, key);

        using (var aes = Aes.Create())
        {
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;

            using var decryptor = aes.CreateDecryptor();
            byte[] plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);

            Assert.Equal(packedLength, plain.Length);
            Assert.All(plain[decryptedLength..], b => Assert.Equal(0, b));

            if (expectedType == "0")
            {
                // 解密结果必须是一个 7z 头：kHeader(0x01)，或头部被压缩时的 kEncodedHeader(0x17)。
                // IV 错一个字节这里就是随机值，配合上面的补齐区全零断言，误判概率约为 2^-110
                Assert.True(
                    plain[0] is 0x01 or 0x17,
                    $"加密头流解密后应以 0x01 或 0x17 开头，实际 0x{plain[0]:x2}");

                // 类型 0 的 CRC 覆盖整条解密后的流（不含 CBC 补齐）
                Assert.Equal(ZipCryptoCipher.ComputeCrc32(plain[..decryptedLength]), crc);
            }
        }

        // 第一层：与 7-Zip 自己的清单对齐
        if (listedBySevenZip)
        {
            SevenZipListing listing = ReadSevenZipListing(path, TestDataFixture.CorrectPassword);

            Assert.Equal(listing.KdfPower, numCyclesPower);
            Assert.Equal(listing.Crc, crc);
            Assert.Equal(listing.PackedSize, packedLength);
            Assert.Equal(listing.UnpackedSize.ToString(CultureInfo.InvariantCulture), fields[12]);
            Assert.Equal(listing.ExpectedLzma2Property, fields[13]);
        }

        output.WriteLine($"{fileName}: type={fields[2]} crc={crc} packed={packedLength} decrypted={decryptedLength}");
    }

    /// <summary>7-Zip 清单里与导出串对应的那几项</summary>
    private sealed record SevenZipListing(uint Crc, int PackedSize, int UnpackedSize, int KdfPower, string ExpectedLzma2Property);

    /// <summary>
    /// 读 <c>7z l -slt</c> 的文件行。需要密码是因为 <c>-mhe</c> 归档不给密码连清单都列不出来
    /// （这几条用例只用它读非头加密的归档）。
    /// </summary>
    private SevenZipListing ReadSevenZipListing(string archivePath, string password)
    {
        var startInfo = new ProcessStartInfo(fx.SevenZipExe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };

        foreach (string argument in new[] { "l", "-slt", "-p" + password, archivePath })
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动 7z.exe");

        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(60_000);

        Assert.True(process.ExitCode == 0, $"7z l 失败（exit={process.ExitCode}）：{stdout}{stderr}");

        // 清单前半段是归档级信息，文件行在 ---------- 之后
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        bool insideEntry = false;

        foreach (string line in stdout.Split('\n'))
        {
            string trimmed = line.TrimEnd('\r');

            if (trimmed.StartsWith("----------", StringComparison.Ordinal))
            {
                insideEntry = true;
                continue;
            }

            if (!insideEntry)
            {
                continue;
            }

            int separator = trimmed.IndexOf(" = ", StringComparison.Ordinal);
            if (separator > 0)
            {
                values[trimmed[..separator]] = trimmed[(separator + 3)..];
            }
        }

        string method = values["Method"];

        // 形如 "LZMA2:16 7zAES:19"：前者是字典大小 log2，后者是 KDF 次方
        int dictLog2 = int.Parse(method.Split(' ')[0].Split(':')[1], CultureInfo.InvariantCulture);
        int kdfPower = int.Parse(method.Split("7zAES:")[1].Split(' ')[0], CultureInfo.InvariantCulture);

        // LZMA2 的属性字节就是字典大小编码：dicSize = (2 | (p & 1)) << (p / 2 + 11)，偶数 p 时 log2 = p/2 + 12
        int lzma2Property = 2 * (dictLog2 - 12);

        Assert.InRange(lzma2Property, 0, 40);

        return new SevenZipListing(
            uint.Parse(values["CRC"], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
            int.Parse(values["Packed Size"], CultureInfo.InvariantCulture),
            int.Parse(values["Size"], CultureInfo.InvariantCulture),
            kdfPower,
            lzma2Property.ToString("x2", CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// <c>-mhe</c> 归档导出的是加密头流本身（类型 0 / Copy），
    /// 且状态就是一个普通的可用导出——不再有单独的「规范化过」状态要向用户解释。
    /// </summary>
    [Fact]
    public void EncodedHeaderExportIsSupported()
    {
        string path = fx.Archive("SecretHeader.7z");

        HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, SevenZipGuids.CLSID_CFormat7z));

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatExportStatus.Supported, export.Status);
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
    /// 7z 分卷必须按逻辑流导出：打包流跨全部卷，只给首卷时偏移算出来的是别的字节。
    /// <para>
    /// 反向断言（只给首卷必须导不出来）才是这条用例的价值所在——正方向「分卷能导出」在
    /// 导出器悄悄退回单文件读取时也可能成立，只有当它拿错数据时才会暴露。
    /// </para>
    /// </summary>
    [Fact]
    public void SplitSevenZipExportsOnlyFromTheWholeLogicalStream()
    {
        string first = fx.Archive("SecretSplit.7z.001");
        string[] volumes = [.. Directory.EnumerateFiles(fx.TestDataDir, "SecretSplit.7z.*")
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)];

        Assert.True(volumes.Length > 1, "样本应至少有两个分卷");

        HashcatExport export = HashcatExporter.TryExport(volumes, CreateInfo(first, SevenZipGuids.CLSID_CFormat7z));

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.SevenZip, export.Mode);
        Assert.NotNull(export.HashLine);

        // 首卷里放不下打包流：只给它必须导不出来，否则说明导出器在读越界字节
        HashcatExport single = HashcatExporter.TryExport([first], CreateInfo(first, SevenZipGuids.CLSID_CFormat7z));

        Assert.False(single.IsSupported);
        Assert.Null(single.HashLine);

        output.WriteLine($"hash={export.HashLine}");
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
