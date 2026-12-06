using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 7z「压缩编码 + 仅数据加密」的快速判错，覆盖 <b>LZMA1 / LZMA2 / BZip2</b> 三档。
/// <para>
/// 与 <see cref="ZipCryptoProbeTests"/> 的 store/deflate 两档是同一条思路：判据取自
/// <b>压缩流自身的语法</b>而不是文件魔数，所以条目内容是不是已知格式无关紧要。
/// 这也是 7z 侧此前最大的空缺——<see cref="SevenZipStoreProbe"/> 只覆盖 Copy 编码，
/// 而 7-Zip 默认就是用 LZMA2 压缩，于是绝大多数加密 7z 都退回完整测密。
/// </para>
/// <para>
/// 样本由项目依赖的 7z.exe 生成（<see cref="TestDataFixture"/> 里的 <c>SecretLzma1.7z</c> 等），
/// 载荷是可压缩文本——否则编码器会走「未压缩块」，那就测不到压缩流语法这条判据了。
/// </para>
/// </summary>
public sealed class SevenZipCompressedProbeTests(ITestOutputHelper output)
{
    private const string CorrectPassword = TestDataFixture.CorrectPassword;

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());

    /// <summary>
    /// LZMA1 档：正确密码命中、错误密码不命中。
    /// <para>
    /// 附带断言 <see cref="SevenZipHeaderReader"/> 能读出内容编码，因为整条判据都建立在这上面；
    /// 一旦头部解析退化（例如只认 <c>[AES, Copy]</c>），这里会先红。
    /// </para>
    /// </summary>
    [Fact]
    public void Lzma1MatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = SevenZipSample.Open("SecretLzma1.7z");

        Assert.NotNull(sample.Layout);
        Assert.Equal("LZMA", sample.Probe!.ContentFormat);
        Assert.Equal(PasswordProbeResult.Match, sample.Probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, sample.Probe.Probe("WrongPassword123"));
    }

    /// <summary>LZMA2 档：内容编码是 7-Zip 的默认选择，覆盖面最大</summary>
    [Fact]
    public void Lzma2MatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = SevenZipSample.Open("SecretLzma2.7z");

        Assert.NotNull(sample.Layout);
        Assert.Equal("LZMA2", sample.Probe!.ContentFormat);
        Assert.Equal(PasswordProbeResult.Match, sample.Probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, sample.Probe.Probe("WrongPassword123"));
    }

    /// <summary>BZip2 档：判据是 10 字节固定前缀，强度远高于前两档但仍够用</summary>
    [Fact]
    public void Bzip2MatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = SevenZipSample.Open("SecretBzip2.7z");

        Assert.NotNull(sample.Layout);
        Assert.Equal("BZip2", sample.Probe!.ContentFormat);
        Assert.Equal(PasswordProbeResult.Match, sample.Probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, sample.Probe.Probe("WrongPassword123"));
    }

    /// <summary>
    /// 三档都必须声明「判据与文件名无关」：界面据此不再提示扩展名风险。
    /// 这条断言把「谁负责告警」固定在探测器上，避免将来把 IsSignatureBased 默认值改错。
    /// </summary>
    [Theory]
    [InlineData("SecretLzma1.7z")]
    [InlineData("SecretLzma2.7z")]
    [InlineData("SecretBzip2.7z")]
    public void CompressedContentIsNotSignatureBased(string fixtureName)
    {
        using var sample = SevenZipSample.Open(fixtureName);

        Assert.False(sample.Probe!.IsSignatureBased, "压缩流语法与归档内文件名无关，不该告警扩展名风险");
    }

    /// <summary>
    /// 连续 300 个错误密码一个都不能命中。
    /// <para>
    /// 这条是判据强度的唯一有效证明：「正确密码命中」在判据被削成恒真时照样通过。
    /// 以 LZMA1 的实测强度（4 KiB 输出口径 0/200000）来说 300 个候选连一半的位数都探不到，
    /// 但足以抓住「判据写反了」「恒返回 Match」这类退化。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("SecretLzma1.7z")]
    [InlineData("SecretLzma2.7z")]
    [InlineData("SecretBzip2.7z")]
    public void ThreeHundredWrongPasswordsNeverMatch(string fixtureName)
    {
        using var sample = SevenZipSample.Open(fixtureName);

        for (int i = 0; i < 300; i++)
        {
            PasswordProbeResult result = sample.Probe!.Probe($"wrong{i}");

            // Unsupported 是合法的「判不了」，不能算误命中
            Assert.True(
                result is PasswordProbeResult.NoMatch or PasswordProbeResult.Unsupported,
                $"第 {i} 个错误密码得到了 {result}，说明判据会误命中");
        }
    }

    /// <summary>超长密码直接 Unsupported：KDF 的记录缓冲有上限，不猜</summary>
    [Fact]
    public void OverlongPasswordIsReportedUnsupported()
    {
        using var sample = SevenZipSample.Open("SecretLzma1.7z");

        Assert.Equal(PasswordProbeResult.Unsupported, sample.Probe!.Probe(new string('a', 2000)));
    }

    /// <summary>header 加密的 7z 连内容编码都读不到，必须交给完整测密</summary>
    [Fact]
    public void HeaderEncryptedArchiveIsNotEligible()
    {
        var info = new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormat7z,
            FileCount = 1,
            IsEncrypted = true,
            IsHeaderEncryption = true,
            SupportsQuickTest = false,
        };

        Assert.Null(SevenZipCompressedProbe.TryCreate(Fixture.Value.Archive("SecretHeader.7z"), info));
    }

    /// <summary>Copy 编码由 <see cref="SevenZipStoreProbe"/> 负责，本探测器不能抢</summary>
    [Fact]
    public void StoreEncodedArchiveIsNotEligible()
    {
        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttStore{Guid.NewGuid():N}.7z");
        string payloadPath = Path.Combine(Path.GetTempPath(), $"ApttStore{Guid.NewGuid():N}.mp4");

        // 载荷必须是 SevenZipStoreProbe 认得的格式（Copy 编码不解压，首块就是文件头），
        // 否则那个探测器本来就返回 null，这条断言就失去意义
        byte[] payload = new byte[4096];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(payload, 0x18);
        System.Text.Encoding.ASCII.GetBytes("ftyp").CopyTo(payload, 4);
        System.Text.Encoding.ASCII.GetBytes("isom").CopyTo(payload, 8);
        File.WriteAllBytes(payloadPath, payload);

        try
        {
            using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = Fixture.Value.SevenZipExe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                ArgumentList =
                {
                    "a", "-t7z", "-m0=Copy", "-mx=0", "-p" + CorrectPassword, "-y", archivePath, payloadPath,
                },
            });

            Assert.NotNull(process);
            string stdout = process.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"7z 创建 Copy 样本失败：\n{stdout}\n{stderr}");

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormat7z,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };

            Assert.Null(SevenZipCompressedProbe.TryCreate(archivePath, info));
            Assert.NotNull(SevenZipStoreProbe.TryCreate(archivePath, info));
        }
        finally
        {
            File.Delete(archivePath);
            File.Delete(payloadPath);
        }
    }

    /// <summary>多文件归档：首个文件的编码不代表后续文件，不启用</summary>
    [Fact]
    public void MultiFileArchiveIsNotEligible()
    {
        var info = new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormat7z,
            FileCount = 3,
            IsEncrypted = true,
            IsHeaderEncryption = false,
            SupportsQuickTest = false,
        };

        Assert.Null(SevenZipCompressedProbe.TryCreate(Fixture.Value.Archive("SecretLzma1.7z"), info));
    }

    /// <summary>非 7z 格式不适用</summary>
    [Fact]
    public void OtherFormatsAreNotEligible()
    {
        var info = new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormatZip,
            FileCount = 1,
            IsEncrypted = true,
            IsHeaderEncryption = false,
            SupportsQuickTest = false,
        };

        Assert.Null(SevenZipCompressedProbe.TryCreate(Fixture.Value.Archive("SecretLzma1.7z"), info));
    }

    /// <summary>未加密的包不需要判错器</summary>
    [Fact]
    public void UnencryptedArchiveIsNotEligible()
    {
        var info = new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormat7z,
            FileCount = 1,
            IsEncrypted = false,
            IsHeaderEncryption = false,
            SupportsQuickTest = false,
        };

        Assert.Null(SevenZipCompressedProbe.TryCreate(Fixture.Value.Archive("SecretLzma1.7z"), info));
    }

    /// <summary>
    /// 端到端：快筛命中后仍由 7-Zip 完整确认；关闭快筛也必须找到同一个密码。
    /// <para>
    /// 后半段是关键——它同时证明快筛没有把正确答案排除掉，否则优化就是在静默漏测。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("SecretLzma1.7z", "LZMA")]
    [InlineData("SecretLzma2.7z", "LZMA2")]
    [InlineData("SecretBzip2.7z", "BZip2")]
    public void EndToEndFindsPasswordWithAndWithoutFastFilter(string fixtureName, string contentFormat)
    {
        string archivePath = Fixture.Value.Archive(fixtureName);
        string dictPath = Path.Combine(Path.GetTempPath(), $"Aptt7zDict{Guid.NewGuid():N}.txt");

        File.WriteAllLines(dictPath, ["wrong1", "wrong2", CorrectPassword, "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, archivePath);
            output.WriteLine(Output);

            Assert.Equal(0, ExitCode);
            Assert.Contains(CorrectPassword, Output);
            Assert.Contains(contentFormat, Output);

            var slow = ToolRunner.Run(dictPath, archivePath, ("APTT_NO_FAST_FILTER", "1"));

            Assert.Equal(0, slow.ExitCode);
            Assert.Contains(CorrectPassword, slow.Output);
        }
        finally
        {
            File.Delete(dictPath);
        }
    }

    /// <summary>负例：字典里没有正确密码时不能出现假阳性</summary>
    [Fact]
    public void EndToEndReportsNotFoundForAllWrongPasswords()
    {
        string archivePath = Fixture.Value.Archive("SecretLzma2.7z");
        string dictPath = Path.Combine(Path.GetTempPath(), $"Aptt7zDict{Guid.NewGuid():N}.txt");

        File.WriteAllLines(dictPath, ["wrong1", "wrong2", "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, archivePath);

            Assert.Equal(0, ExitCode);
            Assert.DoesNotContain(CorrectPassword, Output);
        }
        finally
        {
            File.Delete(dictPath);
        }
    }

    /// <summary>样本 + 由真实 <see cref="ArchiveInfo"/> 建立的探测器，一起释放</summary>
    private sealed class SevenZipSample : IDisposable
    {
        private SevenZipSample(string archivePath, ArchiveInfo info, SevenZipStoreLayout? layout)
        {
            ArchivePath = archivePath;
            Info = info;
            Layout = layout;
            Probe = SevenZipCompressedProbe.TryCreate(archivePath, info);
        }

        public string ArchivePath { get; }

        public ArchiveInfo Info { get; }

        public SevenZipStoreLayout? Layout { get; }

        public SevenZipCompressedProbe? Probe { get; }

        public static SevenZipSample Open(string fixtureName)
        {
            string path = Fixture.Value.Archive(fixtureName);
            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(path);

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormat7z,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };

            return new SevenZipSample(path, info, SevenZipHeaderReader.TryRead(path, signatureOffset));
        }

        public void Dispose()
        {
            // 探测器和样本都不持有句柄，无需释放；接口保留以便将来引入缓存
        }
    }
}
