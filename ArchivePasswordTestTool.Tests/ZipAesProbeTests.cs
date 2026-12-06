using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// WinZip AES 的快速判错。
/// <para>
/// 判据是加密条目头部的 2 字节 password verifier（<c>PBKDF2-HMAC-SHA1(密码, 盐, 1000)</c> 输出的最后 2 字节），
/// 与文件名、文件内容都无关——纯文本条目一样能判。
/// </para>
/// <para>
/// 样本用 7z.exe 生成（<c>-mem=AES256</c>），密码编码与 PBKDF2 细节以真实实现为准；
/// 另有一条用 <see cref="ZipAesArchiveWriter"/> 合成的样本，覆盖 7-Zip 无法生成的搭配。
/// </para>
/// </summary>
public sealed class ZipAesProbeTests(ITestOutputHelper output)
{
    private const string CorrectPassword = "Correct123!";

    private static string SevenZipExe => Fixture.Value.SevenZipExe;

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());

    /// <summary>正确密码命中，错误密码不命中</summary>
    [Fact]
    public void ProbeMatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = new AesZipSample();

        var probe = ZipAesProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.False(probe!.IsSignatureBased, "判据是密码校验值，与扩展名无关");
        Assert.Equal(PasswordProbeResult.Match, probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
    }

    /// <summary>
    /// 连续 200 个错误密码一个都不能命中。
    /// <para>
    /// 16 位判据的期望误命中是 200/65536 ≈ 0.003 次，这条在实现正确时几乎不可能失败；
    /// 一旦有人把校验值比对改坏（比如只比第一个字节、或错位），它会立刻变红。
    /// </para>
    /// </summary>
    [Fact]
    public void TwoHundredWrongPasswordsNeverMatch()
    {
        using var sample = new AesZipSample();

        var probe = ZipAesProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);

        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(PasswordProbeResult.NoMatch, probe!.Probe($"wrong{i}"));
        }
    }

    /// <summary>非 ASCII 密码的字节编码取决于写入方，不做猜测——退回完整测密</summary>
    [Theory]
    [InlineData("密码")]
    [InlineData("pässwort")]
    [InlineData("пароль")]
    public void NonAsciiPasswordIsReportedUnsupported(string password)
    {
        using var sample = new AesZipSample();

        var probe = ZipAesProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.Equal(PasswordProbeResult.Unsupported, probe!.Probe(password));
    }

    /// <summary>纯 ZipCrypto 的包没有 AES extra 记录，不走这条路</summary>
    [Fact]
    public void ZipCryptoArchiveIsNotEligible()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttAesZip{Guid.NewGuid():N}.zip");
        string payloadPath = Path.ChangeExtension(path, ".txt");

        try
        {
            File.WriteAllText(payloadPath, "plain payload");

            var startInfo = new System.Diagnostics.ProcessStartInfo(SevenZipExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string arg in new[]
                     {
                         "a", "-tzip", "-mx=0", "-mem=ZipCrypto", "-p" + CorrectPassword, "-y", path, payloadPath,
                     })
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = System.Diagnostics.Process.Start(startInfo);
            Assert.NotNull(process);
            _ = process!.StandardOutput.ReadToEnd();
            _ = process.StandardError.ReadToEnd();
            process.WaitForExit();

            Assert.Null(ZipAesProbe.TryCreate(path, CreateInfo(encrypted: true)));
        }
        finally
        {
            File.Delete(path);
            File.Delete(payloadPath);
        }
    }

    /// <summary>
    /// 合成的 AES-256 样本（AE-2）：验证判据不依赖 7-Zip 的写入细节。
    /// <para>
    /// 7-Zip 只能写 AE-1/AE-2 的固定搭配，而 <see cref="ZipAesArchiveWriter"/> 可以指定盐与内容；
    /// 两边都命中说明 PBKDF2 输出长度与「末尾 2 字节」的位置没有写错——
    /// 这是最容易错的一处：只派生 <c>2×keyLen</c> 再取尾部会得到完全不同的字节。
    /// </para>
    /// </summary>
    [Fact]
    public void SyntheticAesSampleIsAlsoMatched()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttAesSynth{Guid.NewGuid():N}.zip");

        try
        {
            byte[] salt = Enumerable.Range(0x51, 16).Select(v => (byte)v).ToArray();
            byte[] plaintext = Enumerable.Range(0, 2048).Select(v => (byte)('A' + v % 7)).ToArray();
            ZipAesArchiveWriter.CreateDeflateAes(path, "payload.bin", plaintext, CorrectPassword, salt);

            var probe = ZipAesProbe.TryCreate(path, CreateInfo(encrypted: true));

            Assert.NotNull(probe);
            Assert.Equal(PasswordProbeResult.Match, probe!.Probe(CorrectPassword));
            Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>未加密的包不需要判错器</summary>
    [Fact]
    public void UnencryptedZipIsNotEligible()
    {
        using var sample = new AesZipSample();

        Assert.Null(ZipAesProbe.TryCreate(sample.Path, CreateInfo(encrypted: false)));
    }

    /// <summary>
    /// 端到端：快筛命中后仍由 7-Zip 完整确认；关闭快筛也应当能找到密码。
    /// 内容用纯文本（<c>.log</c>）以强调「判据与文件魔数无关」。
    /// </summary>
    [Fact]
    public void EndToEndFindsPasswordWithAndWithoutFastFilter()
    {
        using var sample = new AesZipSample(entryName: "payload.log");

        string dictPath = Path.ChangeExtension(sample.Path, ".txt");
        File.WriteAllLines(dictPath, ["wrong1", "wrong2", CorrectPassword, "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, sample.Path);
            output.WriteLine(Output);

            Assert.Equal(0, ExitCode);
            Assert.Contains(CorrectPassword, Output);

            var slow = ToolRunner.Run(dictPath, sample.Path, ("APTT_NO_FAST_FILTER", "1"));
            output.WriteLine(slow.Output);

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
        using var sample = new AesZipSample(entryName: "payload.log");

        string dictPath = Path.ChangeExtension(sample.Path, ".txt");
        File.WriteAllLines(dictPath, ["wrong1", "wrong2", "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, sample.Path);

            Assert.Equal(0, ExitCode);
            Assert.DoesNotContain(CorrectPassword, Output);
        }
        finally
        {
            File.Delete(dictPath);
        }
    }

    /// <summary>导出器与探针都只依赖「格式 + 起始偏移 + 是否加密」，不必打开 7z.dll</summary>
    private static ArchiveInfo CreateInfo(bool encrypted) => new()
    {
        Type = SevenZipGuids.CLSID_CFormatZip,
        FileCount = 1,
        IsEncrypted = encrypted,
        IsHeaderEncryption = false,
        SupportsQuickTest = false,
    };

    /// <summary>用 7z.exe 生成的 WinZip AES-256 样本（AE-2）</summary>
    private sealed class AesZipSample : IDisposable
    {
        private readonly string _payloadPath;

        public AesZipSample(string entryName = "payload.bin")
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"ApttAesZip{Guid.NewGuid():N}.zip");
            _payloadPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"ApttAesZip{Guid.NewGuid():N}{System.IO.Path.GetExtension(entryName)}");

            // 内容必须真的可压缩：AES 条目仍会先压缩，`-mx=9` 才得到 deflate 方法
            File.WriteAllBytes(_payloadPath, CreateCompressibleText());

            var startInfo = new System.Diagnostics.ProcessStartInfo(SevenZipExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string arg in new[]
                     {
                         "a", "-tzip", "-mx=9", "-mem=AES256", "-p" + CorrectPassword, "-y", Path, _payloadPath,
                     })
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = System.Diagnostics.Process.Start(startInfo);
            Assert.NotNull(process);
            string stdout = process!.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();

            Assert.True(process.ExitCode == 0, $"7z 创建 AES zip 失败（exit {process.ExitCode}）：\n{stdout}\n{stderr}");
        }

        public string Path { get; }

        public ArchiveInfo Info { get; } = CreateInfo(encrypted: true);

        private static byte[] CreateCompressibleText()
        {
            var builder = new StringBuilder(32 * 1024);
            for (int i = 0; i < 400; i++)
            {
                _ = builder.Append("aptt zip aes fast filter probe line ").Append(i).Append('\n');
            }

            return Encoding.ASCII.GetBytes(builder.ToString());
        }

        public void Dispose()
        {
            foreach (string path in new[] { Path, _payloadPath })
            {
                try
                {
                    File.Delete(path);
                }
                catch (IOException)
                {
                    // 临时文件清理失败不影响断言
                }
            }
        }
    }
}
