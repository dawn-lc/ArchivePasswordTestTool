using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// ZipCrypto（传统 zip 加密）的快速判错，覆盖 <b>store 与 deflate 两档</b>。
/// <para>
/// 两档的共同判据是 12 字节加密头里的 1 字节校验（误判率 1/256），差别在附加判据：
/// store 档解首块比对文件格式签名（2⁻³²），deflate 档则要求解出的明文能作为 deflate 流解码——
/// 后者<b>不需要文件有任何魔数</b>，因此对 <c>.txt</c> 这类纯文本条目同样有效。
/// 这是本轮新增的能力：此前纯文本 / 无魔数条目的 ZIP 只能每个候选完整解压。
/// </para>
/// <para>
/// 样本用项目依赖的 7z.exe 生成，不是手写合成——密码字节编码与 deflate 参数这类细节必须以真实实现为准。
/// </para>
/// </summary>
public sealed class ZipCryptoProbeTests(ITestOutputHelper output)
{
    private const string CorrectPassword = "Correct123!";

    private static string SevenZipExe => Fixture.Value.SevenZipExe;

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());

    /// <summary>store 档：正确密码命中，错误密码不命中</summary>
    [Fact]
    public void StoredEntryMatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.True(probe!.IsSignatureBased, "store 档的附加判据是文件签名，界面必须据此提示扩展名风险");
        Assert.Equal("MP4", probe.ContentFormat);
        Assert.Equal(PasswordProbeResult.Match, probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
    }

    /// <summary>
    /// deflate 档：判据是压缩流结构，<b>不依赖文件魔数</b>。
    /// <para>
    /// 这条是本轮新增能力的核心：条目内容是纯文本（<c>.log</c>，没有任何已知魔数），
    /// store 档会因此拿不到签名而拒绝启用，deflate 档仍然能判错。
    /// </para>
    /// </summary>
    [Fact]
    public void DeflateEntryIsEligibleEvenWithoutFileSignature()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Deflate, entryName: "payload.log");

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.False(probe!.IsSignatureBased, "deflate 档靠压缩流结构判错，与文件名无关");
        Assert.Equal(PasswordProbeResult.Match, probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
    }

    /// <summary>
    /// 连续 200 个错误密码一个都不能命中。
    /// <para>
    /// 判据强度无法靠「正确密码命中」证明——把附加判据整个删掉、只留 1 字节校验也能通过那条断言。
    /// 这条会立刻变红：只留 8 位校验时，200 个候选里约 0.8 个会误命中。
    /// </para>
    /// </summary>
    [Fact]
    public void TwoHundredWrongPasswordsNeverMatch()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Deflate, entryName: "payload.log");

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);

        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(PasswordProbeResult.NoMatch, probe!.Probe($"wrong{i}"));
        }
    }

    /// <summary>
    /// 非 ASCII 密码的字节编码取决于实现（OEM/UTF-8/系统代码页），不做猜测：
    /// 必须返回 Unsupported 由调用方退回完整测密，绝不静默漏测
    /// </summary>
    [Theory]
    [InlineData("密码")]
    [InlineData("pässwort")]
    [InlineData("пароль")]
    [InlineData("a\u00A0b")]
    public void NonAsciiPasswordIsReportedUnsupported(string password)
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.Equal(PasswordProbeResult.Unsupported, probe!.Probe(password));
    }

    /// <summary>WinZip AES（method 99）有 2 字节校验值，应由 <see cref="ZipAesProbe"/> 处理</summary>
    [Fact]
    public void AesEncryptedZipIsNotEligible()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Aes);

        Assert.Null(ZipCryptoProbe.TryCreate(sample.Path, sample.Info));
    }

    /// <summary>非 zip 格式不应被误判</summary>
    [Fact]
    public void OtherFormatsAreNotEligible()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);
        sample.Info.Type = SevenZipGuids.CLSID_CFormat7z;

        Assert.Null(ZipCryptoProbe.TryCreate(sample.Path, sample.Info));
    }

    /// <summary>未加密的包不需要判错器（IsEncrypted=false）</summary>
    [Fact]
    public void UnencryptedZipIsNotEligible()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);
        sample.Info.IsEncrypted = false;

        Assert.Null(ZipCryptoProbe.TryCreate(sample.Path, sample.Info));
    }

    /// <summary>
    /// 端到端：快速筛选命中后仍由 7-Zip 完整确认；关闭快速筛选也应当能找到密码。
    /// 后者还顺带保证筛选没有把正确答案排除掉。
    /// </summary>
    [Theory]
    [InlineData(ZipSampleMethod.Store, "Sample.mp4", "MP4")]
    [InlineData(ZipSampleMethod.Deflate, "payload.log", "Deflate")]
    public void EndToEndFindsPasswordWithAndWithoutFastFilter(ZipSampleMethod method, string entryName, string contentFormat)
    {
        using var sample = new ZipCryptoSample(method, entryName);

        string dictPath = Path.ChangeExtension(sample.Path, ".txt");
        File.WriteAllLines(dictPath, ["wrong1", "wrong2", CorrectPassword, "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, sample.Path);
            output.WriteLine(Output);

            Assert.Equal(0, ExitCode);
            Assert.Contains(CorrectPassword, Output);

            // 断言快筛提示已出现：用格式名（ASCII）而不是中文文案——
            // FastFilterActive 在任何语言下都含 {0}（内容格式名），这个断言才能跨 UI 语言成立
            Assert.Contains(contentFormat, Output);

            var slow = ToolRunner.Run(dictPath, sample.Path, ("APTT_NO_FAST_FILTER", "1"));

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
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Deflate, entryName: "payload.log");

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

    /// <summary>样本的加密方式</summary>
    public enum ZipSampleMethod
    {
        /// <summary>ZipCrypto + 不压缩</summary>
        Store,

        /// <summary>ZipCrypto + Deflate</summary>
        Deflate,

        /// <summary>WinZip AES-256（不属于本文件覆盖范围）</summary>
        Aes,
    }

    /// <summary>
    /// 用 7z.exe 生成的 ZipCrypto 样本。
    /// <para>
    /// <c>Store</c> 档的载荷以 MP4 盒开头（使签名可判定）；<c>Deflate</c> 档默认用
    /// 纯文本条目名（<c>.log</c>），专门用来证明「没有魔数也能快筛」。
    /// Deflate 档的内容必须真的可压缩，否则 7-Zip 会退化成 store。
    /// </para>
    /// </summary>
    private sealed class ZipCryptoSample : IDisposable
    {
        private readonly string _payloadPath;

        public ZipCryptoSample(ZipSampleMethod method, string entryName = "Sample.mp4")
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"ApttZip{Guid.NewGuid():N}.zip");
            _payloadPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"ApttZip{Guid.NewGuid():N}{System.IO.Path.GetExtension(entryName)}");

            byte[] payload = method == ZipSampleMethod.Store
                ? CreateMp4LikePlaintext()
                : CreateCompressibleText();
            File.WriteAllBytes(_payloadPath, payload);

            var startInfo = new ProcessStartInfo(SevenZipExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string arg in new[]
                     {
                         "a", "-tzip",
                         method == ZipSampleMethod.Deflate ? "-mx=9" : "-mx=0",
                         method == ZipSampleMethod.Aes ? "-mem=AES256" : "-mem=ZipCrypto",
                         "-p" + CorrectPassword, "-y", Path, _payloadPath,
                     })
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            string stdout = process!.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();

            Assert.True(process.ExitCode == 0, $"7z 创建 zip 失败（exit {process.ExitCode}）：\n{stdout}\n{stderr}");
        }

        public string Path { get; }

        public ArchiveInfo Info { get; } = new()
        {
            Type = SevenZipGuids.CLSID_CFormatZip,
            FileCount = 1,
            IsEncrypted = true,
            IsHeaderEncryption = false,
            SupportsQuickTest = false,
        };

        private static byte[] CreateMp4LikePlaintext()
        {
            byte[] plaintext = new byte[4096];
            BinaryPrimitives.WriteUInt32BigEndian(plaintext, 0x18);
            Encoding.ASCII.GetBytes("ftyp").CopyTo(plaintext, 4);
            Encoding.ASCII.GetBytes("isom").CopyTo(plaintext, 8);
            BinaryPrimitives.WriteUInt32BigEndian(plaintext.AsSpan(12), 0x200);
            Encoding.ASCII.GetBytes("isomiso2").CopyTo(plaintext, 16);
            for (int i = 24; i < plaintext.Length; i++)
            {
                plaintext[i] = (byte)(i * 7 + 3);
            }

            return plaintext;
        }

        /// <summary>可压缩的日志样文本：真实 deflate 压缩比约 10:1</summary>
        private static byte[] CreateCompressibleText()
        {
            var builder = new StringBuilder(64 * 1024);
            for (int i = 0; i < 800; i++)
            {
                _ = builder.Append("2026-12-07 12:34:56 INFO  worker-").Append(i % 8).Append(" processed batch ").Append(i).Append('\n');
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
