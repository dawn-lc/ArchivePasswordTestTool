using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// ZipCrypto（传统 zip 加密，<b>不压缩</b>条目）的快速判错。
/// <para>
/// 判据是 12 字节加密头里的 1 字节校验（误判率 1/256）再加 16 字节明文首块的文件格式签名（2⁻³² 级）。
/// 完整解密路径要等整条数据解完才能靠 CRC 否决，所以这个判据能把 512 MB 样本的吞吐从约 750 拉到 72 000 个/秒。
/// </para>
/// <para>
/// <b>deflate 条目不再启用快筛</b>（曾有一条「能否作为 deflate 流解码」的判据，实测 6.22 位有效）。
/// 原因纯粹是收益：错误密码在 inflate 首个块就失败，7-Zip 完整解密本来就只有约 0.07 ms/候选，
/// 快筛反而因为要多跑一遍 inflate 而略慢。判据强不等于有加速。下面的
/// <see cref="DeflateEntryIsNotEligible"/> 把这条决策钉住，避免将来又被「判据看起来很强」说服而重新加回来。
/// </para>
/// <para>
/// 样本用项目依赖的 7z.exe 生成，不是手写合成——密码字节编码与压缩参数这类细节必须以真实实现为准。
/// </para>
/// </summary>
public sealed class ZipCryptoProbeTests(ITestOutputHelper output)
{
    private const string CorrectPassword = "Correct123!";

    private static string SevenZipExe => Fixture.Value.SevenZipExe;

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());

    /// <summary>正确密码命中，错误密码不命中</summary>
    [Fact]
    public void StoredEntryMatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.Equal("MP4", probe!.ContentFormat);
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
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

        var probe = ZipCryptoProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);

        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(PasswordProbeResult.NoMatch, probe!.Probe($"wrong{i}"));
        }
    }

    /// <summary>
    /// deflate 条目<b>不</b>启用快筛：没有性能收益（实测约 1.0×，甚至略慢）。
    /// <para>
    /// 这条断言是决策记录。若将来有人想重新加回来，必须先用 512 MB 样本 + 20000 条字典
    /// 证明加速比明显大于 1，否则就是给每候选加一次无意义的 inflate。
    /// </para>
    /// </summary>
    [Fact]
    public void DeflateEntryIsNotEligible()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Deflate, entryName: "payload.log");

        Assert.Null(ZipCryptoProbe.TryCreate(sample.Path, sample.Info));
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

    /// <summary>WinZip AES（method 99）的完整解密本来就不慢，不做快筛（详见 DEVELOPMENT.md 的适用边界）</summary>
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

    /// <summary>扩展名无签名可用时 store 档没有判据，必须放弃（不能靠猜测放行）</summary>
    [Fact]
    public void StoredEntryWithoutKnownSignatureIsNotEligible()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store, entryName: "Sample.unknownext");

        Assert.Null(ZipCryptoProbe.TryCreate(sample.Path, sample.Info));
    }

    /// <summary>
    /// 端到端：快速筛选命中后仍由 7-Zip 完整确认；关闭快速筛选也应当能找到密码。
    /// 后者还顺带保证筛选没有把正确答案排除掉。
    /// </summary>
    [Fact]
    public void EndToEndFindsPasswordWithAndWithoutFastFilter()
    {
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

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
            Assert.Contains("MP4", Output);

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
        using var sample = new ZipCryptoSample(method: ZipSampleMethod.Store);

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

        /// <summary>ZipCrypto + Deflate（用于断言「不启用快筛」）</summary>
        Deflate,

        /// <summary>WinZip AES-256（用于断言「不属于本探测器」）</summary>
        Aes,
    }

    /// <summary>
    /// 用 7z.exe 生成的 ZipCrypto 样本。
    /// <para>
    /// <c>Store</c> 档的载荷以 MP4 盒开头（使签名可判定）；<c>Deflate</c> 档用纯文本条目名
    /// （<c>.log</c>）以证明「即使没有魔数也不启用」。
    /// Deflate 档的内容必须真的可压缩，否则 7-Zip 会退化成 store，测的就不是同一条分支。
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
                    // 清理失败不影响断言
                }
            }
        }
    }
}
