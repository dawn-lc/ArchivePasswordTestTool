using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 调用层端到端标定：用<b>真实 hashcat</b> 跑一次字典攻击，验证我们能把
/// 「命中 / 穷尽 / 出错」正确区分开，并拿到正确的密码。
/// <para>
/// 受 <c>APTT_HASHCAT</c> 门控（CI 没有 hashcat）。它不是可选测试，而是发布前的标定。
/// </para>
/// <para>
/// 这一层最容易犯的错是「把非 0/1 的退出码当成没找到」——用户会看到「已跑完，未找到」，
/// 而实际上 hashcat 根本没有正常工作。所以三条断言必须分开写。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class HashcatRunnerTests(TestDataFixture fx, ITestOutputHelper output)
{
    private static string? HashcatPath => Environment.GetEnvironmentVariable(HashcatCalibrationTests.HashcatEnvironmentVariable);

    /// <summary>命中：字典里有正确密码时，必须返回密码而不是「未找到」</summary>
    [Fact]
    public void RunReturnsCrackedPassword()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        var progress = new List<HashcatProgress>();
        HashcatRunResult result = Run(hashcat, fx.Archive("Secret.7z"), fx.Dict("DictOK.txt"), progress);

        output.WriteLine($"status={result.Status} exit={result.ExitCode} duration={result.Duration}");
        foreach (HashcatProgress step in progress)
        {
            output.WriteLine($"progress {step.Done}/{step.Total} ({step.Fraction:P0}) speed={step.SpeedPerSecond} eta={step.EstimatedRemaining}");
        }

        Assert.Equal(HashcatRunStatus.Cracked, result.Status);
        Assert.Equal("Correct123!", result.Password);
        Assert.Equal(0, result.ExitCode);
        Assert.True(result.Completed);
    }

    /// <summary>穷尽：字典里没有正确密码时，必须明确是「跑完了没找到」，而不是错误</summary>
    [Fact]
    public void RunReturnsExhaustedForWrongDictionary()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        HashcatRunResult result = Run(hashcat, fx.Archive("Secret.7z"), fx.Dict("Dict7.txt"), progress: null);

        output.WriteLine($"status={result.Status} exit={result.ExitCode} duration={result.Duration}");

        Assert.Equal(HashcatRunStatus.Exhausted, result.Status);
        Assert.Null(result.Password);
        Assert.Equal(1, result.ExitCode);
        Assert.True(result.Completed);
    }

    /// <summary>
    /// 取消：运行中被取消必须报 <see cref="HashcatRunStatus.Aborted"/>，
    /// 不能伪装成「穷尽」。用大字典让取消发生在运行期间。
    /// </summary>
    [Fact]
    public void RunReportsAbortedWhenCancelled()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttCancel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDirectory);

        try
        {
            // 足够多，保证取消时还在跑（11600 的 KDF 很重）
            string dictionary = Path.Combine(workDirectory, "wrong.txt");
            File.WriteAllLines(dictionary, Enumerable.Range(0, 200_000).Select(i => $"wrong{i}"));

            // 取消时刻必须晚于「hashcat 完成 OpenCL kernel 编译 + 至少一次 2 秒状态」。
            // 实测首次编译 11600 的 kernel 要 5–8 秒，而 --status-timer 只在真正开始破解后才计时，
            // 3 秒会在初始化阶段就被取消，于是收不到任何状态块（这条断言就变得毫无意义）。
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(fx.Archive("Secret.7z"));
            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormat7z,
                SignatureOffset = signatureOffset,
                IsEncrypted = true,
            };

            HashcatExport export = HashcatPreparation.TryPrepare(
                [fx.Archive("Secret.7z")], info, dictionary, workDirectory, out HashcatInputs? inputs);
            Assert.True(export.IsSupported, export.Detail);
            Assert.NotNull(inputs);

            var progress = new List<HashcatProgress>();
            HashcatRunResult result = HashcatRunner.Run(hashcat, inputs!, progress.Add, cancellation.Token);

            output.WriteLine($"status={result.Status} exit={result.ExitCode} duration={result.Duration}");
            foreach (HashcatProgress step in progress)
            {
                output.WriteLine($"progress {step.Done}/{step.Total} ({step.Fraction:P0}) speed={step.SpeedPerSecond} eta={step.EstimatedRemaining}");
            }

            Assert.Equal(HashcatRunStatus.Aborted, result.Status);
            Assert.False(result.Completed, "被中止的运行不能当成「跑完了」");

            // 运行了 3 秒、状态每 2 秒一次，至少得收到一个状态块；
            // 收不到说明 --status-json 没生效（退出码正确但进度永远显示 0%，是静默失败）
            Assert.NotEmpty(progress);
            Assert.All(progress, step => Assert.True(step.Total > 0, "总数必须为正"));
        }
        finally
        {
            try
            {
                Directory.Delete(workDirectory, recursive: true);
            }
            catch (Exception)
            {
                // 清理失败不影响结论
            }
        }
    }

    private HashcatRunResult Run(
        string hashcat,
        string archivePath,
        string dictionaryPath,
        List<HashcatProgress>? progress)
    {
        string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttRunner-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDirectory);

        try
        {
            var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);
            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormat7z,
                SignatureOffset = signatureOffset,
                IsEncrypted = true,
            };

            HashcatExport export = HashcatPreparation.TryPrepare(
                [archivePath], info, dictionaryPath, workDirectory, out HashcatInputs? inputs);

            Assert.True(export.IsSupported, export.Detail);
            Assert.NotNull(inputs);

            Action<HashcatProgress>? onProgress = progress is null ? null : progress.Add;
            return HashcatRunner.Run(hashcat, inputs!, onProgress);
        }
        finally
        {
            try
            {
                Directory.Delete(workDirectory, recursive: true);
            }
            catch (Exception)
            {
                // 清理失败不影响结论
            }
        }
    }
}
