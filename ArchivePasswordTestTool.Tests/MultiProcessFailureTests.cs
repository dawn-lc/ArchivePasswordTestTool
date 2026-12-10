namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 多进程收尾判定：单批结果未知时要自动补测，而不是把漏测当成结论。
/// <para>
/// 现在改为先重新拉起工作进程补测，只有补测轮次耗尽仍有残留才报错。本文件锁住三点：
/// ① 残留判定本身（取消中不算）；② 补测循环存在且在报错之前；③ 单批未知时不直接报错。
/// </para>
/// </summary>
public sealed class MultiProcessFailureTests
{
    [Theory]
    [InlineData(false, 1, true)]
    [InlineData(false, 64, true)]
    [InlineData(false, 0, false)]
    [InlineData(true, 64, false)]
    [InlineData(true, 0, false)]
    public void LeftoverRetriesNeedRecoveryUnlessCancelling(bool cancellationRequested, int remaining, bool expected)
    {
        Assert.Equal(expected, MultiProcess.HasUnconsumedRetries(cancellationRequested, remaining));
    }

    /// <summary>接线守护：RunWorkers 必须在收尾时重新拉起工作进程补测，且只在上限之后才报错</summary>
    [Fact]
    public void RunWorkersRecoversLeftoverRetriesBeforeFailing()
    {
        string path = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool", "Services", "MultiProcess.cs");
        string source = File.ReadAllText(path);

        int method = source.IndexOf("public static void RunWorkers(", StringComparison.Ordinal);
        Assert.True(method >= 0, "未找到 RunWorkers");

        // 边界取下一个方法声明，而不是某句注释：注释是可改的，改一次就假绿
        int methodEnd = source.IndexOf("private static void WorkerLoop(", method, StringComparison.Ordinal);
        Assert.True(methodEnd > method, "未找到 RunWorkers 的结束边界");

        string body = source[method..methodEnd];

        // 必须是一个循环：每轮重新启动工作进程
        Assert.Contains("for (int round = 0;", body, StringComparison.Ordinal);
        Assert.Contains("HasUnconsumedRetries(", body, StringComparison.Ordinal);
        Assert.Contains("MaxRecoveryRounds", body, StringComparison.Ordinal);

        // 报错只能出现在补测上限之后
        int report = body.IndexOf("WorkerBatchAbandoned", StringComparison.Ordinal);
        int limit = body.IndexOf("MaxRecoveryRounds", StringComparison.Ordinal);
        Assert.True(report > limit, "补测判定必须排在报错之前");
    }

    /// <summary>接线守护：单批结果未知的分支只重投，不直接报错——报错会打断其它正常工作的进程，而外层补测本来就能把这些密码测完</summary>
    [Fact]
    public void UnknownBatchOnlyRequeuesWithoutAborting()
    {
        string path = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool", "Services", "MultiProcess.cs");
        string source = File.ReadAllText(path);

        int branch = source.IndexOf("if (replyLine is null)", StringComparison.Ordinal);
        Assert.True(branch >= 0, "未找到「批无回复」分支");

        int branchEnd = source.IndexOf("WorkerBatchReply? reply;", branch, StringComparison.Ordinal);
        Assert.True(branchEnd > branch, "未找到「批无回复」分支的结束边界");

        string body = source[branch..branchEnd];

        Assert.Contains("retry.Enqueue", body, StringComparison.Ordinal);
        Assert.DoesNotContain("errors.Enqueue", body, StringComparison.Ordinal);
        Assert.DoesNotContain("cancellation.Cancel", body, StringComparison.Ordinal);
    }

    /// <summary>文案只说明事实与下一步，不解释内部原因</summary>
    [Fact]
    public void AbandonedMessageStaysNeutral()
    {
        string propertiesDir = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool", "Properties");
        string source = File.ReadAllText(Path.Combine(propertiesDir, "Resources.resx"));

        int key = source.IndexOf("name=\"WorkerBatchAbandoned\"", StringComparison.Ordinal);
        Assert.True(key >= 0);

        int valueStart = source.IndexOf("<value>", key, StringComparison.Ordinal);
        int valueEnd = source.IndexOf("</value>", valueStart, StringComparison.Ordinal);
        string value = source[(valueStart + "<value>".Length)..valueEnd];

        Assert.Contains("{0}", value, StringComparison.Ordinal);
        Assert.DoesNotContain("instead of", value, StringComparison.OrdinalIgnoreCase);
    }
}
