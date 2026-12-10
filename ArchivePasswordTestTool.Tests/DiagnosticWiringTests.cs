namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 诊断提示的「发射点」约定（源码级守护）。
/// <para>
/// 同一句提示打印两次，用户会以为触发了两个不同的问题；打印零次，用户就完全不知道
/// 这个状态。这两种错误都不会让任何功能测试失败，因此只能守住「谁负责打印」。
/// </para>
/// </summary>
public sealed class DiagnosticWiringTests
{
    private static readonly string[] SkippedDirectories = ["bin", "obj", ".git", ".vs", "TestResults"];

    private static string ReadProductSource(params string[] relativePath)
    {
        string path = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool");
        foreach (string part in relativePath)
        {
            path = Path.Combine(path, part);
        }

        return File.ReadAllText(path);
    }

    private static IEnumerable<string> EnumerateProductSources()
    {
        var pending = new Stack<string>();
        pending.Push(Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool"));

        while (pending.Count > 0)
        {
            string directory = pending.Pop();

            foreach (var child in Directory.EnumerateDirectories(directory))
            {
                if (!SkippedDirectories.Contains(Path.GetFileName(child), StringComparer.OrdinalIgnoreCase))
                {
                    pending.Push(child);
                }
            }

            foreach (var file in Directory.EnumerateFiles(directory, "*.cs"))
            {
                yield return file;
            }
        }
    }

    /// <summary>
    /// 「完全加密」提示在全部产品源码里只出现一次，且位于 Runner。
    /// <para>
    /// 它原先放在 <c>Planner.Plan</c> 里，而 Plan 会被调用两次（主路径 + 快筛耗尽后的复核路径），
    /// 于是同一条警告可能出现一到两次，取决于走了哪条路。发射点必须在「执行路径已确定」处。
    /// </para>
    /// </summary>
    [Fact]
    public void FullyEncryptedWarningIsEmittedExactlyOnceFromRunner()
    {
        // 资源定义文件天然会提到键名，不算发射点
        var emitters = EnumerateProductSources()
            .Where(path => !path.EndsWith("Resources.Designer.cs", StringComparison.OrdinalIgnoreCase))
            .Where(path => File.ReadAllText(path).Contains("FullyEncryptedArchiveWarning", StringComparison.Ordinal))
            .Select(path => Path.GetFileName(path))
            .ToList();

        Assert.Equal(["Runner.cs"], emitters);

        string runner = ReadProductSource("Services", "Runner.cs");
        int index = runner.IndexOf("FullyEncryptedArchiveWarning", StringComparison.Ordinal);

        // 必须走 Ui.WriteWarning：直接用带颜色标记的 MarkupLine 会绕过转义约定
        int lineStart = runner.LastIndexOf('\n', index) + 1;
        string line = runner[lineStart..runner.IndexOf('\n', index)];
        Assert.Contains("Ui.WriteWarning", line, StringComparison.Ordinal);
    }

    /// <summary>
    /// 规划阶段不得直接写控制台：它会被多次调用，而且调用时机早于「要不要走快筛」的最终决定。
    /// </summary>
    [Fact]
    public void PlannerDoesNotWriteToConsole()
    {
        string planner = ReadProductSource("Services", "Planner.cs");

        var offenders = planner
            .Split('\n')
            .Select(line => line.TrimStart())
            .Where(line => !line.StartsWith("//", StringComparison.Ordinal))
            .Where(line => line.Contains("AnsiConsole.", StringComparison.Ordinal)
                || line.Contains("Console.WriteLine", StringComparison.Ordinal))
            .ToList();

        Assert.True(
            offenders.Count == 0,
            "Planner 不应直接输出到控制台（它会被多次调用，提示会重复）：\n  " + string.Join("\n  ", offenders));
    }
}
