namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 强制退出的清理守护。
/// <para>
/// 主流程跑在备用屏幕缓冲区里，窗口标题也会被改成进度。
/// 两者的还原都写在 finally 中，而 <see cref="Environment.Exit"/> 不跑 finally。
/// 只要有一处裸调它，用户就会同时留下两个后果：标题停在半路，且终端卡在备用缓冲区
/// ——此后该终端的所有输出都看不到，连 shell 提示符都不显示。
/// </para>
/// <para>
/// 因此约定：产品代码里只有 <c>Ui.ExitAfterCleanup</c> 可以调 <see cref="Environment.Exit"/>，
/// 由它先还标题、回主屏，再退出。本文件锁住这条约定与它本身的行为顺序。
/// </para>
/// </summary>
public sealed class TerminalCleanupTests
{
    /// <summary>构建产物与工具目录，不参与扫描</summary>
    private static readonly string[] SkippedDirectories = ["bin", "obj", ".git", ".vs", "TestResults"];

    private static string ProductPath(params string[] relativePath)
    {
        string path = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool");
        foreach (string part in relativePath)
        {
            path = Path.Combine(path, part);
        }

        return path;
    }

    /// <summary>只看非注释行：注释里解释「为什么不能这么写」是正常的，按整份文本匹配会误判</summary>
    private static List<string> CodeLines(string source) =>
        source
            .Split('\n')
            .Select(line => line.TrimStart())
            .Where(line => !line.StartsWith("//", StringComparison.Ordinal))
            .Where(line => !line.StartsWith("*", StringComparison.Ordinal))
            .ToList();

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

    [Fact]
    public void ForcedExitOnlyHappensInsideTheCleanupHelper()
    {
        var offenders = new List<string>();

        foreach (var path in EnumerateProductSources())
        {
            if (Path.GetFileName(path) == "Ui.cs")
            {
                continue;
            }

            bool offends = CodeLines(File.ReadAllText(path))
                .Any(line => line.Contains("Environment.Exit(", StringComparison.Ordinal));

            if (offends)
            {
                offenders.Add(Path.GetRelativePath(TestPaths.RepoRoot, path));
            }
        }

        Assert.True(
            offenders.Count == 0,
            "以下文件直接调用了 Environment.Exit（跳过 finally，标题与备用屏幕都还原不了），应改用 Ui.ExitAfterCleanup：\n  "
            + string.Join("\n  ", offenders));
    }

    [Fact]
    public void CleanupHelperRestoresBeforeExiting()
    {
        string code = File.ReadAllText(ProductPath("Ui", "Ui.cs"));

        int method = code.IndexOf("public static void ExitAfterCleanup(int exitCode)", StringComparison.Ordinal);
        Assert.True(method >= 0, "未找到 Ui.ExitAfterCleanup");

        int leaveAlternateScreen = code.IndexOf("LeaveAlternateScreen();", method, StringComparison.Ordinal);
        int restoreTitle = code.IndexOf("ConsoleTitle.Restore();", method, StringComparison.Ordinal);
        int exit = code.IndexOf("Environment.Exit(exitCode);", method, StringComparison.Ordinal);

        Assert.True(leaveAlternateScreen > method, "退出前必须先切回主屏幕缓冲区");
        Assert.True(restoreTitle > leaveAlternateScreen, "退出前必须把窗口标题还给 shell");
        Assert.True(exit > restoreTitle, "退出必须是最后一步");
    }

    [Fact]
    public void CancellingAnInteractivePromptRestoresTheTerminal()
    {
        string code = File.ReadAllText(ProductPath("Ui", "InteractivePrompts.cs"));
        var lines = CodeLines(code);

        Assert.DoesNotContain(lines, line => line.Contains("Environment.Exit(", StringComparison.Ordinal));

        // 确认询问与路径输入两处都要处理 Ctrl+C
        int count = lines.Count(line => line.Contains("Ui.ExitAfterCleanup(130)", StringComparison.Ordinal));
        Assert.Equal(2, count);
    }

    [Fact]
    public void CancelKeyPressRestoresTheTerminal()
    {
        string code = File.ReadAllText(ProductPath("Services", "Runner.cs"));

        int handler = code.IndexOf("private void OnCancelKeyPress", StringComparison.Ordinal);
        Assert.True(handler >= 0, "未找到 OnCancelKeyPress");

        int handlerEnd = code.IndexOf("private int RunCore()", handler, StringComparison.Ordinal);
        Assert.True(handlerEnd > handler, "未找到 OnCancelKeyPress 的结束边界");

        string body = code[handler..handlerEnd];

        // 必须取消默认终止，否则 finally 里的还原根本没机会跑
        Assert.Contains("e.Cancel = true;", body, StringComparison.Ordinal);

        // 连按两次仍然硬退（用户明确要求）；单按走清理路径
        Assert.Contains("Interlocked.Exchange(ref cancelHandled, 1)", body, StringComparison.Ordinal);
        Assert.Contains("Ui.ExitAfterCleanup(", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Environment.Exit(", body, StringComparison.Ordinal);
    }

    [Fact]
    public void MissingSevenZipExitRestoresTheTerminal()
    {
        string code = File.ReadAllText(ProductPath("Cli", "Options.cs"));

        Assert.Contains("Ui.ExitAfterCleanup(1)", code, StringComparison.Ordinal);
        Assert.DoesNotContain(CodeLines(code), line => line.Contains("Environment.Exit(", StringComparison.Ordinal));
    }
}
