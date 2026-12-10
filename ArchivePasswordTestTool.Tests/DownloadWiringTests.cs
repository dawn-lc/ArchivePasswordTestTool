namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 重定向与摘要校验的「接线」守护（源码级）。
/// <para>
/// <see cref="RedirectPolicy"/> 与 <see cref="AssetDownloader.Verify"/> 本身都有单元测试，
/// 但「下载路径到底有没有用它们」只能靠读源码确认——把 <c>restrictToGitHubHosts: useEmptySni</c>
/// 从调用处删掉，所有现有测试依旧全绿，而空 SNI 通道就此变成「跟随任意主机」。
/// 这类失效不会报错、不会崩溃，只会安静地放行不该跟随的重定向。
/// </para>
/// </summary>
public sealed class DownloadWiringTests
{
    private static string ReadProductSource(params string[] relativePath)
    {
        string path = Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool");
        foreach (string part in relativePath)
        {
            path = Path.Combine(path, part);
        }

        return File.ReadAllText(path);
    }

    private static string Normalize(string text) =>
        string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    /// <summary>
    /// 每一处 <c>SendFollowingRedirects</c> 调用都必须把「是否限制 GitHub 主机」交给
    /// <c>useEmptySni</c>：限制的语义是「这条路走的是不校验主机名的通道，所以必须用白名单补回来」。
    /// 写死 true 会让一半的降级场景失效，写死 false 则是彻底失去约束。
    /// </summary>
    [Fact]
    public void RedirectFollowingIsRestrictedToGitHubHostsOnTheUnverifiedChannel()
    {
        string[] downloaders =
        [
            Path.Combine("Services", "Update", "AssetDownloader.cs"),
            Path.Combine("Services", "Update", "GitHubRelease.cs"),
        ];

        foreach (string file in downloaders)
        {
            string source = Normalize(ReadProductSource(file.Split(Path.DirectorySeparatorChar)));

            Assert.True(
                source.Contains("SendFollowingRedirects", StringComparison.Ordinal),
                file + " 未使用 HttpTransport.SendFollowingRedirects（重定向可能被静默跟随）");

            Assert.True(
                source.Contains("restrictToGitHubHosts: useEmptySni", StringComparison.Ordinal),
                file + " 没有把 restrictToGitHubHosts 绑到 useEmptySni：空 SNI 通道必须叠加主机白名单");
        }
    }

    /// <summary>
    /// 自动替换 / 自动安装只能基于「元数据经完整校验 + 资产带 sha256」这两个前提。
    /// 判定必须在 <c>GitHubDownloadPolicy</c> 一处，调用方不得自己拼条件。
    /// </summary>
    [Fact]
    public void AutomaticUseGoesThroughTheSinglePolicyCheck()
    {
        string upgrade = Normalize(ReadProductSource("Services", "Update", "Upgrade.cs"));
        string installer = Normalize(ReadProductSource("Hashcat", "Install", "HashcatInstaller.cs"));

        Assert.Contains("GitHubDownloadPolicy", upgrade, StringComparison.Ordinal);
        Assert.Contains("GitHubDownloadPolicy", installer, StringComparison.Ordinal);

        // 两个调用方都不允许自行读 Authenticated 拼判断：那等于出现第二份真相源
        Assert.DoesNotContain(".Authenticated", upgrade, StringComparison.Ordinal);
        Assert.DoesNotContain(".Authenticated", installer, StringComparison.Ordinal);
    }
}
