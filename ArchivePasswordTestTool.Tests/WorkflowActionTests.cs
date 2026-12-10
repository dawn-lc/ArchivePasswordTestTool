namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 工作流里官方 action 的版本守护。
/// <para>
/// 两类问题都只在 CI 上才暴露，本地怎么跑都测不出来，因此在这里锁住：
/// ① 主版本低于 node24 的界线时，GitHub 会给出「该 action 使用已弃用的 node20」告警，
/// 逐渐演进成强制升级——到那时代码没改一行，流水线却可能挂掉；
/// ② ci.yml 与 release.yml 用的主版本不一致时，「CI 验过的」与「发布出去的」不再是同一套步骤。
///    这与构建工具版本必须两边一致是同一个理由（见 docs/DEVELOPMENT.md 的发布一节）。
/// </para>
/// </summary>
public sealed class WorkflowActionTests
{
    /// <summary>
    /// 每个官方 action 最低可接受的主版本，取值标准是「该主版本已切到 Node.js 24 运行时」：
    /// <c>checkout</c> v5、<c>setup-dotnet</c> v5、<c>cache</c> v5、<c>upload-artifact</c> v6
    /// （upload-artifact 的 v5 是过渡版，默认仍是 node20，所以界线落在 v6）。
    /// </summary>
    private static readonly Dictionary<string, int> MinimumMajor = new(StringComparer.OrdinalIgnoreCase)
    {
        ["actions/checkout"] = 5,
        ["actions/setup-dotnet"] = 5,
        ["actions/cache"] = 5,
        ["actions/upload-artifact"] = 6,
    };

    private static string WorkflowPath(string fileName) =>
        Path.Combine(TestPaths.RepoRoot, ".github", "workflows", fileName);

    /// <summary>抽出 <c>uses: actions/xxx@vN</c> 形式的引用（复合 action 与本地 action 不在此列）</summary>
    private static Dictionary<string, string> OfficialActionRefs(string path)
    {
        var refs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (string line in File.ReadAllLines(path))
        {
            string trimmed = line.TrimStart();
            if (!trimmed.StartsWith("uses:", StringComparison.Ordinal))
            {
                continue;
            }

            string reference = trimmed["uses:".Length..].Trim().Trim('"', '\'');
            int at = reference.IndexOf('@', StringComparison.Ordinal);
            if (at <= 0 || !reference.StartsWith("actions/", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string name = reference[..at];
            string tag = reference[(at + 1)..];

            // 同一个 action 在一个工作流里可能出现多次，主版本必须一致
            Assert.True(
                !refs.TryGetValue(name, out string? existing) || existing == tag,
                $"{Path.GetFileName(path)} 里 {name} 混用了 {existing} 与 {tag}");
            refs[name] = tag;
        }

        return refs;
    }

    [Theory]
    [InlineData("ci.yml")]
    [InlineData("release.yml")]
    public void OfficialActionsRunOnNode24(string fileName)
    {
        var refs = OfficialActionRefs(WorkflowPath(fileName));

        Assert.NotEmpty(refs);

        foreach ((string name, string tag) in refs)
        {
            Assert.True(MinimumMajor.ContainsKey(name), $"{fileName} 引用了未登记版本界线的 action：{name}");

            // tag 形如 v7 / v7.0.1，只取主版本号
            string digits = new(tag.TrimStart('v', 'V').TakeWhile(char.IsAsciiDigit).ToArray());
            Assert.True(int.TryParse(digits, out int major), $"{name} 的引用 '{tag}' 不是版本标签");

            Assert.True(
                major >= MinimumMajor[name],
                $"{name}@{tag} 低于 node24 界线 v{MinimumMajor[name]}（node20 运行时已进入退役流程）");
        }
    }

    /// <summary>ci.yml 验过的就是 release.yml 发的：同名 action 的主版本必须完全一致</summary>
    [Fact]
    public void BothWorkflowsUseTheSameActionVersions()
    {
        var ci = OfficialActionRefs(WorkflowPath("ci.yml"));
        var release = OfficialActionRefs(WorkflowPath("release.yml"));

        var mismatched = ci
            .Where(pair => release.TryGetValue(pair.Key, out string? other) && other != pair.Value)
            .Select(pair => $"{pair.Key}: ci={pair.Value} / release={release[pair.Key]}")
            .ToList();

        Assert.True(
            mismatched.Count == 0,
            "CI 与 Release 的 action 版本不一致：\n  " + string.Join("\n  ", mismatched));

        // 两边都应覆盖到这几个基础 action（任一文件漏掉说明结构被改坏了）
        foreach (string required in MinimumMajor.Keys)
        {
            Assert.True(ci.ContainsKey(required), $"ci.yml 未引用 {required}");
            Assert.True(release.ContainsKey(required), $"release.yml 未引用 {required}");
        }
    }
}
