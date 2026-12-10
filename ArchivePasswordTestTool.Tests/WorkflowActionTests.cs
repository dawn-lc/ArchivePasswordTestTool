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

    /// <summary>构建期外部工具版本变量：CI 与 Release 必须用同一组取值。</summary>
    private static readonly string[] ToolVersionVariables =
    {
        "SEVEN_ZIP_VERSION",
        "UPX_VERSION",
        "RESVG_VERSION",
    };

    /// <summary>抽出顶层 <c>env:</c> 段里的 KEY: VALUE（缩进两格的直接子项）</summary>
    private static Dictionary<string, string> TopLevelEnv(string path)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        bool inEnv = false;

        foreach (string line in File.ReadAllLines(path))
        {
            if (line.Length > 0 && !char.IsWhiteSpace(line[0]))
            {
                inEnv = line.TrimEnd() == "env:";
                continue;
            }

            if (!inEnv)
            {
                continue;
            }

            string trimmed = line.Trim();
            int colon = trimmed.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            values[trimmed[..colon]] = trimmed[(colon + 1)..].Trim().Trim('\'', '"');
        }

        return values;
    }

    /// <summary>
    /// 外部工具版本必须两个工作流一致，且都跟随上游 latest。
    /// <para>
    /// 不一致时「CI 验过的那份」和「发出去的那份」可能不是同一种构建。
    /// 跟随 latest 的可追溯性由 <see cref="BuildToolVersionsFlowFromBuildToReleaseNotes"/> 保证。
    /// </para>
    /// </summary>
    [Fact]
    public void ToolVersionsFollowLatestInBothWorkflows()
    {
        var ci = TopLevelEnv(WorkflowPath("ci.yml"));
        var release = TopLevelEnv(WorkflowPath("release.yml"));

        foreach (string name in ToolVersionVariables)
        {
            Assert.True(ci.ContainsKey(name), $"ci.yml 的 env 缺少 {name}");
            Assert.True(release.ContainsKey(name), $"release.yml 的 env 缺少 {name}");
            Assert.Equal(ci[name], release[name]);
            Assert.Equal("latest", ci[name], StringComparer.OrdinalIgnoreCase);
        }
    }

    private static string CiScriptPath => Path.Combine(TestPaths.RepoRoot, "build", "ci", "CiTasks.cs");

    /// <summary>
    /// 版本跟随 latest 后，「这个产物用了哪些版本」只能由构建现场落盘，再写进 Release 说明。
    /// <para>
    /// 这条链路断的是一个无声失效：少了落盘或少了写说明，发布说明就一直不出现工具版本，
    /// 而流水线依旧是绿的——没有任何人会发现。
    /// </para>
    /// </summary>
    [Fact]
    public void BuildToolVersionsFlowFromBuildToReleaseNotes()
    {
        string action = File.ReadAllText(Path.Combine(TestPaths.RepoRoot, ".github", "actions", "build-verify", "action.yml"));

        // 落盘：MSBuild 属性里的相对路径按项目目录解析，写成相对路径会落到 ArchivePasswordTestTool\dist\
        Assert.Contains("-p:ToolVersionsFile=", action, StringComparison.Ordinal);
        Assert.Contains(@"\dist\tool-versions.txt", action, StringComparison.Ordinal);

        // 读取 + 交给 gh 的必须是同一份文件、同一个章节标题
        string script = File.ReadAllText(CiScriptPath);
        Assert.Contains(@"dist\tool-versions.txt", script, StringComparison.Ordinal);
        Assert.Contains("## 构建工具", script, StringComparison.Ordinal);
        Assert.Contains("--notes-file", script, StringComparison.Ordinal);
    }

    /// <summary>
    /// CI 里带逻辑的步骤必须调 <c>build/ci/CiTasks.cs</c>，不允许回到 YAML 内联 shell。
    /// <para>
    /// 理由不是风格偏好：内联 shell 没有语法高亮、补全与编译期检查，是仓库里唯一「只能靠 review 保证正确」
    /// 的代码；而 pwsh 的字符串 / 数组 / 空参数语义又是持续的踩坑来源——空字符串参数经 shell 传递会被直接丢掉，
    /// 重定向默认按 UTF-16LE 写，这两条都已经在这个仓库里真出过问题。CI 又偏偏是「错了要等推送后才知道」的地方。
    /// 黑名单只登记真正会出错的构造，不是禁用所有 shell 语法（`dotnet ...` 单命令仍走 pwsh）。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData(".github/workflows/ci.yml")]
    [InlineData(".github/workflows/release.yml")]
    [InlineData(".github/actions/build-verify/action.yml")]
    public void CiLogicLivesInCSharpScriptsNotInlineShell(string relativePath)
    {
        string text = File.ReadAllText(Path.Combine(TestPaths.RepoRoot, relativePath));

        string[] forbidden =
        {
            "$LASTEXITCODE",
            "Out-File",
            "Get-Content",
            "Write-Host",
            "Test-Path",
            "Where-Object",
            "Join-Path",
            "$Matches",
            "$env:GITHUB_",
            "Remove-Item",
        };

        var hits = forbidden.Where(token => text.Contains(token, StringComparison.Ordinal)).ToList();

        Assert.True(
            hits.Count == 0,
            relativePath + " 里又出现了内联 shell 逻辑：" + string.Join("、", hits)
            + "。带逻辑的步骤请改成 dotnet run build/ci/CiTasks.cs -- <命令>，判断写进脚本里。");
    }

    /// <summary>
    /// 每个子命令都必须既被某处调用、又在脚本里真的有对应实现。
    /// 只断言一边没有意义：YAML 调一个不存在的命令只会得到「未知命令」，
    /// 而脚本里写好了却没人调用则是一段永远不执行的代码。
    /// </summary>
    [Fact]
    public void EveryCiSubcommandIsBothWiredAndImplemented()
    {
        string action = File.ReadAllText(Path.Combine(TestPaths.RepoRoot, ".github", "actions", "build-verify", "action.yml"));
        string release = File.ReadAllText(WorkflowPath("release.yml"));
        string script = File.ReadAllText(CiScriptPath);

        var wired = new Dictionary<string, string>
        {
            ["test"] = action,
            ["tool-versions"] = action,
            ["smoke"] = action,
            ["resolve-tag"] = release,
            ["publish-release"] = release,
        };

        foreach ((string command, string host) in wired)
        {
            Assert.True(
                host.Contains("build/ci/CiTasks.cs -- " + command, StringComparison.Ordinal),
                "没有任何步骤调用 CiTasks 的 " + command + " 子命令");

            Assert.True(
                script.Contains("case \"" + command + "\":", StringComparison.Ordinal),
                "CiTasks.cs 里没有 " + command + " 子命令的实现");
        }
    }

    /// <summary>
    /// 脚本位于仓库根的 build/ 下，不在任何项目的编译范围里——它必须靠 dotnet run 现场编译。
    /// 一旦被某个项目隐式包含（例如把项目挪到仓库根、或把脚本挪进项目目录），
    /// 它会变成产品代码的一部分：AOT 体积白涨，而且 File/Process 这些 API 在裁剪下还需要额外配置。
    /// </summary>
    [Fact]
    public void CiScriptStaysOutsideProductCompilation()
    {
        Assert.True(File.Exists(CiScriptPath), "缺少 CI 脚本：" + CiScriptPath);

        foreach (string project in new[] { "ArchivePasswordTestTool\\ArchivePasswordTestTool.csproj", "ArchivePasswordTestTool.Tests\\ArchivePasswordTestTool.Tests.csproj" })
        {
            string text = File.ReadAllText(Path.Combine(TestPaths.RepoRoot, project));
            Assert.DoesNotContain("CiTasks.cs", text, StringComparison.Ordinal);
        }
    }
}
