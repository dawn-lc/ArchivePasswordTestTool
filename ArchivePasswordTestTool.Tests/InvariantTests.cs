namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 把「不写下来就会被想当然」的隐式不变量固化成可执行的断言。
/// <para>
/// 与其它测试的区别：这里不验证「某个功能能不能用」，而是钉住<b>语义本身</b>——
/// 上限是不是真的封顶、游标是不是恰好一次、失败时的判定是不是「不可信」。
/// 这类契约一旦被改动，现有功能测试往往照样全绿，只有读到源码的人才会发现。
/// </para>
/// <para>
/// 环境变量会被真正的进程内并行用到，因此每个用例都在 finally 里还原原值。
/// </para>
/// </summary>
public sealed class InvariantTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"ApttInv{Guid.NewGuid():N}");

    public InvariantTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // 残留不影响后续用例（目录名带随机后缀）
        }
    }

    private string WriteDictionary(string name, params string[] lines)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllLines(path, lines);
        return path;
    }

    /// <summary>把环境变量设为给定值并返回原值（调用方负责还原）</summary>
    private static string? Swap(string name, string? value)
    {
        string? previous = Environment.GetEnvironmentVariable(name);
        Environment.SetEnvironmentVariable(name, value);
        return previous;
    }

    // ── 并发上限：显式进程数同样受约束 ────────────────────────────────

    /// <summary>
    /// <c>APTT_PARALLELISM</c> 承诺的是「总并发上限」，显式 <c>APTT_WORKERS</c> 也必须被它截断。
    /// <para>
    /// 这是最容易漏的一处：显式值看起来「用户明确要求了，当然照办」，但两个变量同时存在时，
    /// 用户的意图是「不超过 PARALLELISM」（怕降频、怕挤内存），而残留一个更大的 WORKERS
    /// 就把上限完全绕过了。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("8", "3", 3)]
    [InlineData("8", "16", 8)]      // 上限比显式值大：只收紧，不放大
    [InlineData("4", null, 4)]      // 未设上限：显式值原样生效
    public void ExplicitWorkerCountIsStillCappedByParallelism(string workers, string? cap, int expected)
    {
        string? oldWorkers = Swap(MultiProcess.WorkersEnvVar, workers);
        string? oldCap = Swap(ParallelismLimit.EnvVar, cap);
        try
        {
            Assert.Equal(expected, MultiProcess.ResolveWorkerCount());
        }
        finally
        {
            _ = Swap(MultiProcess.WorkersEnvVar, oldWorkers);
            _ = Swap(ParallelismLimit.EnvVar, oldCap);
        }
    }

    /// <summary>非法的显式进程数视为未设置：退回「按核心数取默认，再截断」</summary>
    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("abc")]
    public void InvalidWorkerCountFallsBackToCappedDefault(string workers)
    {
        string? oldWorkers = Swap(MultiProcess.WorkersEnvVar, workers);
        string? oldCap = Swap(ParallelismLimit.EnvVar, "2");
        try
        {
            Assert.Equal(
                Math.Min(Math.Max(1, Environment.ProcessorCount), 2),
                MultiProcess.ResolveWorkerCount());
        }
        finally
        {
            _ = Swap(MultiProcess.WorkersEnvVar, oldWorkers);
            _ = Swap(ParallelismLimit.EnvVar, oldCap);
        }
    }

    // ── 字典消费：恰好一次、文件序 ────────────────────────────────────

    /// <summary>Count 与实际可服务次数精确相等：第 Count+1 次 Pop 必然返回 null</summary>
    [Fact]
    public void CountEqualsExactlyServablePops()
    {
        using var dictionary = new PasswordDictionary(WriteDictionary("d1.txt", "a", "b", "c"));

        Assert.Equal(3, dictionary.Count);
        Assert.NotNull(dictionary.Pop());
        Assert.NotNull(dictionary.Pop());
        Assert.NotNull(dictionary.Pop());
        Assert.Null(dictionary.Pop());
    }

    /// <summary>构造期去重且保持文件序：重复行只在首次出现的位置被服务一次</summary>
    [Fact]
    public void DedupKeepsFileOrder()
    {
        using var dictionary = new PasswordDictionary(WriteDictionary("d2.txt", "b", "a", "b", "c", "a"));

        Assert.Equal(3, dictionary.Count);
        Assert.Equal("b", dictionary.Pop());
        Assert.Equal("a", dictionary.Pop());
        Assert.Equal("c", dictionary.Pop());
        Assert.Null(dictionary.Pop());
    }

    /// <summary>在线密码插到队首，且与文件内重复时只测一次（同一轮内 exactly-once 成立）</summary>
    [Fact]
    public void OnlinePasswordGoesFirstAndIsDeduplicated()
    {
        using var dictionary = new PasswordDictionary(WriteDictionary("d3.txt", "a", "b", "c"), onlinePassword: "b");

        Assert.Equal(3, dictionary.Count);
        Assert.Equal("b", dictionary.Pop());
        Assert.Equal("a", dictionary.Pop());
        Assert.Equal("c", dictionary.Pop());
        Assert.Null(dictionary.Pop());
    }

    /// <summary>
    /// 16 线程纯 Pop 时每个密码恰好被服务一次。
    /// <para>
    /// 游标用原子取号实现后这条仍然必须成立：「原子」只保证不重复领号，
    /// 而「领到之后才置空」与「置空之后才读取」的区别正好在这里暴露。
    /// </para>
    /// </summary>
    [Fact]
    public void ConcurrentPopServicesEachPasswordExactlyOnce()
    {
        string[] words = Enumerable.Range(0, 5000).Select(index => "w" + index).ToArray();
        using var dictionary = new PasswordDictionary(WriteDictionary("d4.txt", words));

        var served = new System.Collections.Concurrent.ConcurrentBag<string>();

        Parallel.For(0, 16, _ =>
        {
            string? password;
            while ((password = dictionary.Pop()) is not null)
            {
                served.Add(password);
            }
        });

        Assert.Equal(words.Length, served.Count);
        Assert.Equal(words.Length, served.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>Dispose 之后 Pop 立即返回 null，不会吐出已经被清空的槽</summary>
    [Fact]
    public void PopAfterDisposeReturnsNothing()
    {
        var dictionary = new PasswordDictionary(WriteDictionary("d5.txt", "a", "b"));

        dictionary.Dispose();

        Assert.Null(dictionary.Pop());
    }

    // ── 批大小：分给每个进程的活不过细也不过粗 ────────────────────────

    /// <summary>批大小公式的边界：小字典收缩、大字典饱和、且永不小于下限</summary>
    [Theory]
    [InlineData(100, 20, 8)]        // 100 / (20×4) → 2，被下限抬到 8
    [InlineData(300, 20, 8)]        // 3.75 → 4，同样被抬到 8
    [InlineData(5000, 20, 63)]      // 62.5 → 63
    [InlineData(100000, 20, 64)]    // 饱和到上限
    public void BatchSizeFollowsFormula(int count, int workers, int expected)
    {
        Assert.Equal(expected, MultiProcess.ResolveBatchSize(count, workers));
    }

    // ── 信任边界：不可信的一律不能自动使用 ────────────────────────────

    /// <summary>
    /// 只有 https 且落在 GitHub 分发域名下才允许跟随重定向。
    /// <para>
    /// 降级通道不校验主机名，主机名白名单是这条路上唯一的约束：
    /// 把 <c>github.com.evil.com</c> 这类前缀相同的钓鱼域名判成可信，等于白名单形同虚设。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("https://github.com/dawn-lc/x/releases/download/v1/a.exe", true)]
    [InlineData("https://api.github.com/repos/x/y/releases/assets/1", true)]
    [InlineData("https://objects.githubusercontent.com/abc", true)]
    [InlineData("https://release-assets.githubusercontent.com/abc", true)]
    [InlineData("http://github.com/x", false)]                          // 明文一律不跟随
    [InlineData("https://evil.com/github.com", false)]
    [InlineData("https://github.com.evil.com/x", false)]
    [InlineData("https://notgithub.com/x", false)]
    [InlineData("https://raw.githubusercontent.com.evil.com/x", false)]
    public void OnlyGitHubHostsMayBeFollowed(string url, bool expected)
    {
        Assert.Equal(expected, RedirectPolicy.IsTrustedGitHubHost(new Uri(url)));
    }

    /// <summary>在线服务地址的明文判定：https 与环回不提示，其余一律提示</summary>
    [Theory]
    [InlineData("https://example.com/api", false)]
    [InlineData("HTTPS://example.com/api", false)]
    [InlineData("http://127.0.0.1:8080", false)]
    [InlineData("http://localhost:8080", false)]
    [InlineData("http://[::1]:8080", false)]
    [InlineData("http://example.com/api", true)]
    [InlineData("http://192.168.1.10:8080", true)]
    [InlineData("", false)]
    [InlineData("not a url", true)]
    public void InsecureTransportIsWarnedOnlyWhenItLeavesTheMachine(string url, bool expected)
    {
        Assert.Equal(expected, OnlineService.ShouldWarnInsecure(url));
    }

    /// <summary>
    /// 待应用更新只有「文件存在 + 摘要一致」才可应用。
    /// <para>
    /// 下载时的校验只描述当时的状态；文件要躺到下次启动才执行，中间可能被改写。
    /// 摘要旁车缺失、内容不完整、摘要对不上，三种情况都必须判为不可应用。
    /// </para>
    /// </summary>
    [Fact]
    public void PendingUpdateRequiresMatchingDigestSidecar()
    {
        string payload = Path.Combine(_directory, "app.exe");
        string sidecar = Path.Combine(_directory, "app.exe.sha256");

        byte[] bytes = [1, 2, 3, 4, 5];
        File.WriteAllBytes(payload, bytes);
        string digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));

        // 无旁车：不可应用
        Assert.False(PendingUpdate.ReadyMatchesDigest(payload, sidecar));

        // 旁车完整：可应用（大小写不敏感，前缀可有可无）
        PendingUpdate.WriteDigest(sidecar, digest);
        Assert.True(PendingUpdate.ReadyMatchesDigest(payload, sidecar));

        // 内容变了：不可应用
        File.AppendAllText(payload, "x");
        Assert.False(PendingUpdate.ReadyMatchesDigest(payload, sidecar));

        // 旁车残缺：不可应用（不能用「有个文件就叫有摘要」）
        File.WriteAllText(sidecar, "sha256:abc");
        Assert.False(PendingUpdate.ReadyMatchesDigest(payload, sidecar));
    }

    // ── 下载失败必须清干净 ────────────────────────────────────────────

    /// <summary>摘要缺失的资产校验必须失败（没有摘要就没有独立依据，不能被当成「下载成功」）</summary>
    [Fact]
    public void AssetVerificationRejectsMissingDigest()
    {
        string path = Path.Combine(_directory, "noDigest.bin");
        File.WriteAllBytes(path, [9, 8, 7]);

        var asset = new GitHubAsset
        {
            Name = "x.bin",
            Size = 3,
            Digest = null,
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        _ = Assert.Throws<InvalidDataException>(() => AssetDownloader.Verify(path, asset));
    }

    /// <summary>校验通过时把算出的摘要交回来：调用方要落旁车，不该再哈希一遍整份文件</summary>
    [Fact]
    public void AssetVerificationReturnsDigestForRecording()
    {
        string path = Path.Combine(_directory, "withDigest.bin");
        byte[] bytes = [4, 5, 6];
        File.WriteAllBytes(path, bytes);

        string expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));

        var asset = new GitHubAsset
        {
            Name = "x.bin",
            Size = bytes.Length,
            Digest = "sha256:" + expected,
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        Assert.Equal(expected, AssetDownloader.Verify(path, asset), ignoreCase: true);
    }

    // ── 命令行参数：Flag 匹配必须忽略大小写 ──────────────────────────

    /// <summary>
    /// <c>-Flag</c> 的匹配忽略大小写，且必须与 <c>Options.HasFlag</c> 同口径。
    /// <para>
    /// 这条曾经是不对称的：<c>-noquery</c> 能识别（走 HasFlag），而 <c>-d dict.txt</c> 不识别
    /// （走 Array.IndexOf 的区分大小写重载）。用户手打参数混大小写是常态，而后果是
    /// 「路径参数被静默忽略」——程序会转而进入交互询问，看起来像另一个 bug。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("-d", "dict.txt", "dict.txt")]
    [InlineData("-D", "dict.txt", "dict.txt")]
    [InlineData("-f", "secret.7z", "secret.7z")]
    [InlineData("-F", "secret.7z", "secret.7z")]
    [InlineData("-NoQuery", "x", "x")]
    [InlineData("-noquery", "x", "x")]
    public void FlagsAreMatchedCaseInsensitively(string flag, string value, string expected)
    {
        string[] args = [flag, value];

        Assert.Equal(expected, Arguments.GetParameter(args, flag.TrimStart('-'), "未提供"));
        Assert.True(Arguments.StartupParametersCheck(args, flag.TrimStart('-')));
    }

    /// <summary>缺 Flag、缺值、空值都退回默认值</summary>
    [Theory]
    [InlineData(new string[0], false)]
    [InlineData(new[] { "-d" }, false)]
    [InlineData(new[] { "-d", "" }, false)]
    [InlineData(new[] { "-NoQuery" }, false)]
    [InlineData(new[] { "-d", "dict.txt" }, true)]
    public void MissingFlagOrValueFallsBackToDefault(string[] args, bool expected)
    {
        const string Fallback = "未提供";

        Assert.Equal(expected ? args[1] : Fallback, Arguments.GetParameter(args, "d", Fallback));
        Assert.Equal(expected, Arguments.StartupParametersCheck(args, "d"));
    }
}
