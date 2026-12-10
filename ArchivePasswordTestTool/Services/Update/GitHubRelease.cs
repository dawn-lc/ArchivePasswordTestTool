using System.Text.Json;
using System.Text.Json.Serialization;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// GitHub Release 的最小模型（只保留取资产所需字段）。
    /// <para>
    /// 与「谁在用它」无关：自动更新用它找自己的 exe，hashcat 获取用它找 <c>.7z</c>。
    /// 因此它属于通用的 GitHub 层，而不是 <c>Upgrade</c> 的私有类型——
    /// 早先叫 <c>UpgradeAsset</c> 时，hashcat 那边 import 一个叫 Upgrade 的东西纯属误导。
    /// </para>
    /// </summary>
    internal sealed class GitHubReleaseInfo
    {
        [JsonPropertyName("tag_name")]
        public string? TagName { get; set; }

        [JsonPropertyName("html_url")]
        public string? HtmlUrl { get; set; }

        [JsonPropertyName("prerelease")]
        public bool Prerelease { get; set; }

        [JsonPropertyName("draft")]
        public bool Draft { get; set; }

        [JsonPropertyName("assets")]
        public List<GitHubAsset>? Assets { get; set; }

        /// <summary>首个可下载的 exe 资产（本程序自身单文件发布的唯一产物）</summary>
        public GitHubAsset? MainAsset =>
            Assets?.FirstOrDefault(asset =>
                asset.Name is not null
                && asset.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && asset.HasDownloadUrl);

        /// <summary>
        /// 按文件名精确查找资产（大小写不敏感）。用于「名字可预测」的资产，
        /// 例如 hashcat 的 <c>hashcat-8.1.0.7z</c>——同目录里还有个 <c>.asc</c> 签名，
        /// 用「第一个匹配后缀」那种选法会挑错。
        /// </summary>
        public GitHubAsset? FindAsset(string name) =>
            Assets?.FirstOrDefault(asset =>
                asset.HasDownloadUrl
                && string.Equals(asset.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Release 附件（GitHub 会提供 digest，用于校验下载完整性）</summary>
    internal sealed class GitHubAsset
    {
        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("size")]
        public long Size { get; set; }

        [JsonPropertyName("browser_download_url")]
        public string? BrowserDownloadUrl { get; set; }

        /// <summary>
        /// API 形式的资产地址（<c>api.github.com/.../releases/assets/{id}</c>）。
        /// 带上 <c>Accept: application/octet-stream</c> 时它直接 302 到下载 CDN，
        /// 是 <see cref="BrowserDownloadUrl"/> 走不通时的可行替代（见 <see cref="AssetDownloader"/>）。
        /// </summary>
        [JsonPropertyName("url")]
        public string? Url { get; set; }

        /// <summary>形如 <c>sha256:abcdef...</c>；旧资产可能为空</summary>
        [JsonPropertyName("digest")]
        public string? Digest { get; set; }

        /// <summary>是否至少有一个可用的下载地址</summary>
        public bool HasDownloadUrl =>
            !string.IsNullOrWhiteSpace(Url) || !string.IsNullOrWhiteSpace(BrowserDownloadUrl);
    }

    /// <summary>GitHub Release 的只读查询（源生成序列化：IL 裁剪后反射式 JsonSerializer 被禁用）</summary>
    [JsonSourceGenerationOptions(WriteIndented = false)]
    [JsonSerializable(typeof(GitHubReleaseInfo))]
    internal partial class GitHubJsonContext : JsonSerializerContext
    {
    }

    /// <summary>查 Release 失败的原因</summary>
    internal enum GitHubReleaseFailure
    {
        None,

        /// <summary>仓库或发行版不存在（404）</summary>
        NotFound,

        /// <summary>凭证被拒绝（401）——内部会退回匿名重试，正常情况下不会外泄给调用方</summary>
        Unauthorized,

        /// <summary>匿名配额耗尽（403 / 429）——换个出口或带 token 即可</summary>
        RateLimited,

        /// <summary>连不上、超时、响应无法解析</summary>
        Network,
    }

    /// <summary>
    /// 一次 Release 查询的结果。
    /// <para>
    /// 为什么要有失败分类：update 检查「查不到就算了」，而 hashcat 获取<b>必须装</b>，
    /// 两者的处置完全不同。尤其是「限流」——用户看到 <c>403</c> 会以为程序坏了，
    /// 必须明确告诉他是共享出口用完了匿名配额、带个 token 就能解决。
    /// 只返回 <see langword="null"/> 的那种写法扔掉了这个区别。
    /// </para>
    /// </summary>
    internal sealed class GitHubReleaseResult
    {
        public required GitHubReleaseFailure Failure { get; init; }

        /// <summary>成功时的发行信息</summary>
        public GitHubReleaseInfo? Info { get; init; }

        /// <summary>失败诊断（含服务端返回的原因，便于用户自查）</summary>
        public string? Detail { get; init; }

        /// <summary>
        /// 这份元数据是否来自<b>完整校验</b>的通道（证书链 + 主机名）。
        /// <para>
        /// 调用方据此决定「能不能拿它去自动替换自身 / 自动安装可执行文件」：
        /// 降级通道仍可用于提示，但不足以作为自动执行的依据（见 <see cref="GitHubDownloadPolicy"/>）。
        /// </para>
        /// </summary>
        public bool Authenticated { get; init; }

        public bool Success => Info is not null;

        public static GitHubReleaseResult Ok(GitHubReleaseInfo info, bool authenticated) =>
            new() { Failure = GitHubReleaseFailure.None, Info = info, Authenticated = authenticated };

        public static GitHubReleaseResult Fail(GitHubReleaseFailure failure, string detail) =>
            new() { Failure = failure, Detail = detail };

        /// <summary>
        /// 合并两次尝试的结果：成功优先于失败；两个都成功时优先来源可认证的那份；
        /// 都失败时保留信息量最大的那个（限流 &gt; 凭证无效 &gt; 不存在 &gt; 网络），
        /// 因为限流有明确的解法，网络错误只是「再试一次」。
        /// </summary>
        internal static GitHubReleaseResult Prefer(GitHubReleaseResult left, GitHubReleaseResult right)
        {
            if (left.Success != right.Success)
            {
                return left.Success ? left : right;
            }

            if (left.Success)
            {
                return left.Authenticated || !right.Authenticated ? left : right;
            }

            return Rank(right.Failure) > Rank(left.Failure) ? right : left;
        }

        private static int Rank(GitHubReleaseFailure failure) => failure switch
        {
            GitHubReleaseFailure.Unauthorized => 4,
            GitHubReleaseFailure.RateLimited => 3,
            GitHubReleaseFailure.NotFound => 2,
            GitHubReleaseFailure.Network => 1,
            _ => 0,
        };
    }

    /// <summary>
    /// 降级通道的可用范围。
    /// <para>
    /// 降级通道豁免了主机名校验（<see cref="HttpTransport.CreateClient"/>），
    /// 因此它给出的 <c>tag</c>、资产地址与 <c>digest</c> 只能当作「可能的线索」，
    /// 不能作为自动执行的依据——用同一份响应中的 <c>digest</c> 去校验同一份响应指向的文件，
    /// 两端同源，校验不提供任何额外保证。
    /// </para>
    /// <para>
    /// 所以：<b>只允许在元数据经完整校验、且资产带 sha256 摘要时自动使用</b>；
    /// 其余情况一律退化为「提示 + 引导用户手动确认」。
    /// </para>
    /// </summary>
    internal static class GitHubDownloadPolicy
    {
        /// <summary>资产是否带可验证的 sha256 摘要</summary>
        public static bool HasSha256Digest(GitHubAsset? asset) =>
            asset?.Digest is { Length: > 0 } digest
            && digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            && digest.Length > "sha256:".Length;

        /// <summary>是否允许根据本次查询结果自动下载并使用（替换自身 / 安装可执行文件）</summary>
        public static bool AllowsAutomaticUse(GitHubReleaseResult release, GitHubAsset? asset) =>
            release.Authenticated && HasSha256Digest(asset);
    }

    /// <summary>
    /// 查 GitHub Release。与「查来干什么」无关：更新检查查自己的最新版，
    /// hashcat 获取查上游的最新版，两边走同一套 TLS 兜底与同一个 token。
    /// <para>
    /// <b>顺序：标准握手优先。</b>它同时校验证书链与主机名，是唯一能确认「响应确实来自 GitHub」的通道；
    /// 失败后才退回降级通道作尝试。降级结果带 <see cref="GitHubReleaseResult.Authenticated"/>=false，
    /// 使用方按 <see cref="GitHubDownloadPolicy"/> 限制它的用途。
    /// </para>
    /// <para>
    /// 降级通道存在的原因：部分网络的中间设备按 TLS SNI 域名嗅探并阻断 <c>github.com</c>，
    /// 清空 SNI 后可回退到按 IP 路由。两者都要试，否则会出现「更新检查能过、另一条路却过不去」的不对称。
    /// </para>
    /// </summary>
    internal static class GitHubReleaseApi
    {
        /// <summary>查询超时（API 只返回一个小 JSON）</summary>
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

        /// <summary>
        /// 查 <paramref name="repository"/>（<c>owner/name</c>）的最新稳定 Release。
        /// 失败时仍然返回结果对象，由调用方按 <see cref="GitHubReleaseResult.Failure"/> 决定怎么报。
        /// </summary>
        public static GitHubReleaseResult FetchLatest(string repository)
        {
            string url = $"https://api.github.com/repos/{repository}/releases/latest";
            GitHubReleaseResult? firstOutcome = null;

            try
            {
                GitHubReleaseResult outcome = Fetch(url, useEmptySni: false);
                if (outcome.Success)
                {
                    return outcome;
                }

                firstOutcome = outcome;
            }
            catch (Exception ex)
            {
                // 标准握手失败（DNS/连接/证书链问题）→ 记下来，退回降级通道
                firstOutcome = GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, ex.Message);
            }

            try
            {
                return GitHubReleaseResult.Prefer(firstOutcome!, Fetch(url, useEmptySni: true));
            }
            catch (Exception ex)
            {
                return GitHubReleaseResult.Prefer(
                    firstOutcome!,
                    GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, ex.Message));
            }
        }

        private static GitHubReleaseResult Fetch(string url, bool useEmptySni)
        {
            GitHubReleaseResult result = FetchOnce(url, useEmptySni, withAuth: true);

            // token 过期或被吊销时的 401 必须能退回匿名：GITHUB_TOKEN 常被用户给别的工具设过，
            // 一个失效的全局变量不该让本程序的安装彻底不可用（匿名配额可能还有余量）
            return result.Failure == GitHubReleaseFailure.Unauthorized
                ? FetchOnce(url, useEmptySni, withAuth: false)
                : result;
        }

        private static GitHubReleaseResult FetchOnce(string url, bool useEmptySni, bool withAuth)
        {
            using var http = useEmptySni
                ? HttpTransport.CreateClient(Timeout)
                : HttpTransport.CreateStandardClient(Timeout);

            // 降级通道禁用自动重定向，改由白名单逐跳跟随（见 RedirectPolicy）。
            // 标准通道交给传输层自动跟随（证书链与主机名都校验过，目标不可能被改写）。
            using var response = HttpTransport.SendFollowingRedirects(
                http,
                new Uri(url, UriKind.Absolute),
                request =>
                {
                    request.Headers.Accept.ParseAdd("application/vnd.github+json");

                    if (withAuth)
                    {
                        GitHubAuth.Apply(request);
                    }
                },
                restrictToGitHubHosts: useEmptySni);

            string body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

            if (!response.IsSuccessStatusCode)
            {
                int code = (int)response.StatusCode;
                GitHubReleaseFailure failure = code switch
                {
                    401 => GitHubReleaseFailure.Unauthorized,
                    404 => GitHubReleaseFailure.NotFound,
                    403 or 429 => GitHubReleaseFailure.RateLimited,
                    _ => GitHubReleaseFailure.Network,
                };

                return GitHubReleaseResult.Fail(failure, $"HTTP {code}: {Summarize(body)}");
            }

            return JsonSerializer.Deserialize(body, GitHubJsonContext.Default.GitHubReleaseInfo) is { } info
                ? GitHubReleaseResult.Ok(info, authenticated: !useEmptySni)
                : GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, "empty release payload");
        }

        /// <summary>把 API 的错误 body 压成一行（它形如 <c>{"message":"...","documentation_url":"..."}</c>）</summary>
        private static string Summarize(string body)
        {
            if (string.IsNullOrWhiteSpace(body))
            {
                return "no response body";
            }

            try
            {
                using var document = JsonDocument.Parse(body);
                if (document.RootElement.TryGetProperty("message", out JsonElement message)
                    && message.GetString() is { Length: > 0 } text)
                {
                    return text;
                }
            }
            catch (JsonException)
            {
                // 不是 JSON（代理返回的 HTML 错误页之类）→ 原样截断
            }

            string flat = body.ReplaceLineEndings(" ").Trim();
            return flat.Length <= 200 ? flat : flat[..200] + "...";
        }
    }
}
