using System.Net;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 重定向跟随策略。集中在一处，因为「跟到哪里」是信任边界的一部分，
    /// 不能由每个调用点各写一份。
    /// <para>
    /// 空 SNI 通道（<see cref="HttpTransport.CreateClient"/>）不校验主机名——这正是它能
    /// 绕过按域名嗅探阻断的原因。在这种通道上让传输层自动跟随 3xx，等于把「下一跳去哪」
    /// 完全交给对端决定：中间人可以回一个指向任意主机的 302，我们照样会把请求（包括
    /// <c>Authorization</c> 头）发过去。标准通道没有这个问题（证书链与主机名都校验过），
    /// 因此只在降级通道上启用下面这套手动跟随。
    /// </para>
    /// </summary>
    internal static class RedirectPolicy
    {
        /// <summary>手动跟随的最大跳数。GitHub 的资产下载通常只有 1 跳（api → CDN）。</summary>
        internal const int MaxRedirects = 5;

        /// <summary>重定向目标是否仍属于 GitHub 的分发基础设施（https + 域名后缀白名单）</summary>
        internal static bool IsTrustedGitHubHost(Uri uri)
        {
            if (!uri.IsAbsoluteUri || !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string host = uri.Host;

            return host.Equals("github.com", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase)
                || host.Equals("githubusercontent.com", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>是否为需要跟随的重定向状态码</summary>
        internal static bool IsRedirect(HttpStatusCode status) =>
            status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect
                or HttpStatusCode.PermanentRedirect;
    }
}
