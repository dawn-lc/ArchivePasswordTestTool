using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// HTTP 传输统一工厂：所有出站请求的 HttpClient 都从这里构造，保证带同一份版本标识。
    /// <para>
    /// 两种客户端：<see cref="CreateClient(TimeSpan)"/> 清空空 SNI——部分网络环境的中间设备
    /// 按 TLS SNI 域名嗅探并阻断发往 github.com 的连接，清空后握手不再携带域名，
    /// 可回退到按 IP 路由从而恢复 api.github.com 访问；代价是服务器在无 SNI 时返回默认站点证书，
    /// 主机名必然不匹配，故仅豁免名称不匹配错误，证书链有效性/有效期仍严格校验。
    /// </para>
    /// <para>
    /// <see cref="CreateStandardClient(TimeSpan)"/> 保留正常 SNI 与完整证书校验，
    /// 用于地址可由用户指定（<c>-Api</c>）或不需要规避嗅探的场景。
    /// </para>
    /// </summary>
    internal static class HttpTransport
    {
        /// <summary>
        /// 出站请求的统一标识（<c>ArchivePasswordTestTool x.y.z-Type</c>）。
        /// 所有 HTTP 客户端都必须带上，服务端可据此区分客户端版本。
        /// </summary>
        internal static string UserAgent =>
            $"ArchivePasswordTestTool {Program.VersionText}-{Program.VersionType}";

        /// <summary>
        /// 创建空 SNI 客户端：握手不携带域名，绕过按 SNI 嗅探的中间设备。
        /// 代价是服务器返回默认站点证书导致主机名必然不匹配——仅豁免该错误，
        /// 证书链有效性与有效期仍严格校验。
        /// </summary>
        /// <param name="timeout">整体超时（含传输）</param>
        /// <param name="connectTimeout">建连/握手超时；不指定则与 <paramref name="timeout"/> 相同</param>
        /// <param name="followRedirects">
        /// 是否让传输层自动跟随 3xx。默认 <see langword="false"/>：空 SNI 通道主机名不参与校验，
        /// 自动跟随等于把「下一跳去哪」交给对端决定——只有调用方按域名白名单逐跳跟随，
        /// 才能把「响应确实来自 GitHub 的基础设施」守住。需要自动跟随的调用方必须显式传入。
        /// </param>
        public static HttpClient CreateClient(TimeSpan timeout, TimeSpan? connectTimeout = null, bool followRedirects = false)
        {
            var handler = new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                AllowAutoRedirect = followRedirects,
                ConnectTimeout = connectTimeout ?? timeout,
                SslOptions = new SslClientAuthenticationOptions
                {
                    // 空 TargetHost：SslStream 客户端不再发送 SNI 扩展（防按域名嗅探阻断）
                    TargetHost = string.Empty,
                    RemoteCertificateValidationCallback = (_, _, _, errors) =>
                        (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None,
                },
            };

            return CreateHttpClient(handler, timeout);
        }

        /// <summary>创建标准 TLS 客户端（带 SNI，完整证书校验），作为空 SNI 失败时的回退</summary>
        public static HttpClient CreateStandardClient(TimeSpan timeout, TimeSpan? connectTimeout = null)
        {
            var handler = new SocketsHttpHandler
            {
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                AllowAutoRedirect = true,
                ConnectTimeout = connectTimeout ?? timeout,
            };

            return CreateHttpClient(handler, timeout);
        }

        /// <summary>统一装配：所有出站客户端都必须带版本标识，避免各调用点各写一份（漏写即丢失版本信息）</summary>
        private static HttpClient CreateHttpClient(SocketsHttpHandler handler, TimeSpan timeout)
        {
            var client = new HttpClient(handler) { Timeout = timeout };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
            return client;
        }

        /// <summary>
        /// 发一个 GET 并按策略跟随重定向，返回最后一个响应（调用方负责释放）。
        /// <para>
        /// <paramref name="restrictToGitHubHosts"/> 为 true 时逐跳手动跟随，每一跳都要求 https
        /// 且落在 <see cref="RedirectPolicy.IsTrustedGitHubHost"/> 白名单内；为 false 时直接把
        /// 响应交回去（传输层已自动跟随，标准通道的证书校验会挡住错误目标）。
        /// </para>
        /// <para>
        /// 每一跳都重新调用 <paramref name="configure"/>：<c>Accept</c> 与 <c>Authorization</c>
        /// 是请求级头，重建请求就会丢，漏掉时表现为「第二跳返回 404 或限流」。
        /// </para>
        /// </summary>
        /// <param name="http">已按需选择 TLS 模式的客户端</param>
        /// <param name="uri">首个地址</param>
        /// <param name="configure">给每个请求加头（Accept / 认证）</param>
        /// <param name="restrictToGitHubHosts">是否启用域名白名单（降级通道必须启用）</param>
        /// <param name="completionOption">读响应的方式（下载用 <c>ResponseHeadersRead</c>）</param>
        public static HttpResponseMessage SendFollowingRedirects(
            HttpClient http,
            Uri uri,
            Action<HttpRequestMessage>? configure = null,
            bool restrictToGitHubHosts = false,
            HttpCompletionOption completionOption = HttpCompletionOption.ResponseContentRead)
        {
            Uri current = uri;

            for (int hop = 0; ; hop++)
            {
                var request = new HttpRequestMessage(HttpMethod.Get, current);
                configure?.Invoke(request);

                HttpResponseMessage response = http.Send(request, completionOption);

                if (!RedirectPolicy.IsRedirect(response.StatusCode) || hop >= RedirectPolicy.MaxRedirects)
                {
                    return response;
                }

                Uri? location = response.Headers.Location;
                if (location is null)
                {
                    return response;
                }

                Uri next = location.IsAbsoluteUri ? location : new Uri(current, location);

                if (restrictToGitHubHosts && !RedirectPolicy.IsTrustedGitHubHost(next))
                {
                    response.Dispose();
                    throw new HttpRequestException($"降级通道拒绝跟随重定向：{next.Host}");
                }

                response.Dispose();
                current = next;
            }
        }
    }
}
