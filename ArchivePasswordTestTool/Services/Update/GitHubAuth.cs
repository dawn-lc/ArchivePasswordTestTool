using System.Net.Http.Headers;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// GitHub 访问凭证。
    /// <para>
    /// <b>为什么需要它</b>：GitHub 的匿名 API 配额是每 IP 每小时 60 次，而「每 IP」在现实中往往意味着
    /// 一整个办公室、一个校园网或一个运营商 CGNAT 出口，很容易被同网段的其它请求耗尽。
    /// 配额耗尽时服务端返回 <c>403 API rate limit exceeded</c>，此时<b>连最新版本号都查不到</b>——
    /// 不是我们的代码有问题，而是共享出口被别人用完了。带上 token 后配额升到每小时 5000 次，问题立刻消失。
    /// </para>
    /// <para>
    /// 只用环境变量，不接受命令行参数：参数会留在进程列表与 shell 历史里，而 token 是长期凭证。
    /// <c>APTT_GITHUB_TOKEN</c> 优先，其次认全局惯用的 <c>GITHUB_TOKEN</c>。
    /// 不设 token 时行为不变，只是匿名配额。
    /// </para>
    /// <para>
    /// <b>只发给 GitHub</b>：本类必须在每个请求上显式调用 <see cref="Apply"/>，
    /// 绝不能塞进 <see cref="HttpTransport"/> 的 <c>DefaultRequestHeaders</c>——
    /// 那个工厂同时服务在线服务查询等第三方地址，把 token 带过去就是凭证泄漏。
    /// </para>
    /// </summary>
    internal static class GitHubAuth
    {
        /// <summary>本程序专用环境变量（优先级最高）</summary>
        internal const string TokenEnvironmentVariable = "APTT_GITHUB_TOKEN";

        /// <summary>通用环境变量（CI 与 gh 生态的惯例名）</summary>
        internal const string FallbackTokenEnvironmentVariable = "GITHUB_TOKEN";

        /// <summary>
        /// 当前可用的 token；没有则返回 <see langword="null"/>。
        /// 每次读取环境变量而不缓存：进程内改变量（测试就是这么做的）要能立即生效。
        /// </summary>
        internal static string? Token => Read(TokenEnvironmentVariable) ?? Read(FallbackTokenEnvironmentVariable);

        /// <summary>是否配置了凭证</summary>
        internal static bool HasToken => Token is not null;

        /// <summary>
        /// 规范化一个候选值：空白视为未设置，两端空白会被去掉
        /// （从注册表或 shell 复制的变量常带未尾回车，直接当 header 用会发不出去）。
        /// </summary>
        internal static string? Normalize(string? value) =>
            string.IsNullOrWhiteSpace(value) ? null : value.Trim();

        /// <summary>给发往 GitHub 的请求附加 <c>Authorization: Bearer</c></summary>
        internal static void Apply(HttpRequestMessage request)
        {
            if (Token is { } token)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }
        }

        private static string? Read(string name) => Normalize(Environment.GetEnvironmentVariable(name));
    }
}
