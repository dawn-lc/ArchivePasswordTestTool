namespace ArchivePasswordTestTool.Tests
{
    /// <summary>
    /// GitHub 访问层的纯逻辑测试：凭证规范化与失败分类的优先级。
    /// <para>
    /// 这里刻意不碰进程环境变量：端到端安装测试用的是<b>环境里现成的</b> token，
    /// 如果在另一个测试里临时清空 <c>APTT_GITHUB_TOKEN</c>，两者并发就会互相干扰
    /// （安装测试会突然被限流）。所以能测纯函数的就别测副作用。
    /// </para>
    /// </summary>
    public sealed class GitHubAccessTests
    {
        [Theory]
        [InlineData(" ghp_abc123 ", "ghp_abc123")]
        [InlineData("ghp_abc123", "ghp_abc123")]
        [InlineData("\tghp_abc123\r\n", "ghp_abc123")]
        public void TokenValuesAreTrimmed(string raw, string expected) =>
            Assert.Equal(expected, GitHubAuth.Normalize(raw));

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("\r\n")]
        public void BlankTokenCountsAsUnset(string? raw) =>
            Assert.Null(GitHubAuth.Normalize(raw));

        /// <summary>限流最有价值（有明确解法），其次是凭证无效、不存在，最后是网络错误</summary>
        [Fact]
        public void RateLimitOutranksOtherFailures()
        {
            GitHubReleaseResult rateLimited = GitHubReleaseResult.Fail(GitHubReleaseFailure.RateLimited, "403");
            GitHubReleaseResult notFound = GitHubReleaseResult.Fail(GitHubReleaseFailure.NotFound, "404");
            GitHubReleaseResult network = GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, "timeout");
            GitHubReleaseResult unauthorized = GitHubReleaseResult.Fail(GitHubReleaseFailure.Unauthorized, "401");

            Assert.Same(rateLimited, GitHubReleaseResult.Prefer(network, rateLimited));
            Assert.Same(rateLimited, GitHubReleaseResult.Prefer(notFound, rateLimited));
            Assert.Same(notFound, GitHubReleaseResult.Prefer(network, notFound));
            Assert.Same(unauthorized, GitHubReleaseResult.Prefer(rateLimited, unauthorized));
        }

        /// <summary>两次尝试同样失败时保留先试的那一次，不为等价失败改变原因</summary>
        [Fact]
        public void EqualFailuresKeepTheFirstOutcome()
        {
            GitHubReleaseResult first = GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, "empty sni failed");
            GitHubReleaseResult second = GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, "standard handshake failed");

            Assert.Same(first, GitHubReleaseResult.Prefer(first, second));
        }

        /// <summary>成功结果不参与排名：调用方总是先看 <c>Success</c></summary>
        [Fact]
        public void SuccessfulResultCarriesReleaseInfo()
        {
            var info = new GitHubReleaseInfo { TagName = "v8.1.0" };
            GitHubReleaseResult result = GitHubReleaseResult.Ok(info);

            Assert.True(result.Success);
            Assert.Same(info, result.Info);
            Assert.Null(result.Detail);
        }
    }
}
