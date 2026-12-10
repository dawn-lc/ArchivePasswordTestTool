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
            GitHubReleaseResult result = GitHubReleaseResult.Ok(info, authenticated: true);

            Assert.True(result.Success);
            Assert.True(result.Authenticated);
            Assert.Same(info, result.Info);
            Assert.Null(result.Detail);
        }

        /// <summary>成功必须压过失败——否则降级通道一旦成功也会被判成失败</summary>
        [Fact]
        public void SuccessOutranksFailure()
        {
            GitHubReleaseResult failed = GitHubReleaseResult.Fail(GitHubReleaseFailure.RateLimited, "403");
            GitHubReleaseResult succeeded = GitHubReleaseResult.Ok(new GitHubReleaseInfo { TagName = "v1.0.0" }, authenticated: false);

            Assert.Same(succeeded, GitHubReleaseResult.Prefer(failed, succeeded));
            Assert.Same(succeeded, GitHubReleaseResult.Prefer(succeeded, failed));
        }

        /// <summary>两个都成功时保留可认证的那份</summary>
        [Fact]
        public void AuthenticatedSuccessIsPreferredOverUnverifiedOne()
        {
            GitHubReleaseResult unverified = GitHubReleaseResult.Ok(new GitHubReleaseInfo { TagName = "v1.0.0" }, authenticated: false);
            GitHubReleaseResult verified = GitHubReleaseResult.Ok(new GitHubReleaseInfo { TagName = "v1.0.0" }, authenticated: true);

            Assert.Same(verified, GitHubReleaseResult.Prefer(unverified, verified));
            Assert.Same(verified, GitHubReleaseResult.Prefer(verified, unverified));
        }

        /// <summary>失败结果一律不带认证标志</summary>
        [Fact]
        public void FailedResultIsNeverAuthenticated()
        {
            GitHubReleaseResult failed = GitHubReleaseResult.Fail(GitHubReleaseFailure.Network, "timeout");

            Assert.False(failed.Authenticated);
            Assert.False(failed.Success);
        }

        /// <summary>
        /// 自动使用（自我替换 / 自动安装可执行文件）的唯一准入：
        /// 元数据经完整校验，且资产带 sha256 摘要。缺任一条就退化为「提示 + 手动」。
        /// </summary>
        [Theory]
        [InlineData(true, "sha256:" + Digest64, true)]
        [InlineData(false, "sha256:" + Digest64, false)]     // 元数据未认证
        [InlineData(true, null, false)]                       // 资产没有摘要
        [InlineData(true, "", false)]
        [InlineData(true, "sha256:", false)]                 // 摘要为空值
        [InlineData(true, "md5:abc", false)]                // 不是 sha256
        public void AutomaticUseRequiresVerifiedMetadataAndSha256(bool authenticated, string? digest, bool expected)
        {
            GitHubReleaseResult release = GitHubReleaseResult.Ok(
                new GitHubReleaseInfo { TagName = "v1.0.0" }, authenticated);
            var asset = new GitHubAsset { Name = "a.exe", Digest = digest, Url = "https://example.invalid/a" };

            Assert.Equal(expected, GitHubDownloadPolicy.AllowsAutomaticUse(release, asset));
        }

        /// <summary>没有资产时不可能自动使用，且不能因空引用抛异常</summary>
        [Fact]
        public void MissingAssetIsNeverUsable()
        {
            GitHubReleaseResult release = GitHubReleaseResult.Ok(
                new GitHubReleaseInfo { TagName = "v1.0.0" }, authenticated: true);

            Assert.False(GitHubDownloadPolicy.AllowsAutomaticUse(release, null));
            Assert.False(GitHubDownloadPolicy.HasSha256Digest(null));
        }

        private const string Digest64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    }
}
