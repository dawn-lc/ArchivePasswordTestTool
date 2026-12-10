using System.Security.Cryptography;

namespace ArchivePasswordTestTool
{
    /// <summary>下载失败的原因分类（调用方据此决定「重试」还是「换路」）</summary>
    internal enum AssetDownloadFailure
    {
        None,

        /// <summary>所有候选地址 × TLS 组合都失败（网络 / 阻断 / 404）</summary>
        Transfer,

        /// <summary>下载完成但内容对不上（大小或 sha256）</summary>
        Verification,
    }

    /// <summary>一次资产下载的结果</summary>
    internal sealed class AssetDownloadResult
    {
        public required AssetDownloadFailure Failure { get; init; }

        /// <summary>失败原因（直接展示给用户）</summary>
        public string? Error { get; init; }

        /// <summary>
        /// 校验通过时算出的 sha256（大写十六进制）。只有调用方确实需要落旁车时才用得上，
        /// 但它不需要额外代价：校验本来就要把整份文件哈希一遍。
        /// </summary>
        public string? Sha256 { get; init; }

        public bool Success => Failure == AssetDownloadFailure.None;

        public static AssetDownloadResult Ok(string sha256) =>
            new() { Failure = AssetDownloadFailure.None, Sha256 = sha256 };

        public static AssetDownloadResult Fail(AssetDownloadFailure failure, string error) =>
            new() { Failure = failure, Error = error };
    }

    /// <summary>
    /// 下载一个 GitHub Release 资产并校验完整性。
    /// <para>
    /// <b>只做这一件事</b>：把字节从网络搬到磁盘，然后确认字节没被篡改。
    /// 它不知道下载的是本程序的更新还是 hashcat 的发行包，也不知道下完之后该解压还是该改名——
    /// 那些属于调用方的策略。早先这套逻辑长在 <see cref="Upgrade"/> 里，
    /// 导致 hashcat 那边为了复用下载不得不依赖「更新服务」这个语义完全不同的类型。
    /// </para>
    /// <para>
    /// 校验只用 GitHub 返回的 <c>digest</c>，不信任传输过程。这也意味着
    /// <b>没有 digest 的资产会被拒绝</b>：追随最新版时无法预置编译期常量，
    /// 此时「不可校验」与「不安全」是同义词，宁可不装。
    /// </para>
    /// </summary>
    internal static class AssetDownloader
    {
        /// <summary>单个资产的总下载超时（12 MB 在慢速网络上可能要几分钟）</summary>
        private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(10);

        /// <summary>
        /// 建连/握手超时。候选地址最多试 4 次，若沿用 10 分钟，
        /// 一个静默丢包的地址能把退出卡住半小时——建连必须快速失败。
        /// </summary>
        private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);

        /// <summary>TLS 模式顺序：标准握手优先，失败再退降级通道（与查询顺序一致）</summary>
        private static readonly bool[] TlsModes = [false, true];

        /// <summary>
        /// 下载并校验。失败时目标文件已被清理，不留半截文件。
        /// </summary>
        public static AssetDownloadResult Download(GitHubAsset asset, string destination)
        {
            try
            {
                Transfer(asset, destination);
            }
            catch (Exception ex)
            {
                TryDelete(destination);
                return AssetDownloadResult.Fail(AssetDownloadFailure.Transfer, ex.Message);
            }

            try
            {
                string sha256 = Verify(destination, asset);
                return AssetDownloadResult.Ok(sha256);
            }
            catch (Exception ex)
            {
                TryDelete(destination);
                return AssetDownloadResult.Fail(AssetDownloadFailure.Verification, ex.Message);
            }
        }

        /// <summary>
        /// 校验已下载的文件：大小（若提供）+ sha256 digest。
        /// 不通过即抛异常——调用方需要的是失败原因，不是布尔值。
        /// </summary>
        /// <returns>实际算出的 sha256（大写十六进制），供调用方需要时落盘复核</returns>
        /// <exception cref="InvalidDataException">文件为空、大小不符、digest 缺失或不匹配</exception>
        internal static string Verify(string filePath, GitHubAsset asset)
        {
            var file = new FileInfo(filePath);
            if (!file.Exists || file.Length == 0)
            {
                throw new InvalidDataException("downloaded file is empty");
            }

            if (asset.Size > 0 && file.Length != asset.Size)
            {
                throw new InvalidDataException($"size mismatch: expected {asset.Size}, got {file.Length}");
            }

            const string Sha256Prefix = "sha256:";
            if (asset.Digest is not { } digest
                || !digest.StartsWith(Sha256Prefix, StringComparison.OrdinalIgnoreCase))
            {
                // 没有 digest 就无法排除中间人改写与传输损坏。这跟「下载成功」是两件事，
                // 必须分开报，否则用户会以为自己装上了
                throw new InvalidDataException("the release asset carries no sha256 digest");
            }

            using var stream = File.OpenRead(filePath);
            string actual = Convert.ToHexString(SHA256.HashData(stream));
            string expected = digest[Sha256Prefix.Length..];

            if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"sha256 mismatch: expected {expected}, got {actual}");
            }

            return actual;
        }

        /// <summary>
        /// 多个候选地址 × 两种 TLS 模式的兜底矩阵，任一成功即返回。
        /// <para>
        /// 候选一：API 资产地址（<c>api.github.com/.../releases/assets/{id}</c> +
        /// <c>Accept: application/octet-stream</c>，会 302 到下载 CDN）。它比
        /// <c>browser_download_url</c> 更可靠：部分网络环境只阻断 <c>github.com</c>
        /// 而 <c>api.github.com</c> 可用（实测：能查到新版本、却卡在下载握手）。
        /// </para>
        /// <para>
        /// 两种 TLS 模式：标准握手优先，失败再退降级通道（防按域名嗅探的阻断）。
        /// 不对称就会出现「发现得了却下不下来」。降级通道下主机名不参与校验，
        /// 因此它只作为传输手段：能否使用由 <see cref="GitHubDownloadPolicy"/> 在调用方一侧判定，
        /// 内容仍由 <see cref="Verify"/> 按摘要核对。
        /// </para>
        /// </summary>
        private static void Transfer(GitHubAsset asset, string destination)
        {
            Exception? lastError = null;

            foreach ((string Url, bool AcceptOctetStream) candidate in DownloadCandidates(asset))
            {
                foreach (bool useEmptySni in TlsModes)
                {
                    try
                    {
                        Transfer(candidate.Url, destination, useEmptySni, candidate.AcceptOctetStream);
                        return;
                    }
                    catch (Exception ex)
                    {
                        // 半截文件必须清掉：下一次尝试会重新创建覆盖，
                        // 但残留文件可能在全部失败后被误认为下载成功
                        lastError = ex;
                        TryDelete(destination);
                    }
                }
            }

            throw lastError ?? new InvalidOperationException("no download url in release asset");
        }

        /// <summary>候选下载地址，按可靠性降序（API 地址在前）</summary>
        private static IEnumerable<(string Url, bool AcceptOctetStream)> DownloadCandidates(GitHubAsset asset)
        {
            if (!string.IsNullOrWhiteSpace(asset.Url))
            {
                yield return (asset.Url, true);
            }

            if (!string.IsNullOrWhiteSpace(asset.BrowserDownloadUrl))
            {
                yield return (asset.BrowserDownloadUrl, false);
            }
        }

        private static void Transfer(string url, string destination, bool useEmptySni, bool acceptOctetStream)
        {
            using var http = useEmptySni
                ? HttpTransport.CreateClient(DownloadTimeout, ConnectTimeout)
                : HttpTransport.CreateStandardClient(DownloadTimeout, ConnectTimeout);

            // 降级通道禁用自动重定向，改由白名单逐跳跟随（见 RedirectPolicy）：
            // 主机名不校验的通道上，自动跟随等于让对端决定下一跳去哪
            using var response = HttpTransport.SendFollowingRedirects(
                http,
                new Uri(url, UriKind.Absolute),
                request =>
                {
                    if (acceptOctetStream)
                    {
                        // 必须显式声明：否则 api.github.com 会把资产当元数据返回 JSON（200 却下错东西）
                        request.Headers.Accept.ParseAdd("application/octet-stream");
                    }

                    // 资产地址同样是 GitHub 的 API 端点，同样吃匿名配额；带 token 才不会被 403 拦在下载之外
                    GitHubAuth.Apply(request);
                },
                restrictToGitHubHosts: useEmptySni,
                completionOption: HttpCompletionOption.ResponseHeadersRead);

            _ = response.EnsureSuccessStatusCode();

            using var source = response.Content.ReadAsStream();
            using var target = File.Create(destination);
            source.CopyTo(target);
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (Exception)
            {
                // 残留文件会在下次下载时被覆盖
            }
        }
    }
}
