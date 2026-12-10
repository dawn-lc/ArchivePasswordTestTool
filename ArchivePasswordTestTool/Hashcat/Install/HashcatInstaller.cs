using ArchivePasswordTestTool.Properties;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>安装结果</summary>
    internal enum HashcatInstallStatus
    {
        /// <summary>缓存里已有可用版本</summary>
        AlreadyInstalled,

        /// <summary>本次下载并解压完成</summary>
        Installed,

        /// <summary>取发行信息失败（网络 / 限流 / 没有可用资产）</summary>
        ReleaseUnavailable,

        /// <summary>下载失败（网络 / 被拦截）</summary>
        DownloadFailed,

        /// <summary>校验不通过（大小或 sha256 不符，或资产没有 digest）</summary>
        VerificationFailed,

        /// <summary>解压失败，或解压后找不到可执行文件（典型原因：安全软件删掉了 hashcat.exe）</summary>
        ExtractionFailed,

        /// <summary>装好了，但该版本的 hashcat 不支持我们需要的模式——由调用方明确告知用户</summary>
        MissingHashModes,
    }

    internal sealed class HashcatInstallResult
    {
        public required HashcatInstallStatus Status { get; init; }

        /// <summary>成功时的 <c>hashcat.exe</c> 绝对路径</summary>
        public string? ExecutablePath { get; init; }

        /// <summary>安装到的版本（目录名，如 <c>8.1.0</c>）</summary>
        public string? VersionTag { get; init; }

        /// <summary>失败原因（直接展示给用户）</summary>
        public string? Error { get; init; }

        /// <summary>该版本缺少的模式（仅 <see cref="HashcatInstallStatus.MissingHashModes"/> 时非空）</summary>
        public IReadOnlyList<HashcatMode> MissingModes { get; init; } = [];

        public bool Success => Status is HashcatInstallStatus.AlreadyInstalled or HashcatInstallStatus.Installed;
    }

    /// <summary>
    /// hashcat 的获取与缓存：跟随最新发行版下载 → 用 digest 校验 → 用内嵌 7z.dll 解压 → 验证模式支持。
    /// <para>
    /// <b>为什么跟随最新版而不是固定 tag</b>：固定版本要我们替上游决定「哪个版本是好版本」，
    /// 而上游的修复与新增格式我们无从预知。代价是「新版本可能移除某个模式」——
    /// 这一点不靠预置常量解决，而是<b>装完自己查</b>（见 <see cref="FindMissingModes"/>）：
    /// 缺了就明确告诉用户「这个版本的 hashcat 不支持 7z / RAR5 / …」，而不是让他跑完一场空。
    /// </para>
    /// <para>
    /// <b>模式支持的判据是 <c>modules/module_&lt;mode&gt;.dll</c> 是否存在</b>。实测依据：
    /// 对一个不存在的模式，hashcat 自己报的就是
    /// <c>Cannot load module .../modules/module_11999.dll</c> + <c>Invalid hash-mode '11999' selected</c>，
    /// 并在 157 ms 内以退出码 -2 结束——模块文件就是它判断支持与否的唯一来源，
    /// 静态检查与之等价，而且不需要起进程。
    /// </para>
    /// <para>
    /// <b>为什么落地约 108 MB 而不是一个 exe</b>：hashcat 的 Windows 包解压后是三千多个文件
    /// （<c>hashcat.exe</c> + <c>hashcat-x.y.dll</c> + <c>modules/</c> + <c>OpenCL/</c> + 三个压缩库 dll + <c>hcstat2</c>）。
    /// 早期设计假设它是单体可执行，实测推翻了这个假设；体积因此是必须如实告知用户的事实。
    /// </para>
    /// </summary>
    internal static class HashcatInstaller
    {
        /// <summary>发行仓库（owner/name）</summary>
        private const string ReleaseRepository = "hashcat/hashcat";

        /// <summary>解压后的主程序名</summary>
        internal const string ExecutableName = "hashcat.exe";

        /// <summary>
        /// 解压后必须同时存在的项：少任何一个都说明解压不完整。
        /// 这里<b>不</b>列 <c>hashcat-&lt;ver&gt;.dll</c>——文件名带版本号，写死会在上游升版时误报。
        /// </summary>
        private static readonly string[] RequiredEntries = [ExecutableName, "modules", "OpenCL"];

        /// <summary>缓存根目录：默认 <c>%LOCALAPPDATA%\ArchivePasswordTestTool\hashcat</c></summary>
        internal static string CacheRoot =>
            Environment.GetEnvironmentVariable("APTT_HASHCAT_CACHE") is { Length: > 0 } custom
                ? custom
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "ArchivePasswordTestTool",
                    "hashcat");

        /// <summary>
        /// 找到已安装的<b>可用</b>版本。多个版本并存时取版本号最高的那个。
        /// <para>
        /// 扫描而不是记指针：目录名就是版本号，重装 / 手动删除 / 从别的机器拷过来都能自动收敛，
        /// 也不需要额外维护一份可能对不上的状态文件。
        /// </para>
        /// <para>
        /// 「可用」包含<b>模式齐全</b>：缺模块的目录会被跳过。只查结构完整性是不够的——
        /// 那样会挑出一个「文件都在、但跑不出结果」的安装，用户得到的仍是「跑完了没找到」。
        /// </para>
        /// </summary>
        internal static string? FindInstalled() => FindInstalled(CacheRoot);

        /// <summary>同 <see cref="FindInstalled()"/>，但可指定缓存根（测试用）</summary>
        internal static string? FindInstalled(string cacheRoot)
        {
            if (!Directory.Exists(cacheRoot))
            {
                return null;
            }

            string? bestDirectory = null;
            string? bestVersion = null;

            foreach (string directory in Directory.GetDirectories(cacheRoot))
            {
                string name = Path.GetFileName(directory);

                // 只认形如 "8.1.0" 的目录名：staging / 下载残留不能被当成已安装
                if (!IsVersionDirectoryName(name))
                {
                    continue;
                }

                if (!File.Exists(Path.Combine(directory, ExecutableName)))
                {
                    continue;
                }

                if (!RequiredEntries.All(entry => Exists(Path.Combine(directory, entry))))
                {
                    continue;
                }

                if (FindMissingModes(directory).Count > 0)
                {
                    continue;
                }

                if (bestVersion is null || IsNewer(name, bestVersion))
                {
                    bestVersion = name;
                    bestDirectory = directory;
                }
            }

            return bestDirectory is null ? null : Path.Combine(bestDirectory, ExecutableName);
        }

        /// <summary>
        /// 确保 hashcat 可用：已装则直接用，否则下载最新发行版并安装。
        /// <paramref name="dllPath"/> 是内嵌 / 已安装的 <c>7z.dll</c>——解压靠它，不要求用户装 7-Zip CLI。
        /// </summary>
        /// <param name="dllPath">7z.dll 路径</param>
        /// <param name="report">进度文案回调（可为空）</param>
        public static HashcatInstallResult EnsureInstalled(string dllPath, Action<string>? report = null)
        {
            if (FindInstalled() is { } existing)
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.AlreadyInstalled,
                    ExecutablePath = existing,
                    VersionTag = Path.GetFileName(Path.GetDirectoryName(existing)),
                };
            }

            GitHubReleaseResult release;
            try
            {
                release = GitHubReleaseApi.FetchLatest(ReleaseRepository);
            }
            catch (Exception ex)
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = ex.Message,
                };
            }

            if (!release.Success)
            {
                // 限流与其它失败必须分开报：用户看到 403 会以为程序坏了，
                // 而实际上只是共享出口把匿名配额用完了，带个 token 就能解决
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = release.Failure == GitHubReleaseFailure.RateLimited
                        ? string.Format(Resources.HashcatReleaseRateLimited, GitHubAuth.TokenEnvironmentVariable, release.Detail)
                        : string.Format(Resources.HashcatReleaseUnavailable, ReleaseRepository, release.Detail),
                };
            }

            GitHubReleaseInfo? info = release.Info;
            if (info?.TagName is not { Length: > 0 } tag || info.Assets is null)
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = string.Format(Resources.HashcatReleaseUnavailable, ReleaseRepository, "no release information"),
                };
            }

            // 官方发行包名形如 hashcat-8.1.0.7z；同目录还有 .asc 签名，
            // 所以按「.7z 后缀」挑，而不是「第一个资产」
            GitHubAsset? asset = info.Assets.FirstOrDefault(a =>
                a.HasDownloadUrl
                && a.Name is { Length: > 0 } name
                && name.EndsWith(".7z", StringComparison.OrdinalIgnoreCase));

            if (asset is null)
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = string.Format(Resources.HashcatAssetMissing, "hashcat-*.7z", tag),
                };
            }

            string version = tag.TrimStart('v', 'V');
            if (!IsVersionDirectoryName(version))
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = string.Format(Resources.HashcatReleaseUnavailable, tag, "unexpected tag format"),
                };
            }

            // 自动下载并执行外部程序有一条硬性前提，判定集中在 GitHubDownloadPolicy
            if (!GitHubDownloadPolicy.AllowsAutomaticUse(release, asset))
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.ReleaseUnavailable,
                    Error = string.Format(Resources.HashcatReleaseUnverified, ReleaseRepository, CacheRoot),
                    VersionTag = version,
                };
            }

            _ = Directory.CreateDirectory(CacheRoot);

            string archivePath = Path.Combine(CacheRoot, asset.Name + ".downloading");
            string stagingDirectory = Path.Combine(CacheRoot, version + ".staging");
            string targetDirectory = Path.Combine(CacheRoot, version);

            try
            {
                report?.Invoke(string.Format(Resources.HashcatDownloading, tag));

                AssetDownloadResult download = AssetDownloader.Download(asset, archivePath);
                if (!download.Success)
                {
                    return new HashcatInstallResult
                    {
                        Status = download.Failure == AssetDownloadFailure.Verification
                            ? HashcatInstallStatus.VerificationFailed
                            : HashcatInstallStatus.DownloadFailed,
                        Error = download.Error,
                    };
                }

                report?.Invoke(Resources.HashcatExtracting);

                // 先解到 staging，成功后才整体替换：半解的目录如果直接叫 8.1.0，
                // 下次启动会被 FindInstalled 当成可用版本
                TryDeleteDirectory(stagingDirectory);
                _ = Directory.CreateDirectory(stagingDirectory);

                int files = ArchiveExtractor.ExtractAll(dllPath, archivePath, stagingDirectory);

                // 真实发行包有一层根目录（解压后是 hashcat-8.1.0/hashcat.exe）
                string? contentRoot = ResolveContentRoot(stagingDirectory);
                if (contentRoot is null || files == 0)
                {
                    return new HashcatInstallResult
                    {
                        Status = HashcatInstallStatus.ExtractionFailed,
                        Error = Resources.HashcatExecutableMissing,
                        VersionTag = version,
                    };
                }

                // 「被安全软件删掉」与「解压不完整」是两种不同的失败，必须分开报：
                // hashcat.exe 是长期误报对象，只说「加载失败」会让用户去查错的日志
                string? missing = RequiredEntries
                    .FirstOrDefault(entry => !Exists(Path.Combine(contentRoot, entry)));

                if (missing is not null)
                {
                    return new HashcatInstallResult
                    {
                        Status = HashcatInstallStatus.ExtractionFailed,
                        Error = string.Format(Resources.HashcatIncompleteExtract, missing),
                        VersionTag = version,
                    };
                }

                // 最后一步：这个版本的 hashcat 到底支不支持我们需要的模式
                IReadOnlyList<HashcatMode> unsupported = FindMissingModes(contentRoot);
                if (unsupported.Count > 0)
                {
                    return new HashcatInstallResult
                    {
                        Status = HashcatInstallStatus.MissingHashModes,
                        Error = string.Format(
                            Resources.HashcatModesUnsupported,
                            tag,
                            string.Join(" / ", unsupported.Select(mode => $"{mode.DisplayName()} (-m {mode.Number()})"))),
                        MissingModes = unsupported,
                        VersionTag = version,
                    };
                }

                TryDeleteDirectory(targetDirectory);
                Directory.Move(contentRoot, targetDirectory);

                report?.Invoke(string.Format(Resources.HashcatInstalled, files));

                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.Installed,
                    ExecutablePath = Path.Combine(targetDirectory, ExecutableName),
                    VersionTag = version,
                };
            }
            catch (Exception ex)
            {
                return new HashcatInstallResult
                {
                    Status = HashcatInstallStatus.DownloadFailed,
                    Error = ex.Message,
                };
            }
            finally
            {
                TryDeleteFile(archivePath);
                TryDeleteDirectory(stagingDirectory);
            }
        }

        /// <summary>
        /// 检查某个 hashcat 安装目录支持哪些模式，返回<b>缺失</b>的那些。
        /// <para>
        /// 判据是 <c>modules/module_&lt;mode&gt;.dll</c> 是否存在（见类型注释里的实测依据）。
        /// 只检查我们真正会用的模式——查全表没有意义，还会把「上游新增了我们不认识的东西」当成问题。
        /// </para>
        /// </summary>
        internal static IReadOnlyList<HashcatMode> FindMissingModes(string hashcatDirectory)
        {
            string modulesDirectory = Path.Combine(hashcatDirectory, "modules");
            if (!Directory.Exists(modulesDirectory))
            {
                return HashcatModeCatalog.Exportable;
            }

            var missing = new List<HashcatMode>();

            foreach (HashcatMode mode in HashcatModeCatalog.Exportable)
            {
                string module = Path.Combine(modulesDirectory, $"module_{mode.Number():D5}.dll");
                if (!File.Exists(module))
                {
                    missing.Add(mode);
                }
            }

            return missing;
        }

        /// <summary>
        /// 找到含 <c>hashcat.exe</c> 的目录：解压根本身就是，或者是它下面唯一的一层子目录。
        /// <para>
        /// 只接受「唯一子目录」这一种嵌套形态：多层嵌套说明包的布局变了，
        /// 这时应该报错而不是猜——猜错会把可执行文件放进一个用户找不到的位置。
        /// </para>
        /// </summary>
        internal static string? ResolveContentRoot(string extractedRoot)
        {
            if (File.Exists(Path.Combine(extractedRoot, ExecutableName)))
            {
                return extractedRoot;
            }

            string[] directories = Directory.GetDirectories(extractedRoot);
            string[] files = Directory.GetFiles(extractedRoot);

            if (directories.Length != 1 || files.Length != 0)
            {
                return null;
            }

            return File.Exists(Path.Combine(directories[0], ExecutableName)) ? directories[0] : null;
        }

        /// <summary>目录名必须是纯版本号（<c>x.y.z</c>），否则不是我们装的版本目录</summary>
        internal static bool IsVersionDirectoryName(string name)
        {
            if (name.Length == 0 || !name.Contains('.', StringComparison.Ordinal))
            {
                return false;
            }

            foreach (string part in name.Split('.'))
            {
                if (part.Length == 0 || !part.All(char.IsAsciiDigit))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>比较两个 <c>x.y.z</c> 版本号；段数不同时按缺位补 0（8.1 与 8.1.0 视为相同）</summary>
        private static bool IsNewer(string candidate, string baseline)
        {
            string[] left = candidate.Split('.');
            string[] right = baseline.Split('.');
            int length = Math.Max(left.Length, right.Length);

            for (int i = 0; i < length; i++)
            {
                int l = i < left.Length && int.TryParse(left[i], out int parsedLeft) ? parsedLeft : 0;
                int r = i < right.Length && int.TryParse(right[i], out int parsedRight) ? parsedRight : 0;

                if (l != r)
                {
                    return l > r;
                }
            }

            return false;
        }

        private static bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

        private static void TryDeleteFile(string path)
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
                // 残留文件不影响下次下载（会被覆盖）
            }
        }

        private static void TryDeleteDirectory(string path)
        {
            try
            {
                if (Directory.Exists(path))
                {
                    Directory.Delete(path, recursive: true);
                }
            }
            catch (Exception)
            {
                // 被占用时留下也无害：staging 名不会被当成已安装
            }
        }
    }
}
