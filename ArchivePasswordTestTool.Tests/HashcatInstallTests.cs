using System.Security.Cryptography;
using ArchivePasswordTestTool.Hashcat;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// hashcat 安装层的测试。
/// <para>
/// 重点是几条「看起来装好了、实际不能用」的路径：路径穿越、校验不通过、
/// 以及<b>该版本的 hashcat 不支持我们要用的模式</b>。最后一条是跟随最新版的代价，
/// 必须装完自己查并明确告知用户，而不是让他跑完一场空。
/// </para>
/// <para>
/// 真实包的解压与整包安装需要外部文件 / 网络，由环境变量门控。
/// </para>
/// </summary>
public sealed class HashcatInstallTests : IDisposable
{
    public const string ArchiveEnvironmentVariable = "APTT_HASHCAT_ARCHIVE";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"ApttHcInstall{Guid.NewGuid():N}");

    public HashcatInstallTests()
    {
        _ = Directory.CreateDirectory(_directory);
    }

    [Theory]
    [InlineData("hashcat.exe")]
    [InlineData("modules/module_11600.dll")]
    [InlineData(@"modules\module_13000.dll")]
    [InlineData("OpenCL/m13000-pure.cl")]
    [InlineData("a/./b.txt")]
    [InlineData("a/sub/../b.txt")]
    public void SafeCombineAcceptsRelativePathsInsideRoot(string relative)
    {
        string root = Path.Combine(_directory, "root");

        string? combined = ArchiveExtractor.SafeCombine(root, relative);

        Assert.NotNull(combined);
        Assert.StartsWith(Path.GetFullPath(root), combined, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("../evil.exe")]
    [InlineData("../../evil.exe")]
    [InlineData("modules/../../../evil.exe")]
    [InlineData(@"..\..\evil.exe")]
    [InlineData(@"C:\Windows\System32\evil.dll")]
    [InlineData("/etc/passwd")]
    public void SafeCombineRejectsEscapes(string relative)
    {
        string root = Path.Combine(_directory, "root");

        Assert.Null(ArchiveExtractor.SafeCombine(root, relative));
    }

    /// <summary>没有 digest 的资产必须拒绝：追随最新版时无法预置编译期常量，不可校验即不安全</summary>
    [Fact]
    public void VerifyRejectsAssetWithoutDigest()
    {
        string path = Path.Combine(_directory, "nodigest.7z");
        File.WriteAllBytes(path, new byte[1024]);

        var asset = new GitHubAsset
        {
            Name = "hashcat-x.y.z.7z",
            Size = 1024,
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        InvalidDataException error = Assert.Throws<InvalidDataException>(
            () => AssetDownloader.Verify(path, asset));

        Assert.Contains("digest", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VerifyRejectsWrongSize()
    {
        string path = Path.Combine(_directory, "short.7z");
        File.WriteAllBytes(path, new byte[1024]);

        var asset = new GitHubAsset
        {
            Name = "hashcat-x.y.z.7z",
            Size = 2048,
            Digest = "sha256:" + new string('0', 64),
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        InvalidDataException error = Assert.Throws<InvalidDataException>(
            () => AssetDownloader.Verify(path, asset));

        Assert.Contains("size mismatch", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>大小对但内容错必须拒绝——这是「中间人被替换」或「截断后补齐」的形态</summary>
    [Fact]
    public void VerifyRejectsWrongContentWithMatchingSize()
    {
        string path = Path.Combine(_directory, "bad.7z");
        byte[] payload = new byte[4096];
        File.WriteAllBytes(path, payload);

        string actual = Convert.ToHexStringLower(SHA256.HashData(payload));

        var asset = new GitHubAsset
        {
            Name = "hashcat-x.y.z.7z",
            Size = payload.Length,
            // 与真实内容不同的 digest
            Digest = "sha256:" + actual[..^1] + (actual[^1] == '0' ? '1' : '0'),
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        InvalidDataException error = Assert.Throws<InvalidDataException>(
            () => AssetDownloader.Verify(path, asset));

        Assert.Contains("sha256 mismatch", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VerifyAcceptsMatchingDigest()
    {
        string path = Path.Combine(_directory, "good.7z");
        byte[] payload = [1, 2, 3, 4, 5];
        File.WriteAllBytes(path, payload);

        var asset = new GitHubAsset
        {
            Name = "hashcat-x.y.z.7z",
            Size = payload.Length,
            Digest = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(payload)),
            BrowserDownloadUrl = "https://example.invalid/x",
        };

        // 显式断言「不抛异常」，而不是靠「调用了但没抛」隐式通过：
        // 后者在 Verify 被改成空方法时依然绿灯，正好掩盖「校验根本没做」。
        Exception? error = Record.Exception(() => AssetDownloader.Verify(path, asset));

        Assert.Null(error);
    }

    /// <summary>
    /// 模式支持判定：缺哪个模块就报哪个。用空目录构造「全缺」，
    /// 再只补一个模块验证「只报剩下的」。
    /// </summary>
    [Fact]
    public void FindMissingModesReportsAbsentModules()
    {
        string root = Path.Combine(_directory, "hc");
        string modules = Path.Combine(root, "modules");
        _ = Directory.CreateDirectory(modules);

        // 一个模块都没有 → 全部缺失
        Assert.Equal(
            HashcatModeCatalog.Exportable,
            HashcatInstaller.FindMissingModes(root));

        // 补齐 7z 与 RAR5 的模块 → 只剩 ZIP / RAR4 那几个缺失
        File.WriteAllBytes(Path.Combine(modules, "module_11600.dll"), []);
        File.WriteAllBytes(Path.Combine(modules, "module_13000.dll"), []);

        IReadOnlyList<HashcatMode> missing = HashcatInstaller.FindMissingModes(root);

        Assert.Equal(6, missing.Count);
        Assert.DoesNotContain(HashcatMode.SevenZip, missing);
        Assert.DoesNotContain(HashcatMode.Rar5, missing);
        Assert.Contains(HashcatMode.Rar4Header, missing);
        Assert.Contains(HashcatMode.Rar4Stored, missing);
        Assert.Contains(HashcatMode.Rar4Compressed, missing);
        Assert.Contains(HashcatMode.WinZipAes, missing);
        Assert.Contains(HashcatMode.ZipCrypto, missing);
        Assert.Contains(HashcatMode.ZipStored, missing);
    }

    /// <summary>完全没有 modules 目录时，整份清单都算缺失（不是「跳过检查」）</summary>
    [Fact]
    public void FindMissingModesTreatsAbsentModulesDirectoryAsAllMissing()
    {
        string root = Path.Combine(_directory, "nomodules");
        _ = Directory.CreateDirectory(root);

        Assert.Equal(HashcatModeCatalog.Exportable, HashcatInstaller.FindMissingModes(root));
    }

    [Fact]
    public void ResolveContentRootHandlesFlatAndSingleNestedLayouts()
    {
        string flat = Path.Combine(_directory, "flat");
        _ = Directory.CreateDirectory(flat);
        File.WriteAllText(Path.Combine(flat, "hashcat.exe"), string.Empty);
        Assert.Equal(flat, HashcatInstaller.ResolveContentRoot(flat));

        string nested = Path.Combine(_directory, "nested");
        string inner = Path.Combine(nested, "hashcat-8.1.0");
        _ = Directory.CreateDirectory(inner);
        File.WriteAllText(Path.Combine(inner, "hashcat.exe"), string.Empty);
        Assert.Equal(inner, HashcatInstaller.ResolveContentRoot(nested));

        // 嵌套两层 → 不猜
        string deep = Path.Combine(_directory, "deep");
        string deepInner = Path.Combine(deep, "a", "b");
        _ = Directory.CreateDirectory(deepInner);
        File.WriteAllText(Path.Combine(deepInner, "hashcat.exe"), string.Empty);
        Assert.Null(HashcatInstaller.ResolveContentRoot(deep));
    }

    /// <summary>
    /// 已安装检测必须忽略 staging / 下载残留，并在多版本并存时取最高版本——
    /// 一条都不能错：取错版本会让刚装的修复用不上，误认 staging 会用一个半解目录去跑。
    /// </summary>
    [Fact]
    public void FindInstalledPicksHighestVersionAndIgnoresStaging()
    {
        string cache = Path.Combine(_directory, "cache");
        CreateFakeInstall(cache, "8.0.0");
        CreateFakeInstall(cache, "8.10.0");
        CreateFakeInstall(cache, "8.9.0", complete: false);
        CreateFakeInstall(cache, "9.0.0.staging");
        CreateFakeInstall(cache, "9.1.0", missingModules: true);

        string? found = HashcatInstaller.FindInstalled(cache);

        Assert.NotNull(found);
        // 8.10.0 > 8.9.0（按数值而非字符串），staging 与缺模块的都被排除
        Assert.Equal(
            Path.Combine(cache, "8.10.0", HashcatInstaller.ExecutableName),
            found);
    }

    [Fact]
    public void VersionDirectoryNameAcceptsOnlyNumericTriples()
    {
        Assert.True(HashcatInstaller.IsVersionDirectoryName("8.1.0"));
        Assert.True(HashcatInstaller.IsVersionDirectoryName("8.10.2"));
        Assert.False(HashcatInstaller.IsVersionDirectoryName("8.1.0.staging"));
        Assert.False(HashcatInstaller.IsVersionDirectoryName("v8.1.0"));
        Assert.False(HashcatInstaller.IsVersionDirectoryName("latest"));
        Assert.False(HashcatInstaller.IsVersionDirectoryName(""));
    }

    /// <summary>
    /// 用真实的 hashcat 包验证解压路径：三千多个文件、多层目录、大量小文件。
    /// 这是唯一无法靠构造小样本覆盖的部分。
    /// </summary>
    [RequiresFact(ExternalTool.HashcatArchive)]
    public void RealHashcatArchiveIsExtracted()
    {
        string archive = Environment.GetEnvironmentVariable(ArchiveEnvironmentVariable)!;

        string target = Path.Combine(_directory, "extracted");
        int files = ArchiveExtractor.ExtractAll(FindSevenZipDll(), archive, target);

        string? contentRoot = HashcatInstaller.ResolveContentRoot(target);
        Assert.NotNull(contentRoot);

        Assert.True(File.Exists(Path.Combine(contentRoot!, "hashcat.exe")), "解出的目录里没有 hashcat.exe");
        Assert.True(Directory.Exists(Path.Combine(contentRoot!, "modules")), "解出的目录里没有 modules");
        Assert.True(Directory.Exists(Path.Combine(contentRoot!, "OpenCL")), "解出的目录里没有 OpenCL");
        Assert.True(files > 3000, $"只解出 {files} 个文件，明显不完整");

        // 真实包必须支持我们需要的全部模式；不支持的话这个 hashcat 版本就不该被用
        Assert.Empty(HashcatInstaller.FindMissingModes(contentRoot!));
    }

    /// <summary>
    /// 端到端：跟随最新版真下载、校验、解压、装好后确认模式齐全，再确认第二次命中缓存。
    /// 这是阶段 2 唯一无法用小样本替代的验证——「能不能真的装好」取决于网络、GitHub API 与真实包结构。
    /// 会真下载约 23 MB，故默认跳过（见 <see cref="ExternalToolRequirements.HashcatInstallVariable"/>）。
    /// </summary>
    [RequiresFact(ExternalTool.HashcatInstall)]
    public void FullInstallDownloadsLatestReleaseAndVerifiesModes()
    {
        string cache = Path.Combine(_directory, "cache");
        string? previous = Environment.GetEnvironmentVariable("APTT_HASHCAT_CACHE");
        Environment.SetEnvironmentVariable("APTT_HASHCAT_CACHE", cache);

        try
        {
            var messages = new List<string>();
            HashcatInstallResult result = HashcatInstaller.EnsureInstalled(FindSevenZipDll(), messages.Add);

            Assert.True(result.Success, $"{result.Status}: {result.Error}");
            Assert.NotNull(result.ExecutablePath);
            Assert.True(File.Exists(result.ExecutablePath), $"安装后找不到 {result.ExecutablePath}");
            Assert.NotEmpty(messages);

            // 装好的必须是「模式齐全」的版本，否则 FindInstalled 不会认它
            string installedDirectory = Path.GetDirectoryName(result.ExecutablePath)!;
            Assert.Empty(HashcatInstaller.FindMissingModes(installedDirectory));
            Assert.Equal(result.ExecutablePath, HashcatInstaller.FindInstalled());

            // 第二次必须命中缓存，不再下载
            HashcatInstallResult again = HashcatInstaller.EnsureInstalled(FindSevenZipDll());
            Assert.Equal(HashcatInstallStatus.AlreadyInstalled, again.Status);
            Assert.Equal(result.ExecutablePath, again.ExecutablePath);

            // 下载与 staging 的中间产物不能留下
            Assert.Empty(Directory.GetFiles(cache, "*.downloading"));
            Assert.Empty(Directory.GetDirectories(cache, "*.staging"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("APTT_HASHCAT_CACHE", previous);
        }
    }

    private static void CreateFakeInstall(
        string cache,
        string version,
        bool complete = true,
        bool missingModules = false)
    {
        string directory = Path.Combine(cache, version);
        string modules = Path.Combine(directory, "modules");
        _ = Directory.CreateDirectory(modules);

        File.WriteAllText(Path.Combine(directory, "hashcat.exe"), string.Empty);

        if (complete)
        {
            _ = Directory.CreateDirectory(Path.Combine(directory, "OpenCL"));
        }

        if (!missingModules)
        {
            foreach (HashcatMode mode in HashcatModeCatalog.Exportable)
            {
                File.WriteAllBytes(Path.Combine(modules, $"module_{mode.Number():D5}.dll"), []);
            }
        }
    }

    private static string FindSevenZipDll()
    {
        string? installed = SevenZip.LocateInstalledLibrary();
        if (installed is not null)
        {
            return installed;
        }

        string? embedded = EmbeddedSevenZip.TryExtractDll();
        if (embedded is not null)
        {
            return embedded;
        }

        throw new InvalidOperationException("找不到 7z.dll，无法执行解压测试。");
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (Exception)
        {
            // 清理失败不影响结论
        }
    }
}
