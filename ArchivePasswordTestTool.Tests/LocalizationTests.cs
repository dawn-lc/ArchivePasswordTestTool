using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ArchivePasswordTestTool.Properties;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 多语言资源一致性：5 套 resx（en 中性 + zh-CN/ja/fr/ru）必须键集一致、占位符一致，
/// 且能被 <see cref="EmbeddedResourceManager"/> 正确解析出各自语言。
/// 任何缺失都会在运行时静默回退到英文——用户看到「半个中文界面」，
/// 而程序不报任何错，这类问题只能靠测试发现。
/// </summary>
public sealed class LocalizationTests
{
    /// <summary>
    /// 受支持语言，对应 Properties 目录下的 resx 文件。
    /// 新增语言时需同时补 resx、csproj 的 LogicalName 与本表。
    /// </summary>
    public static readonly string[] SupportedCultures = ["en", "zh-CN", "ja", "fr", "ru"];

    /// <summary>每个受支持语言一份数据行：让「新增语言只改 SupportedCultures」就自动生效</summary>
    public static IEnumerable<object[]> AllCultures =>
        SupportedCultures.Select(culture => new object[] { culture });

    /// <summary>
    /// 需要与中性资源逐项比对的语言（不含英文本身）。
    /// <para>
    /// 用 <see cref="MemberDataAttribute"/> 而不是逐条 <c>[InlineData]</c>：两份并列的清单必然漂移，
    /// 新增语言时只改一边，另一边的用例就静默地不再覆盖新语言。
    /// </para>
    /// </summary>
    public static IEnumerable<object[]> SatelliteCultures =>
        SupportedCultures.Where(culture => culture != "en").Select(culture => new object[] { culture });

    private static readonly string PropertiesDir =
        Path.Combine(TestPaths.RepoRoot, "ArchivePasswordTestTool", "Properties");

    /// <summary>
    /// resx 文件名。文化段不进文件名（否则 SDK 会生成卫星程序集，
    /// 而 Native AOT 无法把卫星打进 exe）——映射关系在此显式列出。
    /// </summary>
    private static string ResxPath(string culture) => culture switch
    {
        "en" => Path.Combine(PropertiesDir, "Resources.resx"),
        "zh-CN" => Path.Combine(PropertiesDir, "ResourcesZhCn.resx"),
        "ja" => Path.Combine(PropertiesDir, "ResourcesJa.resx"),
        "fr" => Path.Combine(PropertiesDir, "ResourcesFr.resx"),
        "ru" => Path.Combine(PropertiesDir, "ResourcesRu.resx"),
        _ => throw new ArgumentOutOfRangeException(nameof(culture), culture, "未登记该语言的 resx 文件名")
    };

    /// <summary>键 → 值（XML 解析而非正则：资源文本里可能含尖括号与转义实体）</summary>
    private static Dictionary<string, string> LoadResx(string culture)
    {
        var document = XDocument.Load(ResxPath(culture));

        return document.Root!
            .Elements("data")
            .ToDictionary(
                element => element.Attribute("name")!.Value,
                element => element.Element("value")?.Value ?? string.Empty);
    }

    [Theory]
    [MemberData(nameof(SatelliteCultures))]
    public void SatelliteResxHasSameKeysAsNeutral(string culture)
    {
        var neutral = LoadResx("en");
        var satellite = LoadResx(culture);

        var missing = neutral.Keys.Except(satellite.Keys).OrderBy(key => key).ToArray();
        var extra = satellite.Keys.Except(neutral.Keys).OrderBy(key => key).ToArray();

        Assert.True(missing.Length == 0, $"{culture} 缺少键：{string.Join(", ", missing)}");
        Assert.True(extra.Length == 0, $"{culture} 多出键：{string.Join(", ", extra)}");
    }

    [Theory]
    [MemberData(nameof(SatelliteCultures))]
    public void SatelliteResxPreservesFormatPlaceholders(string culture)
    {
        var neutral = LoadResx("en");
        var satellite = LoadResx(culture);
        var mismatches = new List<string>();

        foreach (var (key, englishValue) in neutral)
        {
            if (!satellite.TryGetValue(key, out var translated))
            {
                continue; // 缺键由另一个用例负责报告
            }

            // 占位符缺失会让 string.Format 丢掉参数（甚至抛 FormatException），
            // 这类错误在只有英文环境时完全暴露不出来
            var expected = Placeholders(englishValue);
            var actual = Placeholders(translated);

            if (!expected.SequenceEqual(actual))
            {
                mismatches.Add($"{key}: 英文 [{string.Join(",", expected)}] vs {culture} [{string.Join(",", actual)}]");
            }
        }

        Assert.True(mismatches.Count == 0, "占位符不一致：\n  " + string.Join("\n  ", mismatches));
    }

    [Fact]
    public void NoValueIsEmpty()
    {
        var offenders = new List<string>();

        foreach (var culture in SupportedCultures)
        {
            foreach (var (key, value) in LoadResx(culture))
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    offenders.Add($"{culture}:{key}");
                }
            }
        }

        Assert.True(offenders.Count == 0, "以下资源为空值：\n  " + string.Join("\n  ", offenders));
    }

    [Fact]
    public void EmbeddedManagerResolvesEverySupportedCulture()
    {
        // 若各语言 .resources 未真正编进主程序集（或 LogicalName 写错），
        // 查找会静默回退到英文——用户在非中文系统上看到英文界面，而程序与日志都不报错。
        // 用一条文案在所有语言下的取值互不相同来证明多语言确实生效。
        var values = SupportedCultures
            .Select(culture => EmbeddedResourceManager.GetString(
                "OnlineReportFailed", new CultureInfo(culture)))
            .ToArray();

        Assert.All(values, value => Assert.False(string.IsNullOrWhiteSpace(value)));
        Assert.Equal(values.Length, values.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>
    /// 所有 <c>zh</c> 系 culture 都归一到 <c>zh-CN</c>：资源只有这一套中文，
    /// 而系统可能报出任意变体（简体 <c>zh-Hans*</c>、繁体 <c>zh-Hant*</c> / <c>zh-TW</c> /
    /// <c>zh-HK</c> / <c>zh-MO</c>、旧式 <c>zh-CHS</c> / <c>zh-CHT</c>）。
    /// <para>
    /// 漏一个变体的表现是「界面变英文」——不报错、不崩溃，只有用户能发现，所以这里把
    /// 能构造出来的写法全部列上。繁体用户看到简体比看到英文更可用，这是有意的取舍。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("zh")]
    [InlineData("zh-CN")]
    [InlineData("zh-Hans")]
    [InlineData("zh-Hans-CN")]
    [InlineData("zh-CHS")]
    [InlineData("zh-SG")]
    [InlineData("zh-Hant")]
    [InlineData("zh-Hant-TW")]
    [InlineData("zh-Hant-HK")]
    [InlineData("zh-Hant-MO")]
    [InlineData("zh-TW")]
    [InlineData("zh-HK")]
    [InlineData("zh-MO")]
    [InlineData("zh-CHT")]
    public void ChineseCultureAliasesFallBackToZhCn(string culture)
    {
        string? value = EmbeddedResourceManager.GetString("OnlineReportFailed", new CultureInfo(culture));
        string? expected = EmbeddedResourceManager.GetString("OnlineReportFailed", new CultureInfo("zh-CN"));
        string? neutral = EmbeddedResourceManager.GetString("OnlineReportFailed", CultureInfo.InvariantCulture);

        // 两个前置条件缺一不可，否则这条用例会自我作弊：
        // zh-CN 资源缺失时两边都是 null，而中文若与英文相同，回退失败也测不出来。
        Assert.False(string.IsNullOrWhiteSpace(expected), "zh-CN 资源缺失，后续比较没有意义");
        Assert.NotEqual(neutral, expected);

        Assert.Equal(expected, value);
    }

    /// <summary>未支持的语言回退到中性（英文），不能返回 null 让界面显示空白</summary>
    [Theory]
    [InlineData("de")]
    [InlineData("ko")]
    [InlineData("pt-BR")]
    public void UnsupportedCultureFallsBackToNeutral(string culture)
    {
        string? value = EmbeddedResourceManager.GetString("OnlineReportFailed", new CultureInfo(culture));
        string? neutral = EmbeddedResourceManager.GetString("OnlineReportFailed", CultureInfo.InvariantCulture);

        Assert.Equal(neutral, value);
    }

    /// <summary>
    /// hashcat 提议文案只在交互终端出现，自动化测试与重定向运行的实测都走不到那条路径；
    /// 占位符个数与参数个数不匹配时 <c>string.Format</c> 会抛 <see cref="FormatException"/>，
    /// 等于在向用户提问之前先崩一次。这里按真实调用方式（1 个参数）在每种语言下真格式化一遍。
    /// <para>
    /// 只报显卡名是刻意的：下载量留到真要下载时（<c>HashcatPreparing</c>）才说，
    /// 而不是在用户还没答应之前先报开销。所以这里同时断言「没有多出来的占位符」。
    /// </para>
    /// </summary>
    [Theory]
    [MemberData(nameof(AllCultures))]
    public void HashcatOfferDetailFormatsWithOneArgument(string culture)
    {
        string? template = EmbeddedResourceManager.GetString("HashcatOfferDetail", new CultureInfo(culture));
        Assert.False(string.IsNullOrWhiteSpace(template));

        string text = string.Format(template!, "GPU-Name");

        Assert.Contains("GPU-Name", text, StringComparison.Ordinal);
        Assert.DoesNotContain("{", text, StringComparison.Ordinal);
    }

    [Fact]
    public void DesignerPropertiesCoverAllNeutralKeys()
    {
        // Resources.Designer.cs 是手工维护的（无 VS 设计器自动同步），两边必须一一对应：
        //   · resx 有而 Designer 没有 → 代码里无法强类型引用，只能硬编码字符串；
        //   · Designer 有而 resx 没有 → 属性取到 null，调用方拿到空串，而编译期毫无提示。
        // 第二个方向曾经真的漏过（删掉一个资源键时忘了删属性），只查单向就查不出来。
        var designerPath = Path.Combine(PropertiesDir, "Resources.Designer.cs");
        string designer = File.ReadAllText(designerPath);

        var properties = Regex.Matches(designer, @"public static string (\w+)\s*\r?\n")
            .Select(match => match.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);

        var keys = LoadResx("en").Keys.ToHashSet(StringComparer.Ordinal);

        var missing = keys
            .Where(key => !properties.Contains(key))
            .OrderBy(key => key)
            .ToArray();

        var orphaned = properties
            .Where(name => !keys.Contains(name))
            .OrderBy(name => name)
            .ToArray();

        Assert.True(
            missing.Length == 0,
            "resx 中存在 Designer 未暴露的键（无法在代码中强类型引用）：\n  " + string.Join("\n  ", missing));

        Assert.True(
            orphaned.Length == 0,
            "Designer 中存在 resx 已删除的属性（取值恒为 null）：\n  " + string.Join("\n  ", orphaned));
    }

    /// <summary>
    /// 提取 <c>{0}</c> 形式的格式占位符并排序比较。
    /// 用正则而非 Parse 字符串，避免花括号转义（{{ }}）被误判。
    /// </summary>
    private static string[] Placeholders(string text) =>
        Regex.Matches(text, @"\{\d+\}")
            .Select(match => match.Value)
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
}
