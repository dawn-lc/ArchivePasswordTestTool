namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>测试方法所依赖的外部工具或手动开关</summary>
public enum ExternalTool
{
    /// <summary>真实 hashcat 可执行文件（<c>APTT_HASHCAT</c> 指向它）</summary>
    Hashcat,

    /// <summary>官方 hashcat 发布包（<c>APTT_HASHCAT_ARCHIVE</c> 指向它），用于验证解压路径</summary>
    HashcatArchive,

    /// <summary>允许真实下载并安装 hashcat（<c>APTT_HASHCAT_INSTALL=1</c>，约 23 MB）</summary>
    HashcatInstall,

    /// <summary>性能测量（<c>APTT_BENCH=1</c>，数分钟与数百 MB 临时文件）</summary>
    Benchmark,

    /// <summary>WinRAR 的 <c>Rar.exe</c>（<c>APTT_WINRAR</c> 或默认安装位置）</summary>
    WinRar,
}

/// <summary>
/// 外部依赖门控：依赖不在场时把测试标记为 <b>Skipped</b>。
/// <para>
/// 为什么不能像以前那样在方法体开头「条件不满足就 return」：xUnit 会把提前返回的方法
/// 记为 <b>Passed</b>。于是 CI 报告里「全绿」包含了十几个从未执行过的用例，
/// 而它们恰恰是 hashcat 导出串、WinRAR 结构对照、性能测量这类<b>最需要人盯</b>的部分。
/// 同一个仓库里 <see cref="HeavyFactAttribute"/> 已经写明了这条原则，这里把它推广到其余门控。
/// </para>
/// <para>
/// 判据集中在 <see cref="ExternalToolRequirements"/>，而不是每个测试类各写一份
/// <c>if (...) return;</c>：描述文案要与真实条件同步，散开写必然出现「注释说跳过、实际是绿灯」。
/// </para>
/// </summary>
public sealed class RequiresFactAttribute : FactAttribute
{
    public RequiresFactAttribute(ExternalTool tool)
    {
        Tool = tool;
        Skip = ExternalToolRequirements.UnavailableReason(tool);
    }

    /// <summary>本用例依赖的外部工具</summary>
    public ExternalTool Tool { get; }
}

/// <summary>各外部依赖的在场判定与提示文案（唯一真相源）</summary>
public static class ExternalToolRequirements
{
    /// <summary>hashcat 可执行文件路径的环境变量</summary>
    public const string HashcatVariable = "APTT_HASHCAT";

    /// <summary>hashcat 官方发布包路径的环境变量</summary>
    public const string HashcatArchiveVariable = "APTT_HASHCAT_ARCHIVE";

    /// <summary>允许真实下载 hashcat 的开关</summary>
    public const string HashcatInstallVariable = "APTT_HASHCAT_INSTALL";

    /// <summary>性能测量开关</summary>
    public const string BenchmarkVariable = "APTT_BENCH";

    /// <summary>WinRAR 安装目录的环境变量（装到非默认位置时用）</summary>
    public const string WinRarVariable = "APTT_WINRAR";

    /// <summary>依赖不在场时返回跳过原因，在场返回 null</summary>
    public static string? UnavailableReason(ExternalTool tool) => tool switch
    {
        ExternalTool.Hashcat when VariablePath(HashcatVariable) is null =>
            $"未设置 {HashcatVariable}（指向 hashcat.exe）：CI 没有 hashcat，发布前须手动跑一次标定",

        ExternalTool.HashcatArchive when VariablePath(HashcatArchiveVariable) is null =>
            $"未设置 {HashcatArchiveVariable}（指向官方 hashcat 发布包）",

        ExternalTool.HashcatInstall when Environment.GetEnvironmentVariable(HashcatInstallVariable) != "1" =>
            $"会真实下载约 23 MB：设 {HashcatInstallVariable}=1 后运行",

        ExternalTool.Benchmark when Environment.GetEnvironmentVariable(BenchmarkVariable) != "1" =>
            $"性能测量需数分钟与数百 MB 临时文件：设 {BenchmarkVariable}=1 后运行",

        ExternalTool.WinRar when FindWinRar() is null =>
            $"未找到 WinRAR 的 Rar.exe（默认安装位置或 {WinRarVariable}）",

        _ => null,
    };

    /// <summary>读环境变量并确认指向的文件存在；空值或文件不存在都算不在场</summary>
    private static string? VariablePath(string variable)
    {
        string? value = Environment.GetEnvironmentVariable(variable);
        return !string.IsNullOrWhiteSpace(value) && File.Exists(value) ? value : null;
    }

    /// <summary>hashcat 可执行文件路径（调用方应已确认用例未被跳过）</summary>
    public static string HashcatExecutable =>
        VariablePath(HashcatVariable) ?? throw new InvalidOperationException(
            $"未设置 {HashcatVariable}：本用例应已被 [RequiresFact(ExternalTool.Hashcat)] 跳过");

    /// <summary>探测 WinRAR：环境变量优先（装到非默认目录时用），否则查两个标准安装位置</summary>
    public static string? FindWinRar()
    {
        if (VariablePath(WinRarVariable) is { } fromEnvironment)
        {
            return fromEnvironment;
        }

        return new[]
        {
            @"C:\Program Files\WinRAR\Rar.exe",
            @"C:\Program Files (x86)\WinRAR\Rar.exe",
        }.FirstOrDefault(File.Exists);
    }
}
