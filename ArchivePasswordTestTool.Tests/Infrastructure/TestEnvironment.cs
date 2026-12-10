using System.Runtime.CompilerServices;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 测试进程的环境基线（在所有测试运行前生效）。
/// <para>
/// 被测程序每次启动都会发起一次后台更新检查（访问 <c>api.github.com</c>）。
/// 测试里会启动几十次主程序，等于几十次真实外网请求：网络不通时程序还要依次尝试
/// 标准握手与降级通道（各 10 秒超时），并在结束时最多等 3 秒查收结果。
/// 这些开销与「被测逻辑对不对」无关，却会把一个十几秒的用例推到 60 秒的整体超时上
/// （实测出现过一次 <c>OnlineServiceTests</c> 超时）。CI 的冒烟测试也是同样做法。
/// </para>
/// <para>
/// 子进程继承父进程的环境变量，因此在这里设一次就能覆盖所有启动点，不必每个用例各写一遍。
/// </para>
/// </summary>
internal static class TestEnvironment
{
    /// <summary>关闭被测程序的启动更新检查（取值语义见 <c>Upgrade.DisableEnvVar</c>）</summary>
    private const string DisableUpgradeCheck = "APTT_NO_UPGRADE_CHECK";

    [ModuleInitializer]
    internal static void Initialize()
    {
        Environment.SetEnvironmentVariable(DisableUpgradeCheck, "1");
    }
}
