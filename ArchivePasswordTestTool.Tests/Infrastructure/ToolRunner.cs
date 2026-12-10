using System.Diagnostics;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 以「字典 + 归档」的固定参数组合启动主程序，返回退出码与合并后的输出。
/// <para>
/// 这条调用约定原先在多个测试类里各抄一份（RAR4 / ZipCrypto / 7z 三条快筛路径的端到端测试）。
/// 抄一份就多一处可能漏设 <c>APTT_NO_UPGRADE_CHECK</c> 的地方，而漏设的表现是「测试偶尔去连网」，
/// 在断网机器上表现为随机失败——所以统一到一处，新增端到端测试时直接复用。
/// </para>
/// <para>
/// 进程启动、超时、编码解码都在 <see cref="TestProcessRunner"/>；本类只负责拼这条固定命令行。
/// </para>
/// </summary>
internal static class ToolRunner
{
    /// <summary>
    /// 用 <c>-D &lt;字典&gt; -F &lt;归档&gt; -NoQuery -NoReport</c> 跑一次完整测密。
    /// </summary>
    /// <param name="dictPath">密码字典路径</param>
    /// <param name="archivePath">归档路径</param>
    /// <param name="env">额外要覆盖的环境变量（如 <c>APTT_NO_FAST_FILTER=1</c>）</param>
    public static (int ExitCode, string Output) Run(
        string dictPath,
        string archivePath,
        params (string Name, string Value)[] env)
    {
        var (exitCode, output, _) = RunTimed(dictPath, archivePath, env);
        return (exitCode, output);
    }

    /// <summary>
    /// 与 <see cref="Run"/> 相同，额外返回墙钟耗时。
    /// <para>
    /// 性能测量必须用同一条启动路径，否则测的就不是用户会跑的东西；
    /// 但把计时塞进 <see cref="Run"/> 会迫使所有普通测试都处理一个用不到的字段。
    /// </para>
    /// </summary>
    public static (int ExitCode, string Output, double Seconds) RunTimed(
        string dictPath,
        string archivePath,
        params (string Name, string Value)[] env)
    {
        return TestProcessRunner.RunTimed(Arguments(dictPath, archivePath), env: env);
    }

    /// <summary>这条固定命令行；单独暴露以便调用方复用（例如需要自己启动进程时）</summary>
    public static string Arguments(string dictPath, string archivePath) =>
        $"-D \"{dictPath}\" -F \"{archivePath}\" -NoQuery -NoReport";
}

