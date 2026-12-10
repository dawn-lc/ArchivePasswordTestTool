using System.Diagnostics;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 以真实进程启动主程序的唯一入口：启动参数、超时、进程树终止与 UTF-8 解码都集中在这里。
/// <para>
/// 为什么必须收敛到一处：这段代码原先在 7 个测试类里各抄一份（端到端、在线服务、完整性、
/// 杂数据、复核、环境变量、性能测量），每一份都要自己记得 <c>StandardOutputEncoding = UTF8</c>
/// （主程序在输出重定向时把 stdout/stderr 改为 UTF-8，不设就读到乱码）、自己设
/// <c>APTT_NO_UPGRADE_CHECK=1</c>（否则每次启动都发一次真实更新检查）、自己给超时
/// （<c>WaitForExit()</c> 不设上限时，一次死锁就是整场测试挂死）。这三条都已经踩过坑。
/// </para>
/// <para>
/// 两个流一律异步读到底：任一管道写满都会让子进程阻塞在 Write，测出的时间就不再是计算时间，
/// 严重时与主进程互等死锁。
/// </para>
/// </summary>
internal static class TestProcessRunner
{
    /// <summary>
    /// 默认超时。端到端用例的正常耗时在 1–20 秒量级；给 120 秒是「慢机器也够」与
    /// 「挂死不要拖垮整套」之间的取舍，超时后杀整个进程树并让用例失败。
    /// </summary>
    public const int DefaultTimeoutMilliseconds = 120_000;

    /// <summary>启动主程序并等待退出，返回退出码与 stdout+stderr 合并后的文本</summary>
    /// <param name="arguments">已拼好的命令行（调用方负责加引号）</param>
    /// <param name="timeoutMs">超时上限；到点后杀整个进程树并断言失败</param>
    /// <param name="env">额外环境变量覆盖</param>
    public static (int ExitCode, string Output) Run(
        string arguments,
        int timeoutMs = DefaultTimeoutMilliseconds,
        params (string Name, string Value)[] env)
    {
        var (exitCode, output, _) = RunTimed(arguments, timeoutMs, env);
        return (exitCode, output);
    }

    /// <summary>与 <see cref="Run"/> 相同，额外返回墙钟耗时（性能测量用同一条启动路径）</summary>
    public static (int ExitCode, string Output, double Seconds) RunTimed(
        string arguments,
        int timeoutMs = DefaultTimeoutMilliseconds,
        params (string Name, string Value)[] env)
    {
        ProcessStartInfo startInfo = BuildStartInfo(arguments, env);
        var watch = Stopwatch.StartNew();

        using var process = Process.Start(startInfo);
        Assert.NotNull(process);

        var (exitCode, output) = WaitAndCollect(process!, arguments, timeoutMs);
        watch.Stop();
        return (exitCode, output, watch.Elapsed.TotalSeconds);
    }

    /// <summary>构造启动信息：重定向三个流并固定 UTF-8 解码</summary>
    public static ProcessStartInfo BuildStartInfo(string arguments, params (string Name, string Value)[] env)
    {
        Assert.True(File.Exists(TestPaths.MainExePath), $"主程序不存在：{TestPaths.MainExePath}");

        var startInfo = new ProcessStartInfo(TestPaths.MainExePath, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            // 主程序在输出重定向时把 stdout/stderr 改为 UTF-8（见 Program.Main）：
            // 不显式设成同一编码，读到的中文/西里尔字母就是乱码
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        foreach (var (name, value) in env)
        {
            startInfo.Environment[name] = value;
        }

        // 关闭后台更新检查：测试不该依赖网络，也不该让「网络不顺」变成随机失败
        startInfo.Environment["APTT_NO_UPGRADE_CHECK"] = "1";

        return startInfo;
    }

    /// <summary>等待退出并读回输出；超时则杀进程树并失败</summary>
    public static (int ExitCode, string Output) WaitAndCollect(Process process, string arguments, int timeoutMs)
    {
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(timeoutMs))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // 进程可能刚好自己退出；无论如何下面的 Assert.Fail 会终止用例
            }

            Assert.Fail($"主程序执行超时（{timeoutMs} ms）：{arguments}");
        }

        string output = stdoutTask.GetAwaiter().GetResult() + stderrTask.GetAwaiter().GetResult();
        return (process.ExitCode, output);
    }
}
