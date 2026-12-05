namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 重型基准测试：需要数 GiB 内存与数十秒墙钟，**默认不跑**，由环境变量 <c>APTT_HEAVY_TESTS=1</c> 显式开启。
/// <para>
/// 为什么要分开：这些用例量的是生产参数（4 GiB 填充）的真实成本，而 CI 是 4 vCPU / 16 GB 的共享机器——
/// 并行跑全量测试时内存带宽被抢占，同一段代码在本机独占 5.1 s、在全量并行下实测过 24.6 s。
/// 把它们留在默认测试集里只会得到两类结果：要么断言阈值被负载反复击穿，要么把阈值放宽到失去意义。
/// </para>
/// <para>
/// 分成两类之后各自都诚实：
/// </para>
/// <list type="bullet">
/// <item><b>正确性</b>继续在 CI 跑——所有篡改/锚点/多 lane/往返用例都用 1～4 MiB 的小参数，毫秒级，
/// 覆盖的代码路径与生产参数完全相同（<see cref="Proof.PowParameters"/> 只改规模，不改逻辑）。</item>
/// <item><b>生产规模实测</b>改为手动：本地 <c>$env:APTT_HEAVY_TESTS=1; dotnet test ...</c>。
/// 它产出的是文档里的那些数字，不是回归防护。</item>
/// </list>
/// <para>
/// 用 <see cref="FactAttribute.Skip"/> 而不是「直接 return」：跳过会显示为 Skipped，
/// 而提前 return 会在报告里变成 Passed——那是假绿。
/// </para>
/// </summary>
public sealed class HeavyFactAttribute : FactAttribute
{
    public const string EnvironmentVariable = "APTT_HEAVY_TESTS";

    public HeavyFactAttribute()
    {
        if (Environment.GetEnvironmentVariable(EnvironmentVariable) != "1")
        {
            Skip = $"重型基准（数 GiB 内存 / 数十秒）：设 {EnvironmentVariable}=1 后手动运行";
        }
    }
}
