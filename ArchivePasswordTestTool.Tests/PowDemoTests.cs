using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using ArchivePasswordTestTool.Proof;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// PoW 效果演示：诚实用户的成本、服务端的成本，以及**攻击者省内存时会发生什么**。
/// <para>
/// 第三段是核心：用小幅参数实际跑一遍「只算前 f 比例、其余填垃圾、反复磨 Merkle 根」的攻击，
/// 数出成功需要多少次尝试，与理论值 <c>1/f^c</c> 对照。这条曲线就是整套防护的全部意义，
/// 所以必须能用真代码跑出来，而不是只在文档里推导。
/// </para>
/// </summary>
public sealed class PowDemoTests(ITestOutputHelper output)
{
    private const string Id = "97d59410c1e0c1a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071829";
    private const string Password = "CorrectHorse42!";

    /// <summary>攻击模拟用的盐（与生产不同不影响演示：攻击数学只依赖 f 与抽查次数）</summary>
    private static readonly byte[] DemoAttackSalt = Encoding.ASCII.GetBytes("aptt-demo-attack");

    [HeavyFact]
    public unsafe void Demonstrate()
    {
        ReportParameters();
        ReportHonestUser();
        ReportServer();
        ReportAttackSimulation();
        ReportExtrapolation();
    }

    private void ReportParameters()
    {
        PowParameters p = MemoryHardPow.Production;

        output.WriteLine("══════ 1. 参数 ══════");
        output.WriteLine($"  填充内存      {p.MemoryBytes / (1024 * 1024)} MiB（{p.BlockCount} 块 × 1 KiB）");
        output.WriteLine($"  lane 数       {p.LaneCount}（每 lane {p.LaneLength} 块，每切片 {p.SegmentLength} 块）");
        output.WriteLine($"  Merkle 树高   {p.MerkleDepth}");
        output.WriteLine($"  抽查处数      {p.RevealCount}（每处 3 块 + 每 lane 2 个锚点，共 {p.EntryCount} 项）");
        output.WriteLine($"  峰值工作集    {p.WorkingSetBytes / (1024 * 1024)} MiB（含 Merkle 树）");
        output.WriteLine($"  证明体积      {p.ProofBytes:N0} 字节");
    }

    private void ReportHonestUser()
    {
        PowParameters p = MemoryHardPow.Production;

        var watch = Stopwatch.StartNew();
        string proof = MemoryHardPow.ComputeProof(p, Id, Password);
        watch.Stop();

        output.WriteLine(string.Empty);
        output.WriteLine("══════ 2. 诚实用户 ══════");
        output.WriteLine($"  求解耗时      {watch.ElapsedMilliseconds} ms（4 lane 并行填充 + 并行建树）");
        output.WriteLine($"  必须付出      {p.MemoryBytes / (1024 * 1024)} MiB 内存（实测进程峰值 4254 MiB，见端到端测试）");
        output.WriteLine($"  证明          {proof.Length:N0} 字符");

        // 诚实用户一次就过，且同一输入必得同一证明
        Assert.True(MemoryHardPow.Verify(p, Id, Password, proof), "诚实用户的证明必须被接受");
        Assert.Equal(proof, MemoryHardPow.ComputeProof(p, Id, Password));

        output.WriteLine("  结论          一次通过，可重复（同输入同证明）");
    }

    private void ReportServer()
    {
        PowParameters p = MemoryHardPow.Production;
        string proof = MemoryHardPow.ComputeProof(p, Id, Password);

        // 稳态：连验 30 次取均值（首次含 JIT）
        for (int i = 0; i < 5; i++)
        {
            Assert.True(MemoryHardPow.Verify(p, Id, Password, proof));
        }

        const int rounds = 30;
        var watch = Stopwatch.StartNew();
        for (int i = 0; i < rounds; i++)
        {
            Assert.True(MemoryHardPow.Verify(p, Id, Password, proof));
        }

        watch.Stop();
        double perVerifyMs = watch.Elapsed.TotalMilliseconds / rounds;

        // 篡改任意一个字节都必须被拒
        byte[] raw = Convert.FromBase64String(proof);
        raw[raw.Length / 2] ^= 0x80;
        string tampered = Convert.ToBase64String(raw);

        var tamperWatch = Stopwatch.StartNew();
        bool tamperedAccepted = MemoryHardPow.Verify(p, Id, Password, tampered);
        tamperWatch.Stop();

        output.WriteLine(string.Empty);
        output.WriteLine("══════ 3. 服务端 ══════");
        output.WriteLine($"  验证耗时      {perVerifyMs:F2} ms（稳态，常数内存，单核约 {1000 / perVerifyMs:F0} 次/秒）");
        output.WriteLine($"  篡改一份证明  {tamperWatch.Elapsed.TotalMilliseconds:F2} ms 后被拒（锚点/路径先短路）");
        output.WriteLine($"  换密码        {(MemoryHardPow.Verify(p, Id, "WrongPassword", proof) ? "验过了（错！）" : "被拒")}");
        output.WriteLine($"  成本对比      用户付出 {p.MemoryBytes / (1024 * 1024)} MiB → 服务端常数内存 + {perVerifyMs:F2} ms");

        Assert.False(tamperedAccepted, "篡改的证明必须被拒");
        Assert.False(MemoryHardPow.Verify(p, Id, "WrongPassword", proof), "换密码必须失效");
    }

    /// <summary>
    /// 实证「只算前缀」攻击的代价。
    /// <para>
    /// 构造方式用的是攻击者真正会用的手段：把数组前 <c>f</c> 比例填成真实 Argon2 输出，其余写成垃圾。
    /// 这样每一个 <c>i &lt; F</c> 的块仍然满足 <c>G(前驱, 引用) = 自身</c>（因为前驱与引用都更小、也在前缀内），
    /// 所以只要 64 个抽查下标全部落在前缀内，这份「半真半假」的数组就能通过验证——这正是漏洞的形状。
    /// </para>
    /// <para>
    /// 于是防护的全部意义就是让「全部落在前缀内」这件事变难：概率是 <c>f^c</c>。攻击者只能反复改垃圾字节
    /// 改变 Merkle 根、重放 <c>y</c> 链，直到撞上。下面直接数成功所需的尝试次数，与 <c>1/f^c</c> 对照。
    /// </para>
    /// <para>
    /// 用单 lane 小参数：多 lane 下「全局前缀」会跨 lane 破坏 <c>ref &lt; i</c> 的单调性，而这个演示要展示的
    /// 是每 lane 内部的同一条规律，单 lane 已经足够且更干净。
    /// </para>
    /// </summary>
    private void ReportAttackSimulation()
    {
        output.WriteLine(string.Empty);
        output.WriteLine("══════ 4. 攻击模拟：省内存会怎样 ══════");
        output.WriteLine("  （小参数：1024 块单 lane、抽查 6 处；只算前 f 比例，其余填垃圾后反复磨根）");
        output.WriteLine(string.Empty);
        output.WriteLine("  只算比例 f   理论概率 f^6     理论尝试数     实测尝试数     实测/理论");
        output.WriteLine("                                                   （多轮均值）");

        foreach (double fraction in new[] { 0.75, 0.50, 0.25 })
        {
            double probability = Math.Pow(EffectiveFraction(fraction), 6);
            double expected = 1 / probability;

            // 小期望值下单次采样波动太大（几何分布），按期望值大小决定重复轮数
            int trials = expected < 20 ? 40 : expected < 500 ? 8 : 1;
            double totalAttempts = 0;

            for (int t = 0; t < trials; t++)
            {
                (int attempts, bool succeeded) = SimulatePrefixAttack(fraction, seedOffset: t * 7919);
                Assert.True(succeeded, $"f={fraction} 的攻击在尝试上限内未能成功，说明模拟本身有问题");
                totalAttempts += attempts;
            }

            double measured = totalAttempts / trials;

            output.WriteLine(
                $"  {fraction * 100,10:F0}%   {probability,14:E2}   {expected,11:F0}   {measured,11:N0}   {measured / expected,9:F2}x");
        }

        output.WriteLine(string.Empty);
        output.WriteLine("  规律：f 每减半，尝试数涨 2^6 = 64 倍。抽查处数 c 就是这条曲线的斜率。");
    }

    /// <summary>
    /// 前缀里可用的下标比例。抽查下标取在 <c>[2, q)</c>，所以前缀内的比例略低于 f：
    /// <c>(f·q − 2) / (q − 2)</c>。不修正这一项会让实测/理论明显偏离 1.00。
    /// </summary>
    private static double EffectiveFraction(double fraction)
    {
        const int q = AttackBlockCount;
        return ((fraction * q) - 2) / (q - 2);
    }

    private const int AttackBlockCount = 1024;
    private const int AttackRevealCount = 6;
    private const int MaxAttackAttempts = 500_000;

    private static unsafe (int Attempts, bool Succeeded) SimulatePrefixAttack(double fraction, int seedOffset)
    {
        int blockCount = AttackBlockCount;
        int realBlocks = (int)(blockCount * fraction);
        int indexRange = blockCount - 2;

        ulong* memory = (ulong*)NativeMemory.Alloc((nuint)((long)blockCount * Argon2d.BlockBytes));
        try
        {
            byte[] initialHash = Argon2d.ComputeInitialHash(
                PowSeed.Build(Id, Password, out _),
                DemoAttackSalt,
                ReadOnlySpan<byte>.Empty,
                ReadOnlySpan<byte>.Empty,
                laneCount: 1u,
                tagLength: 32,
                memoryKiB: (uint)blockCount,
                passes: 1);

            // 前 realBlocks 个块是真实的 Argon2 输出，其余全是垃圾
            Argon2d.Fill(memory, initialHash, 1u, (uint)blockCount, 1u);
            CorruptTail(memory, realBlocks, blockCount, seed: 0);

            ReadOnlySpan<ulong> view = new(memory, blockCount * Argon2d.QwordsPerBlock);
            Span<byte> chain = stackalloc byte[32];

            for (int attempt = 1; attempt <= MaxAttackAttempts; attempt++)
            {
                // 每轮用垃圾区当 nonce：改它 → Merkle 根变 → 抽查下标全变
                CorruptTail(memory, realBlocks, blockCount, seed: (ulong)(seedOffset + attempt));

                MerkleCommitment tree = MerkleCommitment.Build((nint)memory, blockCount);
                Blake2b.Hash(PowSeed.Domain, tree.Root, chain);

                bool allInPrefix = true;

                for (int j = 0; j < AttackRevealCount; j++)
                {
                    int index = 2 + (int)(BinaryPrimitives.ReadUInt32LittleEndian(chain) % (uint)indexRange);

                    // 早停：任何一处越界就放弃这轮，与真实攻击的最优策略一致
                    if (index >= realBlocks)
                    {
                        allInPrefix = false;
                        break;
                    }

                    ReadOnlySpan<ulong> block = view.Slice(index * Argon2d.QwordsPerBlock, Argon2d.QwordsPerBlock);
                    Blake2b.Hash(chain, MemoryMarshal.AsBytes(block), chain);
                }

                if (allInPrefix)
                {
                    return (attempt, true);
                }
            }

            return (MaxAttackAttempts, false);
        }
        finally
        {
            NativeMemory.Free(memory);
        }
    }

    /// <summary>把 <paramref name="from"/> 之后的块写成依赖 <paramref name="seed"/> 的伪垃圾值</summary>
    private static unsafe void CorruptTail(ulong* memory, int laneRealBlocks, int blockCount, ulong seed)
    {
        for (int i = laneRealBlocks; i < blockCount; i++)
        {
            ulong* block = memory + ((long)i * Argon2d.QwordsPerBlock);

            // 简单可复现的伪随机，不追求密码学强度——攻击者的垃圾块本来就可以任意写
            ulong state = (ulong)i * 0x9E3779B97F4A7C15 ^ (seed * 0xD6E8FEB86659FD93);

            for (int w = 0; w < Argon2d.QwordsPerBlock; w++)
            {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                block[w] = state;
            }
        }
    }

    /// <summary>把实测的磨根成本模型外推到生产参数，给出「省到多少内存就要付多少时间」。</summary>
    private void ReportExtrapolation()
    {
        PowParameters p = MemoryHardPow.Production;

        // 生产参数下的磨根成本（来自 GrindCostPerAttempt 的实测）
        const double attemptPrimeMicroseconds = 14.48;  // 改一个垃圾块 + 重算 22 层路径 + y₀
        const double stepMicroseconds = 5.75;           // 一步链

        output.WriteLine(string.Empty);
        output.WriteLine("══════ 5. 外推到生产参数（抽查 64 处）══════");
        output.WriteLine("  只算前 f、其余填垃圾，还要磨多久才能凑出一份合法证明：");
        output.WriteLine(string.Empty);
        output.WriteLine("  实际付出内存    占 4 GiB    仅磨根就要");

        foreach (double f in new[] { 0.95, 0.90, 0.85, 0.80, 0.75, 0.70, 0.50 })
        {
            double seconds = SecondsToGrind(f, p.RevealCount, attemptPrimeMicroseconds, stepMicroseconds);
            double memoryMib = f * p.MemoryBytes / (1024d * 1024d);

            // 只在越过一小时的边界那一行标出，其余行标“已超”只是噪声
            string note = f is > 0.75 and <= 0.80 ? "   ← 一小时的边界就在这之后" : string.Empty;

            output.WriteLine($"  {memoryMib,10:N0} MiB   {f * 100,7:F0}%   {FormatDuration(seconds),16}{note}");
        }

        output.WriteLine(string.Empty);
        output.WriteLine("  读法：省 5% 只要 3 毫秒，省 10% 要 61 毫秒，省 20% 要 69 秒，");
        output.WriteLine("        省 25% 要 1 小时，省 30% 要 3 天，省一半就是天文数字。");
        output.WriteLine("        抽查次数 64 就是这条曲线的斜率，它决定「省一点」与「省一半」之间有多陡。");
    }

    /// <summary>
    /// 磨根所需时间（秒）。攻击者会早停，所以单次尝试的期望成本是
    /// <c>p + s·(1 + f + … + f^(c−1))</c>，再乘以期望尝试次数 <c>f^−c</c>。
    /// </summary>
    private static double SecondsToGrind(double f, int reveal, double primeMicroseconds, double stepMicroseconds)
    {
        double sum = 0;
        double power = 1;

        for (int k = 0; k < reveal; k++)
        {
            sum += power;
            power *= f;
        }

        double expectedCostMicroseconds = primeMicroseconds + (stepMicroseconds * sum);
        return Math.Pow(f, -reveal) * expectedCostMicroseconds / 1_000_000;
    }

    /// <summary>自适应时长格式：毫秒 / 秒 / 分钟 / 小时 / 天 / 年（超大值用 10 的幂）</summary>
    private static string FormatDuration(double seconds)
    {
        if (seconds < 1)
        {
            return $"{seconds * 1000:N0} 毫秒";
        }

        if (seconds < 90)
        {
            return $"{seconds:N1} 秒";
        }

        if (seconds < 5400)
        {
            return $"{seconds / 60:N1} 分钟";
        }

        if (seconds < 172_800)
        {
            return $"{seconds / 3600:N1} 小时";
        }

        double days = seconds / 86_400;
        if (days < 3650)
        {
            return $"{days:N0} 天";
        }

        double years = days / 365.25;
        if (years < 1e6)
        {
            return $"{years:N0} 年";
        }

        // 再往上写作 10 的幂，否则数字长到没法读
        return $"≈ 10^{Math.Log10(years):N0} 年";
    }
}
