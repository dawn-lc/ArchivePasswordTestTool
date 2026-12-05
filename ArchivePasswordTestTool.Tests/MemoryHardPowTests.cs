using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// Argon2d + Merkle 抽查的 PoW 验证。
/// <para>
/// 大部分用例跑的是 <c>1024</c> 块的小参数：全部逻辑（锚点、前驱、引用块、路径、链）与生产参数完全同源，只是规模不同。生产规模单独一条，只跑一次并报出实测值。
/// </para>
/// </summary>
public sealed class MemoryHardPowTests(ITestOutputHelper output)
{
    private const string Id = "97d59410c1e0c1a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071829";
    private const string Password = "CorrectHorse42!";

    /// <summary>小参数：1024 块 × 1 KiB = 1 MiB，树高 10，单 lane</summary>
    private static readonly PowParameters Small = new(blockCount: 1024, revealCount: 4, passes: 1);

    /// <summary>
    /// 多 lane 小参数：4096 块 ÷ 4 lane = 每 lane 1024 块（每切片 256 块），树高 12，抽查 32 处。
    /// <para>
    /// 抽查 32 处是为了让**跨 lane 引用**几乎必然被覆盖（每处有 3/4 概率跨 lane，全同 lane 的概率是 4<sup>−32</sup>）。
    /// 跨 lane 是这套实现里最容易写错的一处：<c>ref(i)</c> 的 lane 由前驱块首字的高 32 位决定，验证方必须以与填充路径完全相同的方式重算它。
    /// </para>
    /// </summary>
    private static readonly PowParameters MultiLane = new(blockCount: 4096, revealCount: 32, passes: 1, laneCount: 4);

    [Fact]
    public void ProductionParametersMatchDocumentedValues()
    {
        PowParameters production = MemoryHardPow.Production;

        Assert.Equal(1 << 22, production.BlockCount);
        Assert.Equal(22, production.MerkleDepth);
        Assert.Equal(64, production.RevealCount);
        Assert.Equal(4u, production.LaneCount);
        Assert.Equal(8, production.AnchorCount);
        Assert.Equal(200, production.EntryCount);

        // 遍数必须是 1：多遍的内层更新是 <c>G(prev, ref) XOR 旧值</c>，而「旧值」无法在不泄露上一遍整张数组的前提下校验。只揭示 4 块时，任意 self 都能用 before = G(prev,ref) XOR self 凑出来，检查于是变成恒真（实测 t=2 直接验不过，就是撞在这里）
        Assert.Equal(1u, production.Passes);

        // 4 GiB 填充内存 + 2^23−1 个 16 字节节点
        Assert.Equal(4L * 1024 * 1024 * 1024, production.MemoryBytes);
        Assert.Equal((4L * 1024 * 1024 * 1024) + (((2L * (1 << 22)) - 1) * 16), production.WorkingSetBytes);

        // 证明体积 = 1 + 16 + EntryCount × (1024 + 22×16)
        Assert.Equal(1 + 16 + (200 * (Argon2d.BlockBytes + (22 * MerkleCommitment.NodeBytes))), production.ProofBytes);
    }

    [Fact]
    public void ProofRoundTrips()
    {
        string proof = MemoryHardPow.ComputeProof(Small, Id, Password);

        Assert.True(MemoryHardPow.TryParseProof(Small, proof, out byte[] root, out byte[] entries));
        Assert.Equal(16, root.Length);
        Assert.Equal(Small.EntryCount * Small.EntryBytes, entries.Length);
        Assert.True(MemoryHardPow.Verify(Small, Id, Password, proof));

        output.WriteLine($"small proof={proof.Length} chars binary={Small.ProofBytes}");
    }

    [Fact]
    public void MultiLaneProofRoundTrips()
    {
        string proof = MemoryHardPow.ComputeProof(MultiLane, Id, Password);

        Assert.True(MemoryHardPow.TryParseProof(MultiLane, proof, out byte[] root, out byte[] entries));
        Assert.Equal(MultiLane.EntryCount * MultiLane.EntryBytes, entries.Length);
        Assert.True(MemoryHardPow.Verify(MultiLane, Id, Password, proof));

        // 4 lane → 8 个锚点（每 lane 的 A[0] 与 A[1]）
        Assert.Equal(8, MultiLane.AnchorCount);

        output.WriteLine(
            $"multi-lane: blocks={MultiLane.BlockCount} lanes={MultiLane.LaneCount} "
            + $"laneLength={MultiLane.LaneLength} segmentLength={MultiLane.SegmentLength} "
            + $"anchors={MultiLane.AnchorCount} entries={MultiLane.EntryCount} proof={proof.Length}chars");
    }

    /// <summary>
    /// 每一个 lane 的两个锚点都必须单独钉死：只钉 0 号 lane 的话，其余 lane 可以被整体填成垃圾
    /// （抽查在 lane 间均匀分布，垃圾一旦被抽中就会露馅——但攻击者可以磨根直到一次都不被抽中）。
    /// </summary>
    [Fact]
    public void EveryLaneAnchorIsChecked()
    {
        byte[] raw = Convert.FromBase64String(MemoryHardPow.ComputeProof(MultiLane, Id, Password));
        int header = HeaderBytes(MultiLane);

        for (int lane = 0; lane < MultiLane.LaneCount; lane++)
        {
            for (int offset = 0; offset < 2; offset++)
            {
                int slot = (lane * 2) + offset;

                // 改锚点值本身
                Assert.False(
                    VerifyTampered(MultiLane, raw, header + (slot * MultiLane.EntryBytes) + 5),
                    $"lane {lane} 的 A[{offset}] 被篡改却验过了");

                // 改锚点的 Merkle 路径
                Assert.False(
                    VerifyTampered(MultiLane, raw, header + (slot * MultiLane.EntryBytes) + Argon2d.BlockBytes + 2),
                    $"lane {lane} 的 A[{offset}] 路径被篡改却验过了");
            }
        }
    }

    [Fact]
    public void MultiLaneTamperedRevealedBlockFails()
    {
        byte[] raw = Convert.FromBase64String(MemoryHardPow.ComputeProof(MultiLane, Id, Password));
        int header = HeaderBytes(MultiLane);

        for (int j = 0; j < MultiLane.RevealCount; j++)
        {
            int slot = MultiLane.AnchorCount + (3 * j);

            Assert.False(
                VerifyTampered(MultiLane, raw, header + (slot * MultiLane.EntryBytes) + 9),
                $"第 {j} 处抽查的自身块被篡改却验过了");
        }
    }

    [Fact]
    public void SameInputProducesSameProof()
    {
        string first = MemoryHardPow.ComputeProof(Small, Id, Password);
        string second = MemoryHardPow.ComputeProof(Small, Id, Password);

        Assert.Equal(first, second);
    }

    [Fact]
    public void DifferentPasswordFails()
    {
        string proof = MemoryHardPow.ComputeProof(Small, Id, Password);

        Assert.False(MemoryHardPow.Verify(Small, Id, "Other456!", proof));
    }

    [Fact]
    public void DifferentIdFails()
    {
        string proof = MemoryHardPow.ComputeProof(Small, Id, Password);

        Assert.False(MemoryHardPow.Verify(Small, new string('f', 64), Password, proof));
    }

    [Fact]
    public void TamperedAnchorFails()
    {
        // 锚点是把内存钉在 seed 上的唯一手段：改掉 block[0] 或 block[1] 的任何一位都必须被拒绝
        byte[] raw = RawProof();

        Assert.False(VerifyTampered(raw, HeaderBytes(Small)));
        Assert.False(VerifyTampered(raw, HeaderBytes(Small) + Small.EntryBytes));
    }

    [Fact]
    public void TamperedRevealedBlockFails()
    {
        Assert.False(VerifyTampered(RawProof(), HeaderBytes(Small) + (2 * Small.EntryBytes) + 12));
    }

    [Fact]
    public void TamperedReferenceBlockFails()
    {
        Assert.False(VerifyTampered(RawProof(), HeaderBytes(Small) + (4 * Small.EntryBytes) + 7));
    }

    [Fact]
    public void TamperedPathFails()
    {
        Assert.False(VerifyTampered(RawProof(), HeaderBytes(Small) + (3 * Small.EntryBytes) + Argon2d.BlockBytes + 3));
    }

    [Fact]
    public void TamperedRootFails()
    {
        Assert.False(VerifyTampered(RawProof(), 5));
    }

    [Fact]
    public void SwappingEntriesFails()
    {
        // 下标是验证方自己算的，所以把「自身」块换成「前驱」块必然对不上
        byte[] raw = RawProof();

        int self = HeaderBytes(Small) + (2 * Small.EntryBytes);
        int previous = HeaderBytes(Small) + (3 * Small.EntryBytes);

        byte[] temp = new byte[Argon2d.BlockBytes];
        raw.AsSpan(self, Argon2d.BlockBytes).CopyTo(temp);
        raw.AsSpan(previous, Argon2d.BlockBytes).CopyTo(raw.AsSpan(self));
        temp.CopyTo(raw.AsSpan(previous));

        Assert.False(MemoryHardPow.Verify(Small, Id, Password, Convert.ToBase64String(raw)));
    }

    [Fact]
    public void WrongVersionFails()
    {
        string proof = MemoryHardPow.ComputeProof(Small, Id, Password);
        byte[] raw = Convert.FromBase64String(proof);
        raw[0] = 0x7F;

        Assert.False(MemoryHardPow.Verify(Small, Id, Password, Convert.ToBase64String(raw)));
    }

    [Fact]
    public void MalformedProofsAreRejected()
    {
        string proof = MemoryHardPow.ComputeProof(Small, Id, Password);

        Assert.False(MemoryHardPow.TryParseProof(Small, "", out _, out _));
        Assert.False(MemoryHardPow.TryParseProof(Small, "not base64!!", out _, out _));
        Assert.False(MemoryHardPow.TryParseProof(Small, proof[..^8], out _, out _));
        Assert.False(MemoryHardPow.TryParseProof(Small, proof + "AAAA", out _, out _));
        Assert.False(MemoryHardPow.Verify(Small, Id, Password, null!));
    }

    /// <summary>
    /// 参数换了就必须验不过：证明里没有版本化的块数/抽查数，靠长度精确匹配挡住跨参数复用。
    /// </summary>
    [Fact]
    public void ProofDoesNotVerifyUnderDifferentParameters()
    {
        string smallProof = MemoryHardPow.ComputeProof(Small, Id, Password);
        PowParameters other = new(blockCount: 2048, revealCount: 4, passes: 1);

        Assert.False(MemoryHardPow.TryParseProof(other, smallProof, out _, out _));
        Assert.False(MemoryHardPow.Verify(other, Id, Password, smallProof));
    }

    /// <summary>
    /// lane 扩展性：同一内存量下 1 / 2 / 4 lane 的填充耗时。
    /// <para>
    /// Argon2 的切片内 lane 互不引用，所以这是唯一能靠并行拿收益的地方。实测确认过的三件事（对应注释只记结论，不保留一次性诊断代码）：
    /// </para>
    /// <list type="bullet">
    /// <item>本机 <c>Parallel.For</c> 本身有 3.8x 加速，所以并行受限不可能是「宿主不能并行」。</item>
    /// <item>同一块 2 GiB 内存，memset 464 ms（4409 MiB/s）、Argon2 单 lane 1977 ms、Argon2 4 lane 610 ms（3.24x）—— 首次触页不是瓶颈，填充计算才是。
    /// 所以后来把「建 Merkle 树」也并行化了，否则单线程建树（4M 叶子 × 1033 字节哈希）会比填充本身还贵。</item>
    /// <item>剩下那 1.78x 而不是 4x 的差距来自建树与建树前的那次遍历，不是填充。</item>
    /// </list>
    /// <para>这是基准而不是回归防护，所以标为重型用例、由 CI 跳过（见 <see cref="HeavyFactAttribute"/>）。</para>
    /// </summary>
    [HeavyFact]
    public void LaneScaling()
    {
        // 固定的填充量，只变 lane 数：2 GiB
        foreach (uint lanes in new uint[] { 1, 2, 4 })
        {
            PowParameters parameters = new(blockCount: 1 << 21, revealCount: 1, passes: 1, laneCount: lanes);

            var stopwatch = Stopwatch.StartNew();
            string proof = MemoryHardPow.ComputeProof(parameters, Id, Password);
            stopwatch.Stop();

            Assert.True(MemoryHardPow.Verify(parameters, Id, Password, proof));

            double megabytesPerSecond = (parameters.MemoryBytes / (1024d * 1024d)) / stopwatch.Elapsed.TotalSeconds;

            output.WriteLine(
                $"lanes={lanes} memory={parameters.MemoryBytes / (1024 * 1024)}MiB "
                + $"solve={stopwatch.ElapsedMilliseconds}ms rate={megabytesPerSecond:F0}MiB/s");
        }
    }

    /// <summary>
    /// 生产规模实测。只量一次并打印，供文档引用。
    /// <para>
    /// 这里**没有**墙钟断言，是刻意的：耗时取决于机器与并发负载（本机独占 5.1 s，全量测试并行时实测过 24.6 s），
    /// 任何阈值都会在两者之间反复抖动。而它本来想拦的「参数被误改大」已由 <see cref="ProductionParametersMatchDocumentedValues"/> 精确锁死块数 / lane 数 / 抽查数。
    /// </para>
    /// </summary>
    [HeavyFact]
    public void ProductionProfile()
    {
        PowParameters parameters = MemoryHardPow.Production;

        var stopwatch = Stopwatch.StartNew();
        string proof = MemoryHardPow.ComputeProof(parameters, Id, Password);
        stopwatch.Stop();

        var coldWatch = Stopwatch.StartNew();
        Assert.True(MemoryHardPow.Verify(parameters, Id, Password, proof));
        coldWatch.Stop();

        var warmWatch = Stopwatch.StartNew();
        for (int i = 0; i < 5; i++)
        {
            Assert.True(MemoryHardPow.Verify(parameters, Id, Password, proof));
        }

        warmWatch.Stop();

        output.WriteLine(
            $"blocks={parameters.BlockCount} memory={parameters.MemoryBytes / (1024 * 1024)}MiB workingSet={parameters.WorkingSetBytes / (1024 * 1024)}MiB "
            + $"lanes={parameters.LaneCount} "
            + $"solve={stopwatch.ElapsedMilliseconds}ms verifyCold={coldWatch.Elapsed.TotalMilliseconds:F2}ms "
            + $"verifyWarm={warmWatch.Elapsed.TotalMilliseconds / 5:F2}ms "
            + $"proof={proof.Length}chars binary={parameters.ProofBytes}B");
    }

    /// <summary>
    /// 内存规模扫描：同一 lane 数下，块数翻倍对耗时的影响。
    /// 用来判断 30 s 预算还能不能往上加内存（内存是唯一线性抬高攻击门槛的旋钮）。
    /// <para>跑 4 GiB 与 8 GiB，CI 的 16 GB 机器上还有 OOM 风险，所以标为重型用例。</para>
    /// </summary>
    [HeavyFact]
    public void MemoryScaling()
    {
        foreach (int blockBits in new[] { 22, 23 })
        {
            PowParameters parameters = new(blockCount: 1 << blockBits, revealCount: 1, passes: 1, laneCount: 4);

            var stopwatch = Stopwatch.StartNew();
            string proof = MemoryHardPow.ComputeProof(parameters, Id, Password);
            stopwatch.Stop();

            Assert.True(MemoryHardPow.Verify(parameters, Id, Password, proof));

            output.WriteLine(
                $"blocks=2^{blockBits} memory={parameters.MemoryBytes / (1024 * 1024)}MiB "
                + $"solve={stopwatch.ElapsedMilliseconds}ms proof={proof.Length}chars");
        }
    }

    /// <summary>
    /// 攻击者「只算前缀、其余填垃圾、反复微调垃圾块磨 Merkle 根直到全部抽查下标都落在前缀内」这条路径的代价曲线。
    /// <para>
    /// 判定条件只有 <c>i_j &lt; F</c> 一条：<c>i_j − 1 &lt; i_j</c> 与 <c>ref(i_j) &lt; i_j</c> 都是恒成立的（Argon2 填充的方向性），所以前驱与引用块自动也在前缀内。因此成功率是 <c>f^RevealCount</c>，不是 <c>f^(3·RevealCount)</c>——这个指数写错过一次，把门槛高估了 <c>f^(‑2c)</c> 倍。
    /// </para>
    /// <para>
    /// 攻击者会**早停**：链上任何一步越界就放弃这次尝试。所以单次尝试的**期望**成本是 <c>p + s·Σf^k</c>（<c>p</c> = 改块 + 20 层路径 + y₀，<c>s</c> = 一步链），而不是固定跑满 <c>c</c> 步。这两项分开测，再解析求 <c>T(f) = f^(−c)·期望成本 = 1 小时</c> 的根——直接用固定成本估算会高估门槛。
    /// </para>
    /// <para>
    /// 门槛结论依赖本机实测的 <c>p</c> / <c>s</c>：慢机器上链路更贵 ⇒ 同一小时预算下 <c>f</c> 更大 ⇒ 门槛更低，所以它是「记录本机数值」的基准而不是 CI 断言，标为重型用例。
    /// </para>
    /// </summary>
    [HeavyFact]
    public unsafe void GrindCostPerAttempt()
    {
        PowParameters parameters = MemoryHardPow.Production;
        int blockCount = parameters.BlockCount;

        // 2^21 × 1024 = 2^31，超出 byte[] 的长度上限，必须用原生内存
        ulong* raw = (ulong*)NativeMemory.Alloc((nuint)parameters.MemoryBytes);
        NativeMemory.Fill(raw, (nuint)parameters.MemoryBytes, 0x5A);
        try
        {
            byte* blocks = (byte*)raw;
            int byteLength = Argon2d.BlockBytes;

            uint indexRange = (uint)(blockCount - 2);

            Span<byte> node = stackalloc byte[MerkleCommitment.NodeBytes];
            Span<byte> nodeNext = stackalloc byte[MerkleCommitment.NodeBytes];
            Span<byte> siblings = stackalloc byte[MerkleCommitment.NodeBytes];
            Span<byte> chain = stackalloc byte[32];
            byte[] domain = PowSeed.Domain;

            long sink = 0;

            // p：改一个垃圾块 → 重算 21 层路径（根变化）→ y₀ = H(域‖根)
            const int rootIterations = 200_000;
            var rootWatch = Stopwatch.StartNew();
            for (int attempt = 0; attempt < rootIterations; attempt++)
            {
                siblings[0] = (byte)attempt;
                node.Clear();
                for (int level = 0; level < parameters.MerkleDepth; level++)
                {
                    Blake2b.Hash(node, siblings, nodeNext);
                    nodeNext.CopyTo(node);
                }

                Blake2b.Hash(domain, node, chain);
            }

            rootWatch.Stop();
            double p = rootWatch.Elapsed.TotalMilliseconds * 1000 / rootIterations;

            // s：一步链 = 由链值取下标 + 读前驱首 8 字节算引用下标 + 读 1 KiB 块续链
            // 注意全部用 long 计算偏移：4 GiB 下 index × 1024 会超出 int 范围（2^22 × 1024 = 2^32）
            const int stepIterations = 200_000;
            var stepWatch = Stopwatch.StartNew();
            for (int attempt = 0; attempt < stepIterations; attempt++)
            {
                int index = 2 + (int)(BinaryPrimitives.ReadUInt32LittleEndian(chain) % indexRange);

                long previousOffset = (long)(index - 1) * byteLength;
                ulong first = ((ulong*)(blocks + previousOffset))[0];
                sink += index + (int)(first & 0xFF);

                long currentOffset = (long)index * byteLength;
                Blake2b.Hash(chain, new ReadOnlySpan<byte>(blocks + currentOffset, byteLength), chain);
            }

            stepWatch.Stop();
            double s = stepWatch.Elapsed.TotalMilliseconds * 1000 / stepIterations;

            int reveal = parameters.RevealCount;
            const double hourMicroseconds = 3_600_000_000;

            // 期望成本 = p + s·(1 + f + … + f^(reveal−1))；总时间 = f^(−reveal)·期望成本
            static double ExpectedCost(double f, double p, double s, int reveal)
            {
                double sum = 0;
                double power = 1;
                for (int k = 0; k < reveal; k++)
                {
                    sum += power;
                    power *= f;
                }

                return p + (s * sum);
            }

            static double TotalTime(double f, double p, double s, int reveal)
            {
                return Math.Pow(f, -reveal) * ExpectedCost(f, p, s, reveal);
            }

            // 二分求 T(f) = 预算 的根（T 随 f 单调递减：f 越大越容易命中，但每次尝试越费）
            static double SolveFraction(double budgetMicroseconds, double p, double s, int reveal)
            {
                double low = 1e-12;
                double high = 0.999999;
                for (int i = 0; i < 200; i++)
                {
                    double mid = (low + high) / 2;
                    if (TotalTime(mid, p, s, reveal) > budgetMicroseconds)
                    {
                        low = mid;
                    }
                    else
                    {
                        high = mid;
                    }
                }

                return high;
            }

            output.WriteLine($"grind: p={p:F2}us s={s:F2}us reveal={reveal} blocks={blockCount}");
            foreach (double hours in new double[] { 1.0 / 3600, 1.0 / 60, 1, 24 })
            {
                double fraction = SolveFraction(hours * hourMicroseconds, p, s, reveal);

                output.WriteLine(
                    $"  budget={hours * 3600,7:F0}s → f={fraction:F4} ({fraction * 100:F1}%) "
                    + $"→ 内存下限 {fraction * parameters.MemoryBytes / (1024 * 1024):F0} MiB");
            }

            double oneHour = SolveFraction(hourMicroseconds, p, s, reveal);

            // 1 小时门槛必须超过 1 GiB：这是「攻击者省到 1 GB 以下就要付一小时」的硬化断言
            Assert.True(
                oneHour * parameters.MemoryBytes > 1024L * 1024 * 1024,
                $"1 小时门槛仅 {oneHour * parameters.MemoryBytes / (1024 * 1024):F0} MiB，未超过 1 GiB");

            Assert.True(sink >= 0);
        }
        finally
        {
            NativeMemory.Free(raw);
        }
    }

    private static int HeaderBytes(PowParameters parameters)
    {
        return parameters.ProofBytes - (parameters.EntryCount * parameters.EntryBytes);
    }

    private static byte[] RawProof()
    {
        return Convert.FromBase64String(MemoryHardPow.ComputeProof(Small, Id, Password));
    }

    private static bool VerifyTampered(PowParameters parameters, byte[] raw, int offset)
    {
        byte[] copy = (byte[])raw.Clone();
        copy[offset] ^= 0x80;
        return MemoryHardPow.Verify(parameters, Id, Password, Convert.ToBase64String(copy));
    }

    private static bool VerifyTampered(byte[] raw, int offset) => VerifyTampered(Small, raw, offset);
}
