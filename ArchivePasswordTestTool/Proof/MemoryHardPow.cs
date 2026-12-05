using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Text;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 工作量证明的参数集。抽出来是为了让测试能用「块数 1024」这种小参数跑通全部逻辑（篡改、边界、锚点），而生产用的是 4 GiB。
    /// </summary>
    internal readonly struct PowParameters
    {
        public PowParameters(int blockCount, int revealCount, uint passes, uint laneCount = 1)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(blockCount, 8);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(revealCount);
            ArgumentOutOfRangeException.ThrowIfLessThan(passes, 1u);

            if (!BitOperations.IsPow2((uint)blockCount))
            {
                throw new ArgumentException("块数必须是 2 的幂（Merkle 树要求满二叉树）", nameof(blockCount));
            }

            if (blockCount % (laneCount * Argon2d.SyncPoints) != 0)
            {
                throw new ArgumentException("块数必须能被 laneCount × 4 整除", nameof(blockCount));
            }

            BlockCount = blockCount;
            RevealCount = revealCount;
            Passes = passes;
            LaneCount = laneCount;
            MerkleDepth = BitOperations.Log2((uint)blockCount);
        }

        /// <summary>
        /// 生产参数：2<sup>22</sup> 块 × 1 KiB = <b>4 GiB</b>，4 lane 并行填充，抽查 64 处（192 个非锚块），1 遍。
        /// <para>
        /// 三个数字都是按实测定的，目标函数是「攻击成本最大」，约束是「诚实用户 30 秒内」。
        /// </para>
        /// <list type="bullet">
        /// <item><b>块数 2<sup>22</sup> + 4 lane</b>：这是关键一步。单 lane 时填充严格串行，2 GiB 就要 13 s，再往上涨就撞 30 s；换成 4 lane 后同一切片的 lane 之间互不引用（RFC 9106 §3.4），可以并行，于是 4 GiB 的墙钟与 2 GiB 单 lane 相近。攻击门槛随**内存**线性增长，所以这一步是把门槛从 1.5 GiB 抬到约 3 GiB 的唯一手段——抽查次数只是渐近逼近 100%，永远到不了。</item>
        /// <item><b>抽查 64 处</b>：边际收益在这里开始衰减（48→64 门槛 +10%，64→96 只有 +10%，96→128 只有 +5%），而证明体积线性增长。64 处的证明是 269 KiB，仍不足 `header` 上限的 1/4。</item>
        /// <item><b>lane 数取 4</b>：等于常见的内存通道/核心数量级，再多受内存带宽限制拿不到线性收益，反而放大线程调度开销。同时 4 lane 意味着 4 个独立锚点（8 个块），锚点开销可忽略。</item>
        /// <item><b>不能取 1.5×2<sup>22</sup> 这类非 2 的幂</b>：Merkle 满二叉树要求叶子数是 2 的幂，否则路径长度不固定，验证代码要处理两种分支——为一个 25% 的增益引入这类分支不值得。</item>
        /// </list>
        /// </summary>
        public static PowParameters Production { get; } = new(1 << 22, 64, 1, laneCount: 4);

        public int BlockCount { get; }

        public int RevealCount { get; }

        public uint Passes { get; }

        public uint LaneCount { get; }

        public int MerkleDepth { get; }

        /// <summary>锚点数：每个 lane 的 A[0] 与 A[1]</summary>
        public int AnchorCount => 2 * (int)LaneCount;

        /// <summary>每 lane 两个锚点 + 每处抽查 3 块</summary>
        public int EntryCount => AnchorCount + (3 * RevealCount);

        /// <summary>单项字节数：1024 字节块 + 树高 × 16 字节路径</summary>
        public int EntryBytes => Argon2d.BlockBytes + (MerkleDepth * MerkleCommitment.NodeBytes);

        /// <summary>证明的二进制长度</summary>
        public int ProofBytes => 1 + MerkleCommitment.NodeBytes + (EntryCount * EntryBytes);

        public uint LaneLength => (uint)BlockCount / LaneCount;

        public uint SegmentLength => LaneLength / Argon2d.SyncPoints;

        /// <summary>填充内存本身</summary>
        public long MemoryBytes => (long)BlockCount * Argon2d.BlockBytes;

        /// <summary>峰值工作集：内存 + Merkle 树（<c>2q−1</c> 个 16 字节节点）</summary>
        public long WorkingSetBytes => MemoryBytes + (((2L * BlockCount) - 1) * MerkleCommitment.NodeBytes);
    }

    /// <summary>
    /// 提交时的工作量证明（<c>docs/ONLINE-SHARE-PROOF.md</c> §8.5）：**Argon2d 内存填充 + Merkle 承诺 + 伪随机抽查**，属于 Merkle Tree Proof 家族在 RFC 9106 上的落地。
    /// <para>
    /// 为什么换掉 Equihash：Equihash 的求解内存**没有可证明的下界**——实测同一道题能压到 39%，时间只涨 1.6 倍，「内存 × 时间」反而降了 37%，等于省内存还省了总成本。Argon2d 有量化结论（RFC 9106 §7.2）：最优的时间–空间权衡攻击只把「时间 × 面积」积压低 1.33 倍，即累计内存基本守恒。省内存必须补时间，这才是需求要的形状。
    /// </para>
    /// <para>
    /// 流程：
    /// </para>
    /// <list type="number">
    /// <item>把 <c>seed = "aptt-pow\0" ‖ id ‖ password</c> 灌进 Argon2d，填出 <see cref="PowParameters.BlockCount"/> 块（每块 1 KiB）。</item>
    /// <item>对整块内存建 Merkle 树（叶子绑定下标、节点 16 字节），得到根。</item>
    /// <item><c>y₀ = BLAKE2b-256(域 ‖ 根)</c>，由 <c>y</c> 依次导出 <see cref="PowParameters.RevealCount"/> 个抽查下标，揭示 <c>block[i]</c>、前驱、引用块，各带一条 Merkle 路径。</item>
    /// <item><c>y_j = BLAKE2b-256(y_{j−1} ‖ block[i_j])</c>：下标依赖数组自身，提交者无法预选。</item>
    /// </list>
    /// <para>
    /// 三处设计缺一不可，都是踩过推导才定下来的：
    /// </para>
    /// <list type="bullet">
    /// <item><b>每处揭示前驱与引用块</b>：<c>block[i] = G(block[i−1], block[ref(i)])</c> 是 Argon2 唯一的自洽关系。只揭示 <c>block[i]</c> 的话，验证方无法区分「算出来的」与「凭空写的」——随便挑两个块值压缩一下必然得到某个第三块。</item>
    /// <item><b>额外揭示并校验 block[0] 与 block[1]</b>：这两个块由 <c>H'(H₀‖…)</c> 直接给出、不依赖前驱，是把整块内存钉死在 seed 上的锚。少了锚，验证方看到的只是一组自洽三元组，与 seed 无关——攻击者算一次任意数组就能把同一份证明提交给所有归档。注意 <c>block[1]</c> 必须单独校验：它也是 <c>H'</c> 直出，而 <c>block[2]</c> 的前驱正是它，<c>block[0]</c> 单独钉不住任何东西（pass 0 里它根本不参与链）。</item>
    /// <item><b>抽查次数决定防线斜率。</b> Merkle 根由提交者自选，所以「只算前 <c>k</c> 块、其余填垃圾」的攻击者可以微调垃圾块改变根、再重放 <c>y</c> 链，直到全部抽查下标都落在前 <c>k</c> 块内。成功率是 <c>f^RevealCount</c>（<b>不是</b> <c>f^(3·RevealCount)</c>——<c>ref(i) &lt; i</c> 与 <c>i − 1 &lt; i</c> 都自动成立，所以只有 <c>i</c> 本身需要在前缀内），定量结果见 §8.6。</item>
    /// </list>
    /// </summary>
    internal static unsafe class MemoryHardPow
    {
        /// <summary>Argon2 的盐：固定域常量。<c>salt</c> 必须非空且稳定，否则两侧 H₀ 不同</summary>
        private static readonly byte[] Salt = Encoding.ASCII.GetBytes("aptt-mhp-salt-v1");

        /// <summary>协议版本，写进证明的第一个字节</summary>
        private const byte Version = 1;

        /// <summary>H₀ 里声明的 tag 长度。本方案不产出 tag，但参数必须固定，否则两侧 H₀ 不同</summary>
        private const uint TagLength = 32;

        /// <summary>生产参数</summary>
        public static PowParameters Production => PowParameters.Production;

        /// <summary>求一份证明（base64 文本）</summary>
        /// <exception cref="InvalidOperationException">内存分配失败。</exception>
        public static string ComputeProof(string id, string password)
        {
            return ComputeProof(Production, id, password);
        }

        /// <summary>按指定参数求证明</summary>
        public static string ComputeProof(PowParameters parameters, string id, string password)
        {
            byte[] initialHash = ComputeInitialHash(parameters, id, password);
            ulong* memory = null;

            try
            {
                try
                {
                    memory = (ulong*)NativeMemory.Alloc((nuint)parameters.MemoryBytes);
                }
                catch (OutOfMemoryException ex)
                {
                    throw new InvalidOperationException($"工作量证明需要约 {parameters.WorkingSetBytes / (1024 * 1024)} MiB 可用内存", ex);
                }
                Argon2d.Fill(memory, initialHash, parameters.LaneCount, (uint)parameters.BlockCount, parameters.Passes);

                MerkleCommitment tree = MerkleCommitment.Build((nint)memory, parameters.BlockCount);

                ReadOnlySpan<ulong> view = new(memory, parameters.BlockCount * Argon2d.QwordsPerBlock);
                return Encode(parameters, tree, view);
            }
            finally
            {
                if (memory != null)
                {
                    NativeMemory.Free(memory);
                }
            }
        }

        /// <summary>校验一份证明。**常数内存**（几 KiB）+ <see cref="PowParameters.EntryCount"/> 次块压缩 + 若干次 16/32 字节摘要，与提交者的 4 GiB × 约 5 s 完全不对称</summary>
        public static bool Verify(string id, string password, string proof)
        {
            return Verify(Production, id, password, proof);
        }

        /// <summary>按指定参数校验</summary>
        public static bool Verify(PowParameters parameters, string id, string password, string proof)
        {
            if (!TryParseProof(parameters, proof, out byte[] root, out byte[] entries))
            {
                return false;
            }

            byte[] initialHash = ComputeInitialHash(parameters, id, password);
            ReadOnlySpan<byte> rootSpan = root;

            // 锚点：每个 lane 的 A[0] 与 A[1] 都必须等于 H'(H₀‖0‖lane) / H'(H₀‖1‖lane)
            Span<ulong> anchor = stackalloc ulong[Argon2d.QwordsPerBlock];
            for (uint lane = 0; lane < parameters.LaneCount; lane++)
            {
                int laneBase = (int)(lane * parameters.LaneLength);

                for (uint offset = 0; offset < 2; offset++)
                {
                    Argon2d.ComputeInitialBlock(initialHash, offset, lane, anchor);

                    int slot = AnchorSlot(lane, offset);

                    if (!CheckEntry(parameters, entries, slot, laneBase + (int)offset, rootSpan)
                        || !MemoryMarshal.AsBytes(anchor).SequenceEqual(EntryBlock(parameters, entries, slot)))
                    {
                        return false;
                    }
                }
            }

            byte[] chain = new byte[32];
            Blake2b.Hash(PowSeed.Domain, rootSpan, chain);

            Span<ulong> computed = stackalloc ulong[Argon2d.QwordsPerBlock];

            for (int j = 0; j < parameters.RevealCount; j++)
            {
                (int index, int laneIndex, uint lane) = DeriveIndex(parameters, chain);
                int slot = parameters.AnchorCount + (3 * j);

                if (!CheckEntry(parameters, entries, slot, index, rootSpan)
                    || !CheckEntry(parameters, entries, slot + 1, index - 1, rootSpan))
                {
                    return false;
                }

                ReadOnlySpan<ulong> previous = MemoryMarshal.Cast<byte, ulong>(EntryBlock(parameters, entries, slot + 1));
                (uint referenceLane, int referenceIndex) = ComputeReferenceIndex(parameters, previous, laneIndex, lane);

                // 引用块必须严格早于自身（lane 内下标比较）：这是 Argon2 填充的方向性，反过来就不成立
                if (referenceIndex >= laneIndex)
                {
                    return false;
                }

                int reference = (int)((referenceLane * parameters.LaneLength) + (uint)referenceIndex);

                if (!CheckEntry(parameters, entries, slot + 2, reference, rootSpan))
                {
                    return false;
                }

                ReadOnlySpan<ulong> referenceBlock = MemoryMarshal.Cast<byte, ulong>(EntryBlock(parameters, entries, slot + 2));
                ReadOnlySpan<ulong> self = MemoryMarshal.Cast<byte, ulong>(EntryBlock(parameters, entries, slot));

                Argon2d.Compress(previous, referenceBlock, computed);

                if (!computed.SequenceEqual(self))
                {
                    return false;
                }

                chain = NextChain(chain, EntryBlock(parameters, entries, slot));
            }

            return true;
        }

        /// <summary>解析证明串。只接受长度精确匹配、版本号正确的内容</summary>
        public static bool TryParseProof(PowParameters parameters, string proof, out byte[] root, out byte[] entries)
        {
            root = [];
            entries = [];

            if (string.IsNullOrEmpty(proof) || proof.Length > 4 * ((parameters.ProofBytes + 2) / 3))
            {
                return false;
            }

            byte[] decoded;
            try
            {
                decoded = Convert.FromBase64String(proof);
            }
            catch (FormatException)
            {
                return false;
            }

            if (decoded.Length != parameters.ProofBytes || decoded[0] != Version)
            {
                return false;
            }

            root = decoded[1..(1 + MerkleCommitment.NodeBytes)];
            entries = decoded[(1 + MerkleCommitment.NodeBytes)..];
            return true;
        }

        private static string Encode(PowParameters parameters, MerkleCommitment tree, ReadOnlySpan<ulong> memory)
        {
            byte[] payload = new byte[parameters.ProofBytes];
            Span<byte> span = payload;

            span[0] = Version;
            tree.Root.CopyTo(span[1..]);

            Span<byte> entries = span[(1 + MerkleCommitment.NodeBytes)..];

            // 每个 lane 各揭示 A[0] 与 A[1]。只钉 0 号 lane 是不够的：
            // 抽查下标在 lane 间均匀分布，所以 1..p−1 号 lane 的内容同样会被抽查到，
            // 而它们的锚点也是 H' 直出、攻击者无法伪造——少了这些锚，那些 lane 可以被整体填成垃圾。
            for (uint lane = 0; lane < parameters.LaneCount; lane++)
            {
                int laneBase = (int)(lane * parameters.LaneLength);
                WriteEntry(parameters, entries, AnchorSlot(lane, 0), laneBase, memory, tree);
                WriteEntry(parameters, entries, AnchorSlot(lane, 1), laneBase + 1, memory, tree);
            }

            byte[] chain = new byte[32];
            Blake2b.Hash(PowSeed.Domain, tree.Root, chain);

            for (int j = 0; j < parameters.RevealCount; j++)
            {
                int slot = parameters.AnchorCount + (3 * j);
                (int index, int laneIndex, uint lane) = DeriveIndex(parameters, chain);

                // laneIndex 恒 >= 2，所以前驱必然是同 lane 的前一块（不会退化成「lane 的末块」那种环绕情况）
                int previous = index - 1;

                ReadOnlySpan<ulong> previousBlock = memory.Slice(previous * Argon2d.QwordsPerBlock, Argon2d.QwordsPerBlock);
                (uint referenceLane, int referenceIndex) = ComputeReferenceIndex(parameters, previousBlock, laneIndex, lane);
                int reference = (int)((referenceLane * parameters.LaneLength) + (uint)referenceIndex);

                WriteEntry(parameters, entries, slot, index, memory, tree);
                WriteEntry(parameters, entries, slot + 1, previous, memory, tree);
                WriteEntry(parameters, entries, slot + 2, reference, memory, tree);

                chain = NextChain(chain, MemoryMarshal.AsBytes(memory.Slice(index * Argon2d.QwordsPerBlock, Argon2d.QwordsPerBlock)));
            }

            return Convert.ToBase64String(payload);
        }

        private static int AnchorSlot(uint lane, uint index) => (int)((lane * 2) + index);

        private static void WriteEntry(PowParameters parameters, Span<byte> entries, int slot, int index, ReadOnlySpan<ulong> memory, MerkleCommitment tree)
        {
            Span<byte> destination = entries.Slice(slot * parameters.EntryBytes, parameters.EntryBytes);
            ReadOnlySpan<ulong> block = memory.Slice(index * Argon2d.QwordsPerBlock, Argon2d.QwordsPerBlock);

            MemoryMarshal.AsBytes(block).CopyTo(destination);
            tree.WritePath(index, destination[Argon2d.BlockBytes..]);
        }

        /// <summary>
        /// 由链值取抽查位置：先选 lane，再选 lane 内下标。
        /// <para>
        /// 用链上**两个**独立的 32 位值分别选 lane 与 lane 内下标，而不是拿一个值做除法拆开——后者在 lane 数与取值范围不互素时会有可察觉的偏斜。
        /// </para>
        /// <para>
        /// lane 内下标从 <b>2</b> 开始，天然避开该 lane 的 A[0]、A[1] 两个锚点，于是验证方可以无条件假设 <c>前驱 = 本块 − 1</c>。
        /// </para>
        /// </summary>
        private static (int Index, int LaneIndex, uint Lane) DeriveIndex(PowParameters parameters, ReadOnlySpan<byte> chain)
        {
            uint laneSelector = BinaryPrimitives.ReadUInt32LittleEndian(chain);
            uint indexSelector = BinaryPrimitives.ReadUInt32LittleEndian(chain[4..]);

            uint lane = laneSelector % parameters.LaneCount;
            int laneIndex = 2 + (int)(indexSelector % (parameters.LaneLength - 2));
            int index = (int)((lane * parameters.LaneLength) + (uint)laneIndex);

            return (index, laneIndex, lane);
        }

        private static byte[] NextChain(byte[] chain, ReadOnlySpan<byte> block)
        {
            byte[] next = new byte[32];
            Blake2b.Hash(chain, block, next);
            return next;
        }

        /// <summary>
        /// 重算引用块的位置（lane + lane 内下标），与 <see cref="Argon2d"/> 的填充路径必须完全同源。
        /// </summary>
        private static (uint Lane, int Index) ComputeReferenceIndex(PowParameters parameters, ReadOnlySpan<ulong> previousBlock, int laneIndex, uint lane)
        {
            uint slice = (uint)laneIndex / parameters.SegmentLength;

            // Argon2d 的 J₂（前驱块首字的高 32 位）选引用 lane；第一个切片强制本 lane（那时别的 lane 一个块都还没算）
            uint referenceLane = slice == 0 ? lane : (uint)((previousBlock[0] >> 32) % parameters.LaneCount);

            uint referenceIndex = Argon2d.ReferenceIndex(
                pass: 0,
                slice: slice,
                indexInSegment: (uint)laneIndex % parameters.SegmentLength,
                sameLane: referenceLane == lane,
                pseudoRandom: (uint)previousBlock[0],
                parameters.SegmentLength,
                parameters.LaneLength);

            return (referenceLane, (int)referenceIndex);
        }

        private static byte[] ComputeInitialHash(PowParameters parameters, string id, string password)
        {
            byte[] seed = PowSeed.Build(id, password, out _);

            return Argon2d.ComputeInitialHash(
                seed,
                Salt,
                ReadOnlySpan<byte>.Empty,
                ReadOnlySpan<byte>.Empty,
                parameters.LaneCount,
                TagLength,
                (uint)parameters.BlockCount,
                parameters.Passes);
        }

        private static ReadOnlySpan<byte> EntryBlock(PowParameters parameters, ReadOnlySpan<byte> entries, int slot)
        {
            return entries.Slice(slot * parameters.EntryBytes, Argon2d.BlockBytes);
        }

        private static bool CheckEntry(PowParameters parameters, ReadOnlySpan<byte> entries, int slot, int index, ReadOnlySpan<byte> root)
        {
            if (index < 0 || index >= parameters.BlockCount)
            {
                return false;
            }

            ReadOnlySpan<byte> entry = entries.Slice(slot * parameters.EntryBytes, parameters.EntryBytes);
            Span<byte> leaf = stackalloc byte[MerkleCommitment.NodeBytes];

            MerkleCommitment.ComputeLeafHash((ulong)index, entry[..Argon2d.BlockBytes], leaf);

            return MerkleCommitment.VerifyPath(leaf, index, entry[Argon2d.BlockBytes..], root, parameters.MerkleDepth);
        }
    }
}
