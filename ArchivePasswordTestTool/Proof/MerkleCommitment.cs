using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// 对整块 Argon2 内存做 Merkle 承诺（<c>docs/ONLINE-SHARE-PROOF.md</c> §8.5）。
    /// <para>
    /// 它的唯一职责是：让验证方在**不重建内存**的前提下，确认「被揭示的若干块确实属于同一块数组」。没有这层承诺，验证方只能看到几组自洽的 <c>G(前驱, 引用) = 自身</c> 三元组，而自洽的三元组任何人都能凭空造出来（随便挑两个块值、把它们压缩一下，必然得到某个第三块）——那就一点工作量都证明不了。
    /// </para>
    /// <para>
    /// 叶子绑定下标（<c>0x00 ‖ LE64(index) ‖ block</c>）而不是用「有序树」的额外规则：Argon2 的块值本身有 1024 字节，绑定下标的代价可以忽略，而漏掉绑定会让不同位置的相同块互换路径（第二原像）。
    /// </para>
    /// <para>
    /// 节点用 16 字节摘要（BLAKE2b-128）而不是 32 字节：树要占 <c>2q−1</c> 个节点，<c>q = 2^22</c> 时 16 字节是 128 MiB、32 字节是 256 MiB。128 位强度对「伪造一份抽查证明」已经够用（暴力搜索 2<sup>128</sup>），换来的内存减半更值。
    /// </para>
    /// </summary>
    internal sealed class MerkleCommitment
    {
        /// <summary>节点摘要长度</summary>
        public const int NodeBytes = 16;

        /// <summary>叶子域分隔字节</summary>
        private const byte LeafDomain = 0x00;

        /// <summary>内部节点域分隔字节</summary>
        private const byte NodeDomain = 0x01;

        private readonly byte[][] _levels;

        private MerkleCommitment(byte[][] levels, int depth, int leafCount)
        {
            _levels = levels;
            Depth = depth;
            LeafCount = leafCount;
        }

        /// <summary>树高（叶子到根的层数）</summary>
        public int Depth { get; }

        /// <summary>叶子数，必须是 2 的幂</summary>
        public int LeafCount { get; }

        /// <summary>根摘要</summary>
        public ReadOnlySpan<byte> Root => _levels[Depth].AsSpan(0, NodeBytes);

        /// <summary>
        /// 建树。<paramref name="memory"/> 是完整的内存视图（<c>blockCount × 128</c> 个 64 位字）。
        /// <para>
        /// 参数用 <see cref="nint"/> 而不是 <c>ulong*</c>：叶子层与每个内部层都要并行构建，而 C# 的 lambda 不继承外层 <c>unsafe</c> 上下文。传 <see cref="nint"/> 后，指针只在被调用的 private 方法里出现。
        /// </para>
        /// <para>
        /// 建树必须是并行的：4M 个叶子各要哈希 1033 字节，单线程实测约 11 s，比 Argon2 填充本身（4 lane 约 3 s）还贵得多。并行后叶子层与各内部层都能摊到多核。
        /// </para>
        /// </summary>
        public static MerkleCommitment Build(nint memory, int blockCount)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(blockCount, 2);

            if (!BitOperations.IsPow2((uint)blockCount))
            {
                throw new ArgumentException("叶子数必须是 2 的幂", nameof(blockCount));
            }

            int depth = BitOperations.Log2((uint)blockCount);
            byte[][] levels = new byte[depth + 1][];

            levels[0] = GC.AllocateUninitializedArray<byte>(blockCount * NodeBytes);
            BuildLeaves(memory, blockCount, levels[0]);

            int count = blockCount;
            for (int level = 1; level <= depth; level++)
            {
                count >>= 1;
                levels[level] = GC.AllocateUninitializedArray<byte>(count * NodeBytes);
                BuildNodes(levels[level - 1], levels[level], count);
            }

            return new MerkleCommitment(levels, depth, blockCount);
        }

        /// <summary>叶子层与内部层并行的最小批量：小于这个规模时线程调度开销盖过收益</summary>
        private const int ParallelThreshold = 1024;

        private static void BuildLeaves(nint memory, int blockCount, byte[] leaves)
        {
            if (blockCount < ParallelThreshold)
            {
                ComputeLeafRange(memory, 0, blockCount, leaves);
                return;
            }

            // 按 64K 叶子切块：块太大不利于负载均衡，太小则调度开销上升
            const int chunkSize = 64 * 1024;

            Parallel.For(0, (blockCount + chunkSize - 1) / chunkSize, chunkIndex =>
            {
                int start = chunkIndex * chunkSize;
                int end = Math.Min(start + chunkSize, blockCount);
                ComputeLeafRange(memory, start, end, leaves);
            });
        }

        private static unsafe void ComputeLeafRange(nint memory, int start, int end, byte[] leaves)
        {
            ulong* blocks = (ulong*)memory;

            // 前缀只有下标在变，构造一次后每轮只改那 8 个字节
            Span<byte> prefix = stackalloc byte[9];
            prefix[0] = LeafDomain;

            for (int i = start; i < end; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(prefix[1..], (ulong)i);

                ReadOnlySpan<ulong> block = new(blocks + ((long)i * Argon2d.QwordsPerBlock), Argon2d.QwordsPerBlock);
                Blake2b.Hash(prefix, MemoryMarshal.AsBytes(block), leaves.AsSpan(i * NodeBytes, NodeBytes));
            }
        }

        private static void BuildNodes(byte[] children, byte[] parents, int count)
        {
            if (count < ParallelThreshold)
            {
                ComputeNodeRange(children, parents, 0, count);
                return;
            }

            const int chunkSize = 64 * 1024;

            Parallel.For(0, (count + chunkSize - 1) / chunkSize, chunkIndex =>
            {
                int start = chunkIndex * chunkSize;
                int end = Math.Min(start + chunkSize, count);
                ComputeNodeRange(children, parents, start, end);
            });
        }

        private static void ComputeNodeRange(byte[] children, byte[] parents, int start, int end)
        {
            ReadOnlySpan<byte> child = children;
            Span<byte> parent = parents;

            for (int i = start; i < end; i++)
            {
                ComputeNodeHash(
                    child.Slice(2 * i * NodeBytes, NodeBytes),
                    child.Slice(((2 * i) + 1) * NodeBytes, NodeBytes),
                    parent.Slice(i * NodeBytes, NodeBytes));
            }
        }

        /// <summary>把第 <paramref name="index"/> 个叶子的认证路径写进 <paramref name="destination"/>（<see cref="Depth"/> × 16 字节）</summary>
        public void WritePath(int index, Span<byte> destination)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, LeafCount);
            ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, Depth * NodeBytes);

            for (int level = 0; level < Depth; level++)
            {
                int sibling = (index >> level) ^ 1;
                _levels[level].AsSpan(sibling * NodeBytes, NodeBytes).CopyTo(destination[(level * NodeBytes)..]);
            }
        }

        /// <summary>叶子摘要：<c>BLAKE2b-128(0x00 ‖ LE64(index) ‖ block)</c></summary>
        public static void ComputeLeafHash(ulong index, ReadOnlySpan<byte> block, Span<byte> destination)
        {
            Span<byte> prefix = stackalloc byte[9];
            prefix[0] = LeafDomain;
            BinaryPrimitives.WriteUInt64LittleEndian(prefix[1..], index);

            Blake2b.Hash(prefix, block, destination);
        }

        /// <summary>内部节点摘要：<c>BLAKE2b-128(0x01 ‖ left ‖ right)</c></summary>
        public static void ComputeNodeHash(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
        {
            Span<byte> prefix = stackalloc byte[1];
            prefix[0] = NodeDomain;

            Blake2b.Hash(prefix, left, right, destination);
        }

        /// <summary>
        /// 校验一条路径。验证方只做 <c>Depth</c> 次 16 字节摘要，与内存规模无关。
        /// </summary>
        public static bool VerifyPath(ReadOnlySpan<byte> leafHash, int index, ReadOnlySpan<byte> path, ReadOnlySpan<byte> root, int depth)
        {
            if (leafHash.Length != NodeBytes || root.Length != NodeBytes || path.Length < depth * NodeBytes)
            {
                return false;
            }

            Span<byte> current = stackalloc byte[NodeBytes];
            Span<byte> next = stackalloc byte[NodeBytes];
            leafHash.CopyTo(current);

            for (int level = 0; level < depth; level++)
            {
                ReadOnlySpan<byte> sibling = path.Slice(level * NodeBytes, NodeBytes);

                if (((index >> level) & 1) == 0)
                {
                    ComputeNodeHash(current, sibling, next);
                }
                else
                {
                    ComputeNodeHash(sibling, current, next);
                }

                next.CopyTo(current);
            }

            return current.SequenceEqual(root);
        }
    }
}
