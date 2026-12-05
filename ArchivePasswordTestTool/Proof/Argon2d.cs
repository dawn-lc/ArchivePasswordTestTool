using System.Buffers.Binary;
using System.Numerics;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// Argon2d（RFC 9106）的内存填充核心，用作 PoW 的内存硬原语。
    /// <para>
    /// 为什么从 Equihash 换到 Argon2d：Equihash 虽然验证便宜，但它的**求解内存没有可证明的下界**——实测同一道题能压到 39% 内存。RFC 9106 §7.2 则给出了 Argon2d 的量化结论：最优的时间–空间权衡攻击（ranking trade-off）只把「时间 × 面积」积压低 **1.33 倍**，也就是说「内存 × 时间」这个量基本守恒——这正是本项目要的性质（攻击者要么多花时间、要么多花内存）。
    /// </para>
    /// <para>
    /// 只实现 Argon2**d**（数据相关寻址）。Argon2i 的数据无关寻址虽然抗侧信道，但已知低存储攻击能显著压低时间-面积积（RFC 9106 §7.2 给出 1 GiB / 3 遍时降到 1/3），而本场景是挖正式提交量、不存在侧信道威胁，所以选 d 而不是 id。
    /// </para>
    /// <para>
    /// 这里只做「填充」，不产出 tag：PoW 的验证方式是把内存里的块按抽查位置揭示出来，而不是重算整个 tag（见 <see cref="MemoryHardPow"/>）。但 <see cref="Fill"/> 与 RFC 的参考实现逐字节一致，所以可以用 RFC 9106 §5.1 的官方测试向量验证。
    /// </para>
    /// <para>
    /// 平台要求：小端。块的字节表示按 RFC 就是「1024 字节 = 128 个 little-endian 64 位字」，直接把内存当 <c>ulong*</c> 用可以省掉每块 128 次的字节序转换；大端机器上这种视图不成立，所以在静态构造里直接拒绝。
    /// </para>
    /// </summary>
    internal static unsafe class Argon2d
    {
        /// <summary>每块 128 个 64 位字</summary>
        public const int QwordsPerBlock = 128;

        /// <summary>每块 1024 字节</summary>
        public const int BlockBytes = QwordsPerBlock * sizeof(ulong);

        /// <summary>每个 lane 分 4 个纵向切片，这是 Argon2 并行填充的调度单位</summary>
        public const int SyncPoints = 4;

        /// <summary>版本号 0x13 = 19，即 RFC 9106 描述的 1.3</summary>
        public const uint VersionNumber = 0x13;

        /// <summary>类型值：0 = Argon2d</summary>
        public const uint TypeArgon2d = 0;

        static Argon2d()
        {
            if (!BitConverter.IsLittleEndian)
            {
                throw new PlatformNotSupportedException("Argon2d 的块视图依赖小端字节序");
            }
        }

        /// <summary>
        /// 计算初始哈希 <c>H_0</c>（64 字节），它把全部参数与口令、盐、密钥、附加数据绑定在一起。
        /// </summary>
        public static byte[] ComputeInitialHash(
            ReadOnlySpan<byte> password,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> secret,
            ReadOnlySpan<byte> associatedData,
            uint laneCount,
            uint tagLength,
            uint memoryKiB,
            uint passes)
        {
            // H_0 = H^64( LE32(p) ‖ LE32(T) ‖ LE32(m) ‖ LE32(t) ‖ LE32(v) ‖ LE32(y) ‖
            //             LE32(|P|) ‖ P ‖ LE32(|S|) ‖ S ‖ LE32(|K|) ‖ K ‖ LE32(|X|) ‖ X )
            int size = 24 + 16 + password.Length + salt.Length + secret.Length + associatedData.Length;
            byte[] buffer = new byte[size];
            Span<byte> span = buffer;

            BinaryPrimitives.WriteUInt32LittleEndian(span, laneCount);
            BinaryPrimitives.WriteUInt32LittleEndian(span[4..], tagLength);
            BinaryPrimitives.WriteUInt32LittleEndian(span[8..], memoryKiB);
            BinaryPrimitives.WriteUInt32LittleEndian(span[12..], passes);
            BinaryPrimitives.WriteUInt32LittleEndian(span[16..], VersionNumber);
            BinaryPrimitives.WriteUInt32LittleEndian(span[20..], TypeArgon2d);

            int offset = 24;
            offset = WriteLengthPrefixed(span, offset, password);
            offset = WriteLengthPrefixed(span, offset, salt);
            offset = WriteLengthPrefixed(span, offset, secret);
            WriteLengthPrefixed(span, offset, associatedData);

            byte[] result = new byte[64];
            Blake2b.Hash(buffer, result);
            return result;
        }

        /// <summary>
        /// 变长哈希函数 <c>H'</c>（RFC 9106 §3.3）。这里只用于 1024 字节的块初始化与 32/64 字节的派生，但按通用公式实现。
        /// </summary>
        public static byte[] VariableHash(ReadOnlySpan<byte> input, int outputLength)
        {
            byte[] buffer = new byte[4 + input.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)outputLength);
            input.CopyTo(buffer.AsSpan(4));

            if (outputLength <= Blake2b.MaxDigestBytes)
            {
                byte[] shortResult = new byte[outputLength];
                Blake2b.Hash(buffer, shortResult);
                return shortResult;
            }

            // r = ceil(T/32) - 2；输出 W_1..W_r ‖ V_{r+1}
            int chunks = ((outputLength + 31) / 32) - 2;
            byte[] result = new byte[outputLength];

            byte[] current = new byte[64];
            Blake2b.Hash(buffer, current);

            for (int i = 1; i < chunks; i++)
            {
                current.AsSpan(0, 32).CopyTo(result.AsSpan((i - 1) * 32));
                byte[] next = new byte[64];
                Blake2b.Hash(current, next);
                current = next;
            }

            current.AsSpan(0, 32).CopyTo(result.AsSpan((chunks - 1) * 32));

            int tailLength = outputLength - (32 * chunks);
            byte[] tail = new byte[tailLength];
            Blake2b.Hash(current, tail);
            tail.CopyTo(result.AsSpan(32 * chunks));

            return result;
        }

        /// <summary>
        /// 计算某个 lane 的起始块 <c>B[lane][index]</c>（<paramref name="index"/> 只取 0 或 1）。
        /// <para>
        /// 这两个块是整条填充链的**锚点**：<c>MemoryHardPow</c> 的验证方会重算它们并与提交内容比对，从而把「提交的那块内存」绑死到这个 seed 上。少了这个锚，攻击者可以拿一份与 seed 无关的合法 Argon2 数组反复复用同一份证明。
        /// </para>
        /// </summary>
        public static void ComputeInitialBlock(ReadOnlySpan<byte> initialHash, uint index, uint lane, Span<ulong> destination)
        {
            byte[] input = new byte[initialHash.Length + 8];
            initialHash.CopyTo(input);
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(initialHash.Length), index);
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(initialHash.Length + 4), lane);

            byte[] bytes = VariableHash(input, BlockBytes);
            for (int i = 0; i < QwordsPerBlock; i++)
            {
                destination[i] = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(i * 8));
            }
        }

        /// <summary>
        /// 填满整块内存。<paramref name="memory"/> 的长度必须至少是 <paramref name="blockCount"/> × 1024 字节。
        /// </summary>
        public static void Fill(ulong* memory, ReadOnlySpan<byte> initialHash, uint laneCount, uint blockCount, uint passes)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(laneCount, 1u);
            ArgumentOutOfRangeException.ThrowIfLessThan(passes, 1u);

            uint laneLength = blockCount / laneCount;
            uint segmentLength = laneLength / SyncPoints;

            if (laneLength * laneCount != blockCount || segmentLength * SyncPoints != laneLength)
            {
                throw new ArgumentException("块数必须能被 laneCount × 4 整除", nameof(blockCount));
            }

            for (uint lane = 0; lane < laneCount; lane++)
            {
                long laneBase = (long)lane * laneLength * QwordsPerBlock;
                ComputeInitialBlock(initialHash, 0, lane, new Span<ulong>(memory + laneBase, QwordsPerBlock));
                ComputeInitialBlock(initialHash, 1, lane, new Span<ulong>(memory + laneBase + QwordsPerBlock, QwordsPerBlock));
            }

            for (uint pass = 0; pass < passes; pass++)
            {
                for (uint slice = 0; slice < SyncPoints; slice++)
                {
                    FillSlice(memory, pass, slice, laneCount, laneLength, segmentLength);
                }
            }
        }

        /// <summary>
        /// 填一个切片的所有 lane。
        /// <para>
        /// 同一切片内的 lane 之间**不互相引用**（RFC 9106 §3.4：切片是并行填充的调度单位），所以可以并发。这是多 lane 唯一能提性能的地方：单 lane 的填充严格串行，换成 4 lane 后同样的内存量耗时降到约 1/4（实测受内存带宽限制，达不到线性）。
        /// </para>
        /// <para>
        /// 用 <see cref="nint"/> 中转而不是在 lambda 里直接用指针：C# 的 lambda 不继承外层 <c>unsafe</c> 上下文，直接写指针会编译失败。
        /// </para>
        /// </summary>
        private static void FillSlice(ulong* memory, uint pass, uint slice, uint laneCount, uint laneLength, uint segmentLength)
        {
            if (laneCount == 1)
            {
                FillSegment(memory, pass, 0, slice, laneCount, laneLength, segmentLength);
                return;
            }

            nint baseAddress = (nint)memory;

            if (laneCount == 2)
            {
                // 2 lane 时不值得动线程池（开线程的开销会吃掉并行收益的可见部分）
                var second = Task.Run(() => FillSegmentAt(baseAddress, pass, 1, slice, laneCount, laneLength, segmentLength));
                FillSegment(memory, pass, 0, slice, laneCount, laneLength, segmentLength);
                second.GetAwaiter().GetResult();
                return;
            }

            Parallel.For(0, (int)laneCount, lane =>
                FillSegmentAt(baseAddress, pass, (uint)lane, slice, laneCount, laneLength, segmentLength));
        }

        /// <summary><see cref="FillSlice"/> 的委托入口：把指针还原后再进 <see cref="FillSegment"/></summary>
        private static unsafe void FillSegmentAt(nint memory, uint pass, uint lane, uint slice, uint laneCount, uint laneLength, uint segmentLength)
        {
            FillSegment((ulong*)memory, pass, lane, slice, laneCount, laneLength, segmentLength);
        }

        /// <summary>
        /// 收尾：<c>C = B[0][q−1] ⊕ … ⊕ B[p−1][q−1]</c>，再取 <c>H'^T(C)</c> 作为 tag。
        /// <para>
        /// <see cref="MemoryHardPow"/> 不走这条路（它验证的是抽查块，不是 tag），但 RFC 9106 §5.1 的测试向量只给 tag，所以必须有它才能证明填充实现与参考实现逐字节一致。
        /// </para>
        /// </summary>
        public static byte[] Finalize(ulong* memory, uint laneCount, uint blockCount, uint tagLength)
        {
            uint laneLength = blockCount / laneCount;

            Span<ulong> combined = stackalloc ulong[QwordsPerBlock];
            combined.Clear();

            for (uint lane = 0; lane < laneCount; lane++)
            {
                ulong* last = memory + ((((long)lane * laneLength) + laneLength - 1) * QwordsPerBlock);
                for (int i = 0; i < QwordsPerBlock; i++)
                {
                    combined[i] ^= last[i];
                }
            }

            byte[] bytes = new byte[BlockBytes];
            for (int i = 0; i < QwordsPerBlock; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(i * 8), combined[i]);
            }

            return VariableHash(bytes, (int)tagLength);
        }

        /// <summary>
        /// 压缩函数 <c>G(previous, reference)</c>：先 <c>R = X ⊕ Y</c>，再做 8 次行置换与 8 次列置换得 <c>Z</c>，输出 <c>Z ⊕ R</c>。
        /// </summary>
        public static void Compress(ReadOnlySpan<ulong> previous, ReadOnlySpan<ulong> reference, Span<ulong> destination)
        {
            Span<ulong> r = stackalloc ulong[QwordsPerBlock];
            Span<ulong> q = stackalloc ulong[QwordsPerBlock];
            Span<ulong> z = stackalloc ulong[QwordsPerBlock];

            for (int i = 0; i < QwordsPerBlock; i++)
            {
                r[i] = previous[i] ^ reference[i];
            }

            for (int row = 0; row < 8; row++)
            {
                Permute(r.Slice(row * 16, 16), q.Slice(row * 16, 16));
            }

            Span<ulong> columnIn = stackalloc ulong[16];
            Span<ulong> columnOut = stackalloc ulong[16];

            for (int column = 0; column < 8; column++)
            {
                for (int k = 0; k < 8; k++)
                {
                    columnIn[2 * k] = q[(2 * column) + (16 * k)];
                    columnIn[(2 * k) + 1] = q[(2 * column) + (16 * k) + 1];
                }

                Permute(columnIn, columnOut);

                for (int k = 0; k < 8; k++)
                {
                    z[(2 * column) + (16 * k)] = columnOut[2 * k];
                    z[(2 * column) + (16 * k) + 1] = columnOut[(2 * k) + 1];
                }
            }

            for (int i = 0; i < QwordsPerBlock; i++)
            {
                destination[i] = z[i] ^ r[i];
            }
        }

        /// <summary>
        /// 把 <c>J_1</c>（<paramref name="pseudoRandom"/>）映射成引用块在 lane 内的下标（RFC 9106 §3.4.2）。
        /// <para>
        /// 验证方必须用它重算 <c>ref(i)</c>，所以这里与 <see cref="FillSegment"/> 共用同一份实现——两边各写一份必然会在某个边界条件下静默错开。
        /// </para>
        /// </summary>
        public static uint ReferenceIndex(uint pass, uint slice, uint indexInSegment, bool sameLane, uint pseudoRandom, uint segmentLength, uint laneLength)
        {
            long referenceArea;
            if (pass == 0)
            {
                if (slice == 0)
                {
                    // 第一个切片里除了紧邻的前一块，其余全部可选
                    referenceArea = indexInSegment - 1L;
                }
                else if (sameLane)
                {
                    referenceArea = ((long)slice * segmentLength) + indexInSegment - 1;
                }
                else
                {
                    referenceArea = ((long)slice * segmentLength) + (indexInSegment == 0 ? -1 : 0);
                }
            }
            else if (sameLane)
            {
                referenceArea = laneLength - segmentLength + indexInSegment - 1;
            }
            else
            {
                referenceArea = laneLength - segmentLength + (indexInSegment == 0 ? -1 : 0);
            }

            ulong area = (ulong)referenceArea;

            // J_1 → |W| · (1 − J_1² / 2^64)，用整数近似避免浮点
            ulong relative = pseudoRandom;
            relative = (relative * relative) >> 32;
            relative = area - 1 - ((area * relative) >> 32);

            long startPosition = 0;
            if (pass != 0)
            {
                startPosition = slice == SyncPoints - 1 ? 0 : (long)(slice + 1) * segmentLength;
            }

            return (uint)(((ulong)startPosition + relative) % laneLength);
        }

        private static void FillSegment(ulong* memory, uint pass, uint lane, uint slice, uint laneCount, uint laneLength, uint segmentLength)
        {
            uint startingIndex = pass == 0 && slice == 0 ? 2u : 0u;
            long laneBase = (long)lane * laneLength;
            long offset = ((long)slice * segmentLength) + startingIndex;
            bool withXor = pass != 0;

            Span<ulong> previousBuffer = stackalloc ulong[QwordsPerBlock];
            Span<ulong> referenceBuffer = stackalloc ulong[QwordsPerBlock];
            Span<ulong> resultBuffer = stackalloc ulong[QwordsPerBlock];

            for (uint index = startingIndex; index < segmentLength; index++, offset++)
            {
                ulong* current = memory + ((laneBase + offset) * QwordsPerBlock);

                // 只有「lane 的第一块」没有前驱，取本 lane 的最后一块（Argon2 的环绕约定）。别的切片的第 0 块有前驱，就是上一块的末尾
                bool isLaneStart = slice == 0 && index == 0;
                ulong* previous = isLaneStart
                    ? memory + ((laneBase + laneLength - 1) * QwordsPerBlock)
                    : current - QwordsPerBlock;

                Span<ulong> previousSpan = new(previous, QwordsPerBlock);

                uint pseudoRandom = (uint)previousSpan[0];
                uint referenceLane = pass == 0 && slice == 0 ? lane : (uint)((previousSpan[0] >> 32) % laneCount);
                bool sameLane = referenceLane == lane;
                uint referenceIndex = ReferenceIndex(pass, slice, index, sameLane, pseudoRandom, segmentLength, laneLength);

                ulong* reference = memory + ((((long)referenceLane * laneLength) + referenceIndex) * QwordsPerBlock);
                Span<ulong> referenceSpan = new(reference, QwordsPerBlock);

                Span<ulong> currentSpan = new(current, QwordsPerBlock);

                if (withXor)
                {
                    previousSpan.CopyTo(previousBuffer);
                    referenceSpan.CopyTo(referenceBuffer);
                    Compress(previousBuffer, referenceBuffer, resultBuffer);

                    for (int i = 0; i < QwordsPerBlock; i++)
                    {
                        currentSpan[i] ^= resultBuffer[i];
                    }
                }
                else
                {
                    Compress(previousSpan, referenceSpan, currentSpan);
                }
            }
        }

        /// <summary>对 16 个字的寄存器组做一趟 BLAKE2b 轮函数（带乘法变体 GB）</summary>
        private static void Permute(ReadOnlySpan<ulong> input, Span<ulong> destination)
        {
            input.CopyTo(destination);

            Mix(destination, 0, 4, 8, 12);
            Mix(destination, 1, 5, 9, 13);
            Mix(destination, 2, 6, 10, 14);
            Mix(destination, 3, 7, 11, 15);
            Mix(destination, 0, 5, 10, 15);
            Mix(destination, 1, 6, 11, 12);
            Mix(destination, 2, 7, 8, 13);
            Mix(destination, 3, 4, 9, 14);
        }

        /// <summary>Argon2 的 <c>GB</c>：BLAKE2b 的 G 加上「低位字乘 2」的混合项</summary>
        private static void Mix(Span<ulong> v, int a, int b, int c, int d)
        {
            v[a] = v[a] + v[b] + (2 * (ulong)(uint)v[a] * (ulong)(uint)v[b]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d] + (2 * (ulong)(uint)v[c] * (ulong)(uint)v[d]);
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);

            v[a] = v[a] + v[b] + (2 * (ulong)(uint)v[a] * (ulong)(uint)v[b]);
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d] + (2 * (ulong)(uint)v[c] * (ulong)(uint)v[d]);
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
        }

        private static int WriteLengthPrefixed(Span<byte> destination, int offset, ReadOnlySpan<byte> data)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(destination[offset..], (uint)data.Length);
            data.CopyTo(destination[(offset + 4)..]);
            return offset + 4 + data.Length;
        }
    }
}
