using System.Buffers.Binary;
using System.Numerics;

namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// BLAKE2b（RFC 7693）的流式实现，支持 1～64 字节的任意摘要长度。
    /// <para>
    /// 为什么自己写而不引 NuGet：本项目只有 Spectre.Console 一个依赖，PoW 属于安全关键路径，多一个包就多一份供应链面。实现规格由 RFC 7693 完全确定，且 RFC 9106 的 Argon2d 测试向量同时验证了 BLAKE2b 与 Argon2 两层——不需要再单独引一个库做交叉验证。
    /// </para>
    /// <para>
    /// 只需要「不设密钥、单次调用」这一种用法，所以没做 keyed 模式、也没做 fanout &gt; 1 的树模式：参数块固定为 <c>fanout = depth = 1</c>、<c>key_length = 0</c>。
    /// </para>
    /// </summary>
    internal static class Blake2b
    {
        /// <summary>压缩函数的输入块长度</summary>
        public const int BlockBytes = 128;

        /// <summary>摘要长度上限</summary>
        public const int MaxDigestBytes = 64;

        /// <summary>BLAKE2b 的 8 个初始状态字（取 SHA-512 的 IV）</summary>
        private static readonly ulong[] InitializationVector =
        [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ];

        /// <summary>12 轮的置换表，每轮 16 个字节</summary>
        private static readonly byte[] Sigma =
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
            11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
            7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
            9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
            2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
            12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
            13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
            6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
            10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        ];

        /// <summary>单段输入的单次哈希；<paramref name="destination"/> 的长度即摘要长度</summary>
        public static void Hash(ReadOnlySpan<byte> data, Span<byte> destination)
        {
            Span<ulong> state = stackalloc ulong[8];
            Span<byte> block = stackalloc byte[BlockBytes];

            var core = new Core(state, block, destination.Length);
            core.Update(data);
            core.Final(destination);
        }

        /// <summary>把两段输入拼起来再哈希，避免调用方自己拼缓冲区</summary>
        public static void Hash(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, Span<byte> destination)
        {
            Span<ulong> state = stackalloc ulong[8];
            Span<byte> block = stackalloc byte[BlockBytes];

            var core = new Core(state, block, destination.Length);
            core.Update(first);
            core.Update(second);
            core.Final(destination);
        }

        /// <summary>把三段输入拼起来再哈希</summary>
        public static void Hash(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third, Span<byte> destination)
        {
            Span<ulong> state = stackalloc ulong[8];
            Span<byte> block = stackalloc byte[BlockBytes];

            var core = new Core(state, block, destination.Length);
            core.Update(first);
            core.Update(second);
            core.Update(third);
            core.Final(destination);
        }

        /// <summary>
        /// 流式状态机。缓冲区由调用方提供（栈上），所以热路径零分配。
        /// </summary>
        private ref struct Core
        {
            private readonly Span<ulong> state;
            private readonly Span<byte> block;
            private readonly int digestLength;
            private int filled;
            private ulong counter;

            public Core(Span<ulong> state, Span<byte> block, int digestLength)
            {
                ArgumentOutOfRangeException.ThrowIfLessThan(digestLength, 1);
                ArgumentOutOfRangeException.ThrowIfGreaterThan(digestLength, MaxDigestBytes);

                this.state = state;
                this.block = block;
                this.digestLength = digestLength;
                this.filled = 0;
                this.counter = 0;

                for (int i = 0; i < 8; i++)
                {
                    state[i] = InitializationVector[i];
                }

                // 参数块首字：digest_length | key_length << 8 | fanout << 16 | depth << 24
                // key_length = 0、fanout = 1、depth = 1 → 高 24 位是 0x000101
                state[0] ^= 0x0101_0000UL ^ (ulong)(uint)digestLength;
            }

            public void Update(ReadOnlySpan<byte> data)
            {
                while (!data.IsEmpty)
                {
                    // 缓冲满且还有后续数据 → 这个块不是最后一块，可以立刻压缩
                    if (filled == BlockBytes)
                    {
                        counter += BlockBytes;
                        Compress(block, counter, isLast: false);
                        filled = 0;
                    }

                    int take = Math.Min(BlockBytes - filled, data.Length);
                    data[..take].CopyTo(block[filled..]);
                    filled += take;
                    data = data[take..];
                }
            }

            public void Final(Span<byte> destination)
            {
                counter += (ulong)filled;
                block[filled..].Clear();

                // 最后一块必须带 last 标志；即使长度恰为 128 的倍数也要走这一支（那时 filled 已是整块或 0）
                Compress(block, counter, isLast: true);

                Span<byte> full = stackalloc byte[MaxDigestBytes];
                for (int i = 0; i < 8; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(full[(i * 8)..], state[i]);
                }

                full[..digestLength].CopyTo(destination);
            }

            private void Compress(ReadOnlySpan<byte> source, ulong lowCounter, bool isLast)
            {
                Span<ulong> v = stackalloc ulong[16];
                Span<ulong> m = stackalloc ulong[16];

                for (int i = 0; i < 8; i++)
                {
                    v[i] = state[i];
                    v[i + 8] = InitializationVector[i];
                }

                v[12] ^= lowCounter;
                if (isLast)
                {
                    v[14] = ~v[14];
                }

                for (int i = 0; i < 16; i++)
                {
                    m[i] = BinaryPrimitives.ReadUInt64LittleEndian(source[(i * 8)..]);
                }

                for (int round = 0; round < 12; round++)
                {
                    ReadOnlySpan<byte> s = Sigma.AsSpan(round * 16, 16);

                    Mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                    Mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                    Mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                    Mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                    Mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                    Mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                    Mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                    Mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
                }

                for (int i = 0; i < 8; i++)
                {
                    state[i] ^= v[i] ^ v[i + 8];
                }
            }

            private static void Mix(Span<ulong> v, int a, int b, int c, int d, ulong x, ulong y)
            {
                v[a] = v[a] + v[b] + x;
                v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
                v[c] += v[d];
                v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);

                v[a] = v[a] + v[b] + y;
                v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
                v[c] += v[d];
                v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
            }
        }
    }
}
