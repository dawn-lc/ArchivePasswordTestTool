namespace ArchivePasswordTestTool.Proof
{
    /// <summary>
    /// LZMA1 原始流解码器，<b>只用于展开 7z 的编码头</b>（几 KB），不解包归档数据。
    /// <para>
    /// 为什么需要它：多文件 7z 的头默认被 LZMA1 压缩（<c>kEncodedHeader</c>），
    /// AES 的盐与 IV 就在被压缩的头里。没有解码器就拿不到这两个参数，
    /// 也就无法派生密钥去验证密码——这是「多文件 7z 不支持」的唯一原因。
    /// </para>
    /// <para>
    /// 头部是<b>未加密</b>的，所以展开它不需要密码，材料仍然与密码无关（§2 第 4 条）。
    /// 单文件 7z 的头是明文，不需要走这里；<c>-mhe</c> 的头是密文，展开它需要密码，
    /// 因此那条路仍然只提交密文（否则材料就变成密码相关了）。
    /// </para>
    /// </summary>
    internal static class LzmaDecoder
    {
        private const int NumBitModelTotalBits = 11;
        private const int NumMoveBits = 5;
        private const int ProbInit = 1 << (NumBitModelTotalBits - 1);
        private const uint TopValue = 1u << 24;

        private const int NumStates = 12;
        private const int NumPosBitsMax = 4;
        private const int NumLenToPosStates = 4;
        private const int StartPosModelIndex = 4;
        private const int EndPosModelIndex = 14;
        private const int NumFullDistances = 1 << (EndPosModelIndex / 2);
        private const int NumAlignBits = 4;
        private const int AlignTableSize = 1 << NumAlignBits;
        private const int MatchMinLen = 2;
        private const int NumPosSlotBits = 6;
        private const int NumLenToPosStateBits = 2;

        /// <summary>
        /// 解出一段 LZMA1 原始流。<paramref name="properties"/> 是 5 字节（<c>lc/lp/pb</c> + 字典大小）。
        /// 结构不合法或数据不足以产出 <paramref name="outputSize"/> 字节时返回 <see langword="null"/>。
        /// </summary>
        public static byte[]? TryDecode(
            ReadOnlySpan<byte> properties,
            ReadOnlySpan<byte> input,
            int outputSize,
            int maxOutputSize)
        {
            if (outputSize <= 0 || outputSize > maxOutputSize)
            {
                return null;
            }

            if (!TryParseProperties(properties, out int lc, out int lp, out int pb))
            {
                return null;
            }

            byte[] output = new byte[outputSize];
            return RunCore(input, output, lc, lp, pb, validateOnly: false) ? output : null;
        }

        /// <summary>
        /// 只做<b>结构校验</b>：按 LZMA1 语法解出最多 <paramref name="maxOutputBytes"/> 字节，
        /// 只要期间没有出现结构性矛盾就返回 <see langword="true"/>。
        /// <para>
        /// 用途：把「解密后的数据能否作为合法 LZMA1 流被解析」当作密码判据。
        /// 错误密钥解出的随机字节会在一两个符号内就违反语法（首字节非 0、位置 0 出现匹配、
        /// 匹配距离越过输出起点、结束标记），而正确密码的流必然合法。
        /// </para>
        /// <para>
        /// <b>输入耗尽必须视为「不确定」而不是「非法」</b>：调用方只取一小段密文，
        /// 正确密码对应的流几乎必然在解到 <paramref name="maxOutputBytes"/> 之前就被截断。
        /// 这与 <c>ZipCryptoProbe</c> 的 inflate 校验是同一条原则。
        /// </para>
        /// </summary>
        public static bool TryValidatePrefix(ReadOnlySpan<byte> properties, ReadOnlySpan<byte> input, int maxOutputBytes)
        {
            if (maxOutputBytes <= 0)
            {
                return false;
            }

            if (!TryParseProperties(properties, out int lc, out int lp, out int pb))
            {
                return false;
            }

            // 只分配校验所需的缓冲区：判据只依赖前若干字节的语法，不需要整段输出
            byte[] output = new byte[Math.Min(maxOutputBytes, MaxValidateOutputBytes)];
            return RunCore(input, output, lc, lp, pb, validateOnly: true);
        }

        /// <summary>结构校验的输出上限：挡住畸形属性把内存吃光</summary>
        private const int MaxValidateOutputBytes = 64 * 1024;

        private static bool TryParseProperties(ReadOnlySpan<byte> properties, out int lc, out int lp, out int pb)
        {
            lc = 0;
            lp = 0;
            pb = 0;

            if (properties.Length < 5)
            {
                return false;
            }

            int packed = properties[0];
            if (packed >= 9 * 5 * 5)
            {
                return false;
            }

            lc = packed % 9;
            int remainder = packed / 9;
            lp = remainder % 5;
            pb = remainder / 5;

            // 字面量概率表大小 = 0x300 << (lc + lp)：lc+lp 大于 8 时会要到几十 MB，
            // 而真实归档从不超过 4（默认 0+3），超出即视为异常
            return lc + lp <= 8;
        }

        /// <summary>
        /// 解码主循环。<paramref name="validateOnly"/> 为真时只判断「有没有违反语法」：
        /// 输入耗尽即提前返回成功，不继续用补零的位流硬解。
        /// </summary>
        private static bool RunCore(ReadOnlySpan<byte> input, byte[] output, int lc, int lp, int pb, bool validateOnly)
        {
            var state = new DecoderState(input, lc, lp, pb);
            if (!state.Initialize())
            {
                return false;
            }

            int outputSize = output.Length;
            int position = 0;

            int pbMask = (1 << pb) - 1;
            int lpMask = (1 << lp) - 1;

            while (position < outputSize)
            {
                if (validateOnly && state.IsInputExhausted)
                {
                    // 数据没了但语法一直合法：不确定，按「通过」处理
                    return true;
                }

                int posState = position & pbMask;

                if (state.DecodeBit(state.IsMatch, (state.State << NumPosBitsMax) + posState) == 0)
                {
                    // 字面量
                    int prevByte = position > 0 ? output[position - 1] : 0;
                    int litState = ((position & lpMask) << lc) + (prevByte >> (8 - lc));
                    int baseIndex = 0x300 * litState;

                    if (state.State >= 7)
                    {
                        if (state.Rep0 >= position)
                        {
                            return false;
                        }

                        prevByte = output[position - state.Rep0 - 1];
                    }

                    int symbol = 1;
                    if (state.State >= 7)
                    {
                        // 匹配字节分支：用 rep0 处的字节做上下文，直到出现差异位
                        int matchByte = prevByte;
                        do
                        {
                            int matchBit = (matchByte >> 7) & 1;
                            matchByte <<= 1;
                            int bit = state.DecodeBit(state.Literal, baseIndex + ((1 + matchBit) << 8) + symbol);
                            symbol = (symbol << 1) | bit;
                            if (matchBit != bit)
                            {
                                break;
                            }
                        }
                        while (symbol < 0x100);
                    }

                    while (symbol < 0x100)
                    {
                        symbol = (symbol << 1) | state.DecodeBit(state.Literal, baseIndex + symbol);
                    }

                    output[position++] = (byte)(symbol & 0xFF);
                    state.State = state.State < 4 ? 0 : state.State < 10 ? state.State - 3 : state.State - 6;
                    continue;
                }

                int length;
                if (state.DecodeBit(state.IsRep, state.State) != 0)
                {
                    // 重复上一个距离
                    if (position == 0)
                    {
                        return false;
                    }

                    if (state.DecodeBit(state.IsRepG0, state.State) == 0)
                    {
                        if (state.DecodeBit(state.IsRep0Long, (state.State << NumPosBitsMax) + posState) == 0)
                        {
                            // 短重复：只复制 1 字节
                            if (state.Rep0 >= position)
                            {
                                return false;
                            }

                            output[position] = output[position - state.Rep0 - 1];
                            position++;
                            state.State = state.State < 7 ? 9 : 11;
                            continue;
                        }
                    }
                    else
                    {
                        int distance;
                        if (state.DecodeBit(state.IsRepG1, state.State) == 0)
                        {
                            distance = state.Rep1;
                        }
                        else
                        {
                            if (state.DecodeBit(state.IsRepG2, state.State) == 0)
                            {
                                distance = state.Rep2;
                            }
                            else
                            {
                                distance = state.Rep3;
                                state.Rep3 = state.Rep2;
                            }

                            state.Rep2 = state.Rep1;
                        }

                        state.Rep1 = state.Rep0;
                        state.Rep0 = distance;
                    }

                    length = state.DecodeLength(state.RepLength, posState) + MatchMinLen;
                    state.State = state.State < 7 ? 8 : 11;
                }
                else
                {
                    // 新匹配
                    state.Rep3 = state.Rep2;
                    state.Rep2 = state.Rep1;
                    state.Rep1 = state.Rep0;

                    length = state.DecodeLength(state.Length, posState) + MatchMinLen;
                    state.State = state.State < 7 ? 7 : 10;

                    int lenToPosState = length - MatchMinLen; if (lenToPosState >= NumLenToPosStates)
                    {
                        lenToPosState = NumLenToPosStates - 1;
                    }

                    int posSlot = state.DecodeTree(state.PosSlot, lenToPosState << NumPosSlotBits, NumPosSlotBits);

                    // 距离必须用 long 计算：posSlot 的 6 位能编码出 numDirectBits 达 30，
                    // 用 int 计算时 (3 << 30) + ... 会溢出成负数，从而绕过下面「距离不小越过输出起点」的检查。
                    // 真实归档不会出现这种 posSlot，但畸形/随机数据会——这是实测出来的越界来源
                    long distance;
                    if (posSlot < StartPosModelIndex)
                    {
                        distance = posSlot;
                    }
                    else
                    {
                        int numDirectBits = (posSlot >> 1) - 1;
                        distance = (long)(2 | (posSlot & 1)) << numDirectBits;

                        if (posSlot < EndPosModelIndex)
                        {
                            int extra = state.DecodeReverseTree(
                                state.PosDecoders, (int)(distance - posSlot), numDirectBits);
                            distance += extra;
                        }
                        else
                        {
                            uint direct = (uint)state.DecodeDirectBits(numDirectBits - NumAlignBits);
                            distance += (long)direct << NumAlignBits;

                            int align = state.DecodeReverseTree(state.PosAlign, 0, NumAlignBits);
                            distance += align;
                        }
                    }

                    // 结束标记：LZMA 用 0xFFFFFFFF 表示流结束。7z 的头部不会用它
                    // （长度已由 CodersUnPackSize 给出），因此视为非法而不是正常终止
                    if (distance == uint.MaxValue)
                    {
                        return false;
                    }

                    // 内部用「距离 - 1」存储，与 LZMA SDK 一致；
                    // 距离不得越过输出起点——这一条同时挡掉溢出与畸形数据
                    if (distance >= position)
                    {
                        return false;
                    }

                    state.Rep0 = (int)distance;
                }

                if (state.Rep0 >= position)
                {
                    return false;
                }

                int copyLength = Math.Min(length, outputSize - position);
                int source = position - state.Rep0 - 1;
                for (int i = 0; i < copyLength; i++)
                {
                    output[position + i] = output[source + i];
                }

                position += copyLength;
            }

            return true;
        }

        private sealed class DecoderState
        {
            private readonly byte[] _input;
            private int _inputPosition;
            private uint _range;
            private uint _code;

            public readonly int[] IsMatch = new int[NumStates << NumPosBitsMax];
            public readonly int[] IsRep = new int[NumStates];
            public readonly int[] IsRepG0 = new int[NumStates];
            public readonly int[] IsRepG1 = new int[NumStates];
            public readonly int[] IsRepG2 = new int[NumStates];
            public readonly int[] IsRep0Long = new int[NumStates << NumPosBitsMax];
            public readonly int[] PosSlot = new int[NumLenToPosStates << NumPosSlotBits];
            public readonly int[] PosDecoders = new int[1 + NumFullDistances - EndPosModelIndex];
            public readonly int[] PosAlign = new int[AlignTableSize];
            public readonly int[] Literal;
            public readonly LengthDecoder Length;
            public readonly LengthDecoder RepLength;

            public int State;
            public int Rep0;
            public int Rep1;
            public int Rep2;
            public int Rep3;

            /// <summary>位流是否已耗尽（此后解码会退化为补零，结构校验应据此停止）</summary>
            public bool IsInputExhausted => _inputPosition >= _input.Length;

            public DecoderState(ReadOnlySpan<byte> input, int lc, int lp, int pb)
            {
                _input = input.ToArray();
                Literal = new int[0x300 << (lc + lp)];
                Length = new LengthDecoder();
                RepLength = new LengthDecoder();
            }

            public bool Initialize()
            {
                if (_input.Length < 5 || _input[0] != 0)
                {
                    return false;
                }

                _code = 0;
                for (int i = 0; i < 5; i++)
                {
                    _code = (_code << 8) | _input[i];
                }

                _inputPosition = 5;
                _range = uint.MaxValue;

                Fill(IsMatch);
                Fill(IsRep);
                Fill(IsRepG0);
                Fill(IsRepG1);
                Fill(IsRepG2);
                Fill(IsRep0Long);
                Fill(PosSlot);
                Fill(PosDecoders);
                Fill(PosAlign);
                Fill(Literal);
                Length.Reset();
                RepLength.Reset();

                return true;
            }

            private static void Fill(int[] probabilities) => Array.Fill(probabilities, ProbInit);

            private bool Normalize()
            {
                if (_range < TopValue)
                {
                    if (_inputPosition >= _input.Length)
                    {
                        return false;
                    }

                    _range <<= 8;
                    _code = (_code << 8) | _input[_inputPosition++];
                }

                return true;
            }

            public int DecodeBit(int[] probabilities, int index)
            {
                int probability = probabilities[index];
                uint bound = (_range >> NumBitModelTotalBits) * (uint)probability;

                int bit;
                if (_code < bound)
                {
                    _range = bound;
                    probabilities[index] = probability + ((ProbInit * 2 - probability) >> NumMoveBits);
                    bit = 0;
                }
                else
                {
                    _range -= bound;
                    _code -= bound;
                    probabilities[index] = probability - (probability >> NumMoveBits);
                    bit = 1;
                }

                if (_range < TopValue)
                {
                    if (_inputPosition >= _input.Length)
                    {
                        // 数据提前耗尽：把范围补成最大值，让后续 bit 退化为 0，
                        // 最终由输出长度/结构校验判定失败，而不是在这里区分
                        _range = uint.MaxValue;
                        _code = 0;
                    }
                    else
                    {
                        _range <<= 8;
                        _code = (_code << 8) | _input[_inputPosition++];
                    }
                }

                return bit;
            }

            public int DecodeDirectBits(int count)
            {
                uint result = 0;
                for (int i = 0; i < count; i++)
                {
                    _range >>= 1;
                    uint bit = 0;
                    if (_code >= _range)
                    {
                        _code -= _range;
                        bit = 1;
                    }

                    if (_range < TopValue)
                    {
                        if (_inputPosition >= _input.Length)
                        {
                            _range = uint.MaxValue;
                            _code = 0;
                        }
                        else
                        {
                            _range <<= 8;
                            _code = (_code << 8) | _input[_inputPosition++];
                        }
                    }

                    result = (result << 1) | bit;
                }

                return (int)result;
            }

            public int DecodeTree(int[] probabilities, int baseIndex, int bitCount)
            {
                int symbol = 1;
                for (int i = 0; i < bitCount; i++)
                {
                    symbol = (symbol << 1) | DecodeBit(probabilities, baseIndex + symbol);
                }

                return symbol - (1 << bitCount);
            }

            public int DecodeReverseTree(int[] probabilities, int baseIndex, int bitCount)
            {
                int symbol = 1;
                int result = 0;
                for (int i = 0; i < bitCount; i++)
                {
                    int bit = DecodeBit(probabilities, baseIndex + symbol);
                    symbol = (symbol << 1) | bit;
                    result |= bit << i;
                }

                return result;
            }

            public int DecodeLength(LengthDecoder decoder, int posState)
            {
                // 三个子段都是正向位树（与位比较的字节序无关）：
                // 实测过 low/mid/high 的 8 种正/反组合，只有全正向能对齐 liblzma 的输出
                if (DecodeBit(decoder.Choice, 0) == 0)
                {
                    return DecodeTree(decoder.Low, posState << 3, 3);
                }

                if (DecodeBit(decoder.Choice2, 0) == 0)
                {
                    return 8 + DecodeTree(decoder.Mid, posState << 3, 3);
                }

                return 16 + DecodeTree(decoder.High, 0, 8);
            }
        }

        internal sealed class LengthDecoder
        {
            public readonly int[] Choice = new int[2];
            public readonly int[] Choice2 = new int[2];
            public readonly int[] Low = new int[1 << 4 << 3];
            public readonly int[] Mid = new int[1 << 4 << 3];
            public readonly int[] High = new int[1 << 8];

            public void Reset()
            {
                Array.Fill(Choice, ProbInit);
                Array.Fill(Choice2, ProbInit);
                Array.Fill(Low, ProbInit);
                Array.Fill(Mid, ProbInit);
                Array.Fill(High, ProbInit);
            }
        }
    }
}
