namespace ArchivePasswordTestTool.Proof
{
    /// <summary>LZMA2 首块的解析结果</summary>
    internal readonly struct Lzma2FirstBlock
    {
        /// <summary>是否为「LZMA 压缩块」（否则是未压缩块或流结束）</summary>
        public required bool IsCompressed { get; init; }

        /// <summary>块头是否要求带新属性（只有带属性的块才允许当作全新状态来单独解码）</summary>
        public required bool HasProperties { get; init; }

        /// <summary>块头里的属性字节（<c>lc/lp/pb</c> + 字典大小，5 字节形态的首字节是 lc/lp/pb 编码）</summary>
        public required byte[] Properties { get; init; }

        /// <summary>压缩负载在输入里的起始偏移</summary>
        public required int PayloadOffset { get; init; }

        /// <summary>压缩负载长度（按块头声明；可能超出输入，此时调用方按截断处理）</summary>
        public required int PayloadSize { get; init; }
    }

    /// <summary>
    /// LZMA2 块头解析与首块定位。
    /// <para>
    /// <b>块头本身不是好判据</b>：只校验 control 与尺寸字段时，随机字节的通过率高达 44.6%（实测，约 1.17 位）。
    /// 原因是块头很短，而「尺寸声明的数据超出输入」只能当作截断（正确密码的流被截断时就是这样），
    /// 于是每个块都能「合法地」跳到输入末尾。单独的块头校验没有意义。
    /// </para>
    /// <para>
    /// 真正强的是<b>块内负载的 LZMA1 语法</b>：LZMA2 的每个压缩块内部就是一段 LZMA1 编码。
    /// 当块头声明「重置状态 + 新属性」时（7-Zip 每块都这么写），块内解码器从全新状态开始，
    /// 因此可以直接复用 <see cref="LzmaDecoder.TryValidatePrefix"/> —— 实测 > 25 位。
    /// </para>
    /// </summary>
    internal static class Lzma2HeaderReader
    {
        /// <summary>块头里 unpacked size 字段是 21 位（control 低 5 位 + 2 字节），单块上限 2 MiB</summary>
        private const int MaxBlockUnpackedSize = 1 << 21;

        /// <summary>未压缩块的长度上限 64 KiB（16 位 + 1）</summary>
        private const int MaxUncompressedSize = 1 << 16;

        /// <summary>
        /// 解析首块。结构非法或数据不足时返回 <see langword="false"/>。
        /// <para>
        /// 数据不足与结构非法必须分开：前者要交给调用方当「不确定」，
        /// 后者才是确定的「密码错误」。
        /// </para>
        /// </summary>
        public static bool TryReadFirstBlock(ReadOnlySpan<byte> input, out Lzma2FirstBlock block, out bool insufficient)
        {
            block = default;
            insufficient = false;

            if (input.Length < 1)
            {
                insufficient = true;
                return false;
            }

            byte control = input[0];

            // 0x00 = 流结束：空流，没有可校验的内容
            if (control == 0)
            {
                return false;
            }

            // 0x03–0x7F 是保留值，真实编码器不会产出
            if (control is > 0x02 and < 0x80)
            {
                return false;
            }

            if (control <= 0x02)
            {
                // 未压缩块：2 字节长度（减一存储）
                if (input.Length < 3)
                {
                    insufficient = true;
                    return false;
                }

                int size = ((input[1] << 8) | input[2]) + 1;
                if (size > MaxUncompressedSize)
                {
                    return false;
                }

                block = new Lzma2FirstBlock
                {
                    IsCompressed = false,
                    HasProperties = false,
                    Properties = [],
                    PayloadOffset = 3,
                    PayloadSize = size,
                };

                return true;
            }

            // LZMA 压缩块：control + 解压尺寸低 16 位 + 压缩尺寸低 16 位（减一存储）+ [属性]
            if (input.Length < 5)
            {
                insufficient = true;
                return false;
            }

            int resetMode = (control >> 5) & 0x03;
            int unpackedSize = (((control & 0x1F) << 16) | (input[1] << 8) | input[2]) + 1;
            int packedSize = ((input[3] << 8) | input[4]) + 1;
            int cursor = 5;

            if (unpackedSize > MaxBlockUnpackedSize)
            {
                return false;
            }

            // 压缩尺寸不会比解压尺寸大太多（最坏情况是极不可压缩的数据）；64 倍余量挡住荒谬值
            if (packedSize > unpackedSize * 64L)
            {
                return false;
            }

            // resetMode ≥ 2 时块头带一个属性字节；必须 < 9×5×5
            bool hasProperties = resetMode >= 2;
            byte[] properties = [];

            if (hasProperties)
            {
                if (input.Length < cursor + 1)
                {
                    insufficient = true;
                    return false;
                }

                byte packed = input[cursor];
                if (packed >= 9 * 5 * 5)
                {
                    return false;
                }

                // 复用 LZMA1 的属性布局：首字节 lc/lp/pb，后 4 字节字典大小（这里无关，填默认）
                properties = [packed, 0x00, 0x00, 0x80, 0x00];
                cursor++;
            }

            block = new Lzma2FirstBlock
            {
                IsCompressed = true,
                HasProperties = hasProperties,
                Properties = properties,
                PayloadOffset = cursor,
                PayloadSize = packedSize,
            };

            return true;
        }
    }
}
