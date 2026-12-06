using System.Buffers.Binary;
using System.Text;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool
{
    /// <summary>7z 的在线共享材料：完整的 <c>header</c> 字节，以及 <c>sample</c> 在文件中的区间</summary>
    internal sealed class SevenZipProofLayout
    {
        /// <summary>32 字节起始头 ‖ 明文头（或编码头 ‖ 它的打包流）</summary>
        public required byte[] Header { get; init; }

        /// <summary><c>sample</c> 起点；-1 表示不使用 <c>sample</c>（编码头形态）</summary>
        public required long SampleOffset { get; init; }

        /// <summary><c>sample</c> 源流长度</summary>
        public required long SampleSize { get; init; }

        /// <summary>是否需要取 <c>sample</c></summary>
        public bool HasSample => SampleOffset >= 0;
    }

    /// <summary>
    /// 7z 归档头里「存储模式快速判错」需要的字段。
    /// 只保留单文件夹 / 单打包流 / 单文件的情形，其余结构在解析阶段就被拒绝。
    /// </summary>
    internal sealed class SevenZipStoreLayout
    {
        /// <summary>AES coder 的 properties（<c>[b0][b1][salt][iv]</c>），交给 <see cref="SevenZipAesKeyDerivation.TryParseProperties"/> 解析</summary>
        public required byte[] AesProperties { get; init; }

        /// <summary>打包流（即密文）的文件绝对偏移</summary>
        public required long PackedOffset { get; init; }

        /// <summary>打包流长度（含 CBC 补齐，因此可能大于原文件大小）</summary>
        public required long PackedSize { get; init; }

        /// <summary>归档内文件名（取扩展名定位格式签名）</summary>
        public required string EntryName { get; init; }

        /// <summary>AES 之后那个 coder 的方法 ID（<c>00</c> = Copy、<c>03 01 01</c> = LZMA1、<c>21</c> = LZMA2……）</summary>
        public required byte[] ContentMethod { get; init; }

        /// <summary>AES 之后那个 coder 的属性（Copy 为 null）；LZMA1 的 5 字节属性就在这里</summary>
        public required byte[]? ContentProperties { get; init; }

        /// <summary>内容 coder 输出的字节数（Copy 时即原文件大小）</summary>
        public required ulong ContentSize { get; init; }

        /// <summary>
        /// 内容编码是否为 Copy（不压缩）。
        /// <para>
        /// 必须显式判断：解析阶段为了支持压缩编码已经把约束放宽成「AES 在最前」,
        /// 不再隐含「后面必是 Copy」。依赖隐含约束会让判据随解析逻辑一起漂移。
        /// </para>
        /// </summary>
        public bool IsCopyContent => ContentMethod is [(byte)SevenZipHeaderReader.CopyMethodId];
    }

    /// <summary>
    /// 只读 7z 归档头中与「存储模式快速判错」有关的部分。
    /// <para>
    /// 为什么不复用已打开的 <c>IInArchive</c>：7-Zip 不对外暴露 AES coder 的盐与 IV，
    /// 而这两者正是自己派生密钥的唯一必需输入，因此必须自己解析头部。
    /// </para>
    /// <para>
    /// 只处理<b>明文头</b>（第一个字节是 <c>kHeader</c>）。头被编码（<c>kEncodedHeader</c>）时
    /// 需要先解压甚至解密才能读到 coder 与文件名，那等于把 7z 解码器重写一遍，不做——
    /// 这时返回 <see langword="null"/> 退回完整测密。实测单文件 <c>-mx=0</c> 的归档头都是明文；
    /// 多文件 <c>-mx=0</c> 的头会被 LZMA 编码，而多文件本来也不在支持范围内。
    /// </para>
    /// </summary>
    internal static class SevenZipHeaderReader
    {
        /// <summary>7z 签名头长度</summary>
        private const int SignatureSize = 32;

        /// <summary>头部读取上限：正常 7z 头只有几 KB，超过即视为异常（防御畸形文件）</summary>
        private const int MaxHeaderSize = 4 * 1024 * 1024;

        /// <summary>单个 folder 支持的 coder 数上限（目标是 [AES, Copy] 两个）</summary>
        private const int MaxCoders = 4;

        /// <summary>单个归档支持的 folder / 打包流数上限</summary>
        private const int MaxFolders = 64;

        private static readonly byte[] Signature = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

        /// <summary>7zAES 的方法 ID（<c>06 F1 07 01</c>）</summary>
        private static readonly byte[] AesMethodId = [0x06, 0xF1, 0x07, 0x01];

        /// <summary>7z 的「不压缩 / 存储」方法 ID（布局类也要用，不能是 private）</summary>
        internal const byte CopyMethodId = 0x00;

        // 段 ID（数字即 7z 格式规范里的取值）
        private const byte KEnd = 0x00;
        private const byte KHeader = 0x01;
        private const byte KArchiveProperties = 0x02;
        private const byte KAdditionalStreamsInfo = 0x03;
        private const byte KMainStreamsInfo = 0x04;
        private const byte KFilesInfo = 0x05;
        private const byte KPackInfo = 0x06;
        private const byte KUnPackInfo = 0x07;
        private const byte KSubStreamsInfo = 0x08;
        private const byte KSize = 0x09;
        private const byte KCRC = 0x0A;
        private const byte KFolder = 0x0B;
        private const byte KCodersUnPackSize = 0x0C;
        private const byte KNumUnPackStream = 0x0D;
        private const byte KEmptyStream = 0x0E;
        private const byte KName = 0x11;

        /// <summary>编码头：真正的内容在另一条打包流里（可能被 LZMA 压缩或 AES 加密）</summary>
        private const byte KEncodedHeader = 0x17;

        /// <summary>
        /// 读出快速判错所需的布局；结构不受支持或读取失败时返回 <see langword="null"/>。
        /// </summary>
        /// <param name="archivePath">归档路径</param>
        /// <param name="signatureOffset">7z 签名在文件中的偏移（SFX 时非 0）</param>
        public static SevenZipStoreLayout? TryRead(string archivePath, long signatureOffset)
        {
            try
            {
                using var stream = new FileStream(
                    archivePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096);

                return TryRead(stream, signatureOffset);
            }
            catch (Exception)
            {
                // 读文件失败/越界：只是放弃优化，不影响正常测密
                return null;
            }
        }

        private static SevenZipStoreLayout? TryRead(FileStream stream, long signatureOffset)
        {
            if (signatureOffset < 0 || stream.Length < signatureOffset + SignatureSize)
            {
                return null;
            }

            byte[] signature = new byte[SignatureSize];
            stream.Position = signatureOffset;
            if (!TryReadExactly(stream, signature))
            {
                return null;
            }

            if (!signature.AsSpan(0, Signature.Length).SequenceEqual(Signature))
            {
                return null;
            }

            ulong nextHeaderOffset = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(12));
            ulong nextHeaderSize = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(20));

            if (nextHeaderSize == 0 || nextHeaderSize > MaxHeaderSize)
            {
                return null;
            }

            // NextHeaderOffset 相对「签名头之后」，即文件偏移 signatureOffset + 32
            long headerStart = signatureOffset + SignatureSize + (long)nextHeaderOffset;
            if (headerStart < 0 || headerStart + (long)nextHeaderSize > stream.Length)
            {
                return null;
            }

            byte[] header = new byte[(int)nextHeaderSize];
            stream.Position = headerStart;
            if (!TryReadExactly(stream, header))
            {
                return null;
            }

            return Parse(header, signatureOffset);
        }

        /// <summary>
        /// 读出在线共享所需的 7z 材料（<c>docs/ONLINE-SHARE-PROOF.md</c> §3.2）。
        /// <para>
        /// 三种形态分开处理，因为「密码到底在哪里被用到」不同：
        /// <b>明文头</b>（单文件，或多文件配 <c>-mhc=off</c>）：AES 在数据 folder 里，
        /// 材料是「起始头 ‖ 明文头」加数据流的一部分；
        /// <b>只有 LZMA1 的编码头</b>（多文件默认形态）：头被压缩但未加密，先展开再按明文头走；
        /// <b>含 AES 的编码头</b>（<c>-mhe</c>）：头是密文且只能在有密码后解开，
        /// 所以材料就是「起始头 ‖ 编码头 ‖ 它的打包流」。
        /// </para>
        /// <para>
        /// 多 folder（非固实）时取<b>第一个链首是 AES 的 folder</b>：7z 一个归档只有一个密码，
        /// 所以任一加密 folder 都能验证它；取第一个能保证同一归档总是得到同一串材料。
        /// </para>
        /// </summary>
        public static SevenZipProofLayout? TryReadProofMaterial(Stream stream, long signatureOffset)
        {
            if (signatureOffset < 0 || stream.Length < signatureOffset + SignatureSize)
            {
                return null;
            }

            byte[] signature = new byte[SignatureSize];
            stream.Position = signatureOffset;
            if (!TryReadExactly(stream, signature) || !signature.AsSpan(0, Signature.Length).SequenceEqual(Signature))
            {
                return null;
            }

            ulong nextHeaderOffset = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(12));
            ulong nextHeaderSize = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(20));

            // 上限先扣掉 32 字节起始头：超了就不提交，而不是截断（截断会让两侧算出不同 id）
            if (nextHeaderSize == 0
                || nextHeaderSize > (ulong)(ProofLimits.HeaderMaxBytes - SignatureSize)
                || nextHeaderOffset > long.MaxValue)
            {
                return null;
            }

            long nextHeaderPosition = signatureOffset + SignatureSize + (long)nextHeaderOffset;
            if (nextHeaderPosition < 0 || nextHeaderPosition + (long)nextHeaderSize > stream.Length)
            {
                return null;
            }

            byte[] nextHeader = new byte[(int)nextHeaderSize];
            stream.Position = nextHeaderPosition;
            if (!TryReadExactly(stream, nextHeader))
            {
                return null;
            }

            byte[] headerBase = new byte[SignatureSize + nextHeader.Length];
            signature.CopyTo(headerBase, 0);
            nextHeader.CopyTo(headerBase, SignatureSize);

            return nextHeader[0] == KEncodedHeader
                ? ParseEncodedProofHeader(stream, signatureOffset, headerBase, nextHeader)
                : ParsePlainProofHeader(stream, signatureOffset, headerBase);
        }

        /// <summary>明文头：AES 在数据 folder 里，材料 = 起始头 ‖ 明文头；sample 取该 folder 的打包流</summary>
        private static SevenZipProofLayout? ParsePlainProofHeader(Stream stream, long signatureOffset, byte[] headerBase)
        {
            var reader = new SpanReader(headerBase, SignatureSize);

            // 第一个字节是 kHeader 段标记，不是"下一个段"——上面的循环从它之后才开始
            if (!reader.TryReadByte(out byte firstSection) || firstSection != KHeader)
            {
                return null;
            }

            StreamsInfo streams = new()
            {
                PackSizes = [],
                FirstFolderCoders = [],
                FirstFolderUnpackSizes = [],
                NumUnpackStreams = [],
                AllFolderCoders = [],
                AllFolderUnpackSizes = [],
                AllFolderAesFirst = [],
            };
            bool foundMainStreams = false;

            while (reader.TryReadByte(out byte section))
            {
                if (section == KEnd)
                {
                    break;
                }

                switch (section)
                {
                    case KMainStreamsInfo:
                        if (!TryReadStreamsInfo(ref reader, out streams))
                        {
                            return null;
                        }

                        foundMainStreams = true;
                        break;

                    case KAdditionalStreamsInfo:
                        if (!TryReadStreamsInfo(ref reader, out _))
                        {
                            return null;
                        }

                        break;

                    case KArchiveProperties:
                        if (!TrySkipProperties(ref reader))
                        {
                            return null;
                        }

                        break;

                    case KFilesInfo:
                        if (!TryReadFilesInfo(ref reader, out _, out _, out _))
                        {
                            return null;
                        }

                        break;

                    default:
                        return null;
                }
            }

            if (!foundMainStreams || streams.PackSizes.Count == 0)
            {
                return null;
            }

            if (!TryLocateEncryptedFolder(streams, out int folderIndex, out long packedOffset, out long packSize))
            {
                return null;
            }

            _ = folderIndex;

            if (packSize <= 0 || packedOffset < 0 || packedOffset + packSize > stream.Length)
            {
                return null;
            }

            return new SevenZipProofLayout
            {
                Header = headerBase,
                SampleOffset = packedOffset,
                SampleSize = packSize,
            };
        }

        /// <summary>
        /// 在 folder 列表里找第一个链首是 AES 的 folder，并算出它的打包流在文件里的位置。
        /// <para>
        /// 打包流按 folder 顺序连续存放：第 i 个 folder 的流起点 = <c>PackPos</c> + 前 i 个长度之和。
        /// 只接受「每个 folder 一个打包流」的简单链，复杂 coder 的绑定关系在解析阶段已被拒。
        /// </para>
        /// </summary>
        private static bool TryLocateEncryptedFolder(
            StreamsInfo streams,
            out int folderIndex,
            out long packedOffset,
            out long packSize)
        {
            folderIndex = -1;
            packedOffset = 0;
            packSize = 0;

            if (streams.AllFolderAesFirst.Count == 0 || streams.AllFolderAesFirst.Count != streams.PackSizes.Count)
            {
                return false;
            }

            long offset = (long)streams.PackPos;
            for (int i = 0; i < streams.PackSizes.Count; i++)
            {
                if (streams.AllFolderAesFirst[i])
                {
                    folderIndex = i;
                    packedOffset = offset;
                    packSize = (long)streams.PackSizes[i];
                    return true;
                }

                offset += (long)streams.PackSizes[i];
            }

            return false;
        }

        /// <summary>LZMA1 的方法 ID（<c>03 01 01</c>）：7z 用它压缩归档头</summary>
        private static readonly byte[] LzmaMethodId = [0x03, 0x01, 0x01];

        /// <summary>
        /// 编码头：三种链分别处理，见 <see cref="TryReadProofMaterial"/> 的说明。
        /// </summary>
        private static SevenZipProofLayout? ParseEncodedProofHeader(
            Stream stream,
            long signatureOffset,
            byte[] headerBase,
            byte[] nextHeader)
        {
            var reader = new SpanReader(nextHeader, 1);

            if (!TryReadStreamsInfo(ref reader, out StreamsInfo streams)
                || streams.FolderCount != 1
                || streams.PackSizes.Count != 1
                || streams.AllFolderCoders.Count != 1
                || streams.AllFolderUnpackSizes.Count != 1)
            {
                return null;
            }

            CoderInfo[] coders = streams.AllFolderCoders[0];
            if (coders.Length == 0 || coders[0].Properties is null)
            {
                return null;
            }

            ulong packSize = streams.PackSizes[0];
            long packedOffset = signatureOffset + SignatureSize + (long)streams.PackPos;

            if (packSize == 0
                || packSize > (ulong)ProofLimits.HeaderMaxBytes
                || headerBase.Length + (long)packSize > ProofLimits.HeaderMaxBytes
                || packedOffset < 0
                || packedOffset + (long)packSize > stream.Length)
            {
                return null;
            }

            byte[] packed = new byte[(int)packSize];
            stream.Position = packedOffset;
            if (!TryReadExactly(stream, packed))
            {
                return null;
            }

            // 情况一：链首是 AES（`-mhe`）。头是密文，没有密码解不开，
            // 所以材料就提交密文本身——否则材料会变成密码相关，违反 §2 第 4 条
            if (coders[0].Method.AsSpan().SequenceEqual(AesMethodId))
            {
                byte[] header = new byte[headerBase.Length + packed.Length];
                headerBase.CopyTo(header, 0);
                packed.CopyTo(header, headerBase.Length);

                return new SevenZipProofLayout { Header = header, SampleOffset = -1, SampleSize = 0 };
            }

            // 情况二：只有一个 LZMA1 coder（多文件 7z 的默认形态）。头被压缩但**未加密**，
            // 展开它不需要密码，所以可以拿到 AES 参数再按明文头走
            if (coders.Length != 1 || !coders[0].Method.AsSpan().SequenceEqual(LzmaMethodId))
            {
                return null;
            }

            ulong[] unpackSizes = streams.AllFolderUnpackSizes[0];
            if (unpackSizes.Length != 1 || unpackSizes[0] == 0)
            {
                return null;
            }

            int expectedSize = (int)Math.Min(unpackSizes[0], (ulong)(ProofLimits.HeaderMaxBytes - SignatureSize));
            if (unpackSizes[0] > (ulong)(ProofLimits.HeaderMaxBytes - SignatureSize))
            {
                return null;
            }

            byte[]? decoded = LzmaDecoder.TryDecode(
                coders[0].Properties, packed, expectedSize, ProofLimits.HeaderMaxBytes - SignatureSize);

            if (decoded is null || decoded.Length == 0 || decoded[0] != KHeader)
            {
                return null;
            }

            byte[] plainBase = new byte[SignatureSize + decoded.Length];
            headerBase.AsSpan(0, SignatureSize).CopyTo(plainBase);
            decoded.CopyTo(plainBase, SignatureSize);

            return ParsePlainProofHeader(stream, signatureOffset, plainBase);
        }

        /// <summary>
        /// 读出 hashcat 导出所需的 folder 级信息（含编码头形态）。
        /// <para>
        /// 与 <see cref="TryReadProofMaterial"/> 的区别：这里要的是「能不能还原出一个可验证的 folder」，
        /// 所以必须区分编码头（<c>-mhe</c>）与明文头两种情况，并保留每个 folder 的打包流位置、CRC 与首个子流长度。
        /// 返回 <see langword="null"/> 表示结构读不通；返回非空但没有任何可用 folder 表示「结构正常但没有可验证的加密流」。
        /// </para>
        /// </summary>
        public static SevenZipHashLayout? TryReadHashLayout(string archivePath, long signatureOffset)
        {
            try
            {
                using var stream = new FileStream(
                    archivePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096);

                return TryReadHashLayout(stream, signatureOffset);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>同 <see cref="TryReadHashLayout(string, long)"/>，但复用调用方已打开的流（分卷时传 <see cref="Proof.LogicalFileStream"/>）</summary>
        public static SevenZipHashLayout? TryReadHashLayout(Stream stream, long signatureOffset)
        {
            if (signatureOffset < 0 || stream.Length < signatureOffset + SignatureSize)
            {
                return null;
            }

            byte[] signature = new byte[SignatureSize];
            stream.Position = signatureOffset;
            if (!TryReadExactly(stream, signature) || !signature.AsSpan(0, Signature.Length).SequenceEqual(Signature))
            {
                return null;
            }

            ulong nextHeaderOffset = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(12));
            ulong nextHeaderSize = BinaryPrimitives.ReadUInt64LittleEndian(signature.AsSpan(20));

            if (nextHeaderSize == 0 || nextHeaderSize > MaxHeaderSize)
            {
                return null;
            }

            long nextHeaderPosition = signatureOffset + SignatureSize + (long)nextHeaderOffset;
            if (nextHeaderPosition < 0 || nextHeaderPosition + (long)nextHeaderSize > stream.Length)
            {
                return null;
            }

            byte[] nextHeader = new byte[(int)nextHeaderSize];
            stream.Position = nextHeaderPosition;
            if (!TryReadExactly(stream, nextHeader))
            {
                return null;
            }

            StreamsInfo? streams = null;
            bool encodedHeader = nextHeader[0] == KEncodedHeader;

            if (encodedHeader)
            {
                // `-mhe`：真正的数据 folder 在加过密的头里，读不到；但这一个 folder（加密头本身）
                // 的 CRC 与 KDF 参数都在明文里，所以它自己就是一个可验证单元
                var encodedReader = new SpanReader(nextHeader, 1);
                if (!TryReadStreamsInfo(ref encodedReader, out StreamsInfo encodedStreams))
                {
                    return null;
                }

                streams = encodedStreams;
            }
            else if (nextHeader[0] == KHeader)
            {
                var reader = new SpanReader(nextHeader, 1);

                while (reader.TryReadByte(out byte section))
                {
                    if (section == KEnd)
                    {
                        break;
                    }

                    switch (section)
                    {
                        case KMainStreamsInfo:
                            if (!TryReadStreamsInfo(ref reader, out StreamsInfo mainStreams))
                            {
                                return null;
                            }

                            streams = mainStreams;
                            break;

                        case KAdditionalStreamsInfo:
                            if (!TryReadStreamsInfo(ref reader, out _))
                            {
                                return null;
                            }

                            break;

                        case KArchiveProperties:
                            if (!TrySkipProperties(ref reader))
                            {
                                return null;
                            }

                            break;

                        case KFilesInfo:
                            if (!TryReadFilesInfo(ref reader, out _, out _, out _))
                            {
                                return null;
                            }

                            break;

                        default:
                            return null;
                    }
                }
            }
            else
            {
                return null;
            }

            if (streams is null || streams.Value.PackSizes.Count == 0)
            {
                return null;
            }

            StreamsInfo info = streams.Value;
            var folders = new List<SevenZipHashFolder>(info.AllFolderCoders.Count);

            long packOffset = signatureOffset + SignatureSize + (long)info.PackPos;
            int packSizeIndex = 0;

            for (int i = 0; i < info.AllFolderCoders.Count; i++)
            {
                int packStreams = i < info.AllFolderPackStreamCount.Count ? info.AllFolderPackStreamCount[i] : 1;
                if (packStreams <= 0 || packSizeIndex + packStreams > info.PackSizes.Count)
                {
                    return null;
                }

                long packedSize = 0;
                for (int k = 0; k < packStreams; k++)
                {
                    packedSize += (long)info.PackSizes[packSizeIndex + k];
                }

                uint? crc = i < info.AllFolderFirstSubstreamCrc.Count ? info.AllFolderFirstSubstreamCrc[i] : null;
                if (crc is null && i < info.AllFolderCrc.Count)
                {
                    crc = info.AllFolderCrc[i];
                }

                ulong crcDataLength = i < info.AllFolderFirstSubstreamSize.Count
                    ? info.AllFolderFirstSubstreamSize[i]
                    : 0;

                folders.Add(new SevenZipHashFolder
                {
                    Coders = info.AllFolderCoders[i],
                    CoderUnpackSizes = info.AllFolderUnpackSizes[i],
                    PackedOffset = packOffset,
                    PackedSize = packedSize,
                    Crc32 = crc,
                    CrcDataLength = crcDataLength,
                });

                packOffset += packedSize;
                packSizeIndex += packStreams;
            }

            return new SevenZipHashLayout { IsEncodedHeader = encodedHeader, Folders = folders };
        }

        private static SevenZipStoreLayout? Parse(byte[] header, long signatureOffset)
        {
            var reader = new SpanReader(header);

            if (!reader.TryReadByte(out byte section) || section != KHeader)
            {
                // kEncodedHeader（0x17）等：需要解压/解密头部才能继续，不支持
                return null;
            }

            long packPos = 0;
            int packStreamCount = 0;
            ulong packSize = 0;

            int folderCount = 0;
            CoderInfo[] coders = [];
            ulong[] unpackSizes = [];
            bool chainIsAesThenCopy = false;
            bool chainIsAesFirst = false;
            int numUnpackStreams = 1;

            int fileCount = -1;
            bool firstEntryIsEmpty = false;
            string? entryName = null;

            bool reachedEnd = false;
            while (!reachedEnd && reader.TryReadByte(out section))
            {
                switch (section)
                {
                    case KEnd:
                        reachedEnd = true;
                        break;

                    case KMainStreamsInfo:
                        if (!TryReadStreamsInfo(ref reader, out StreamsInfo info))
                        {
                            return null;
                        }

                        packPos = (long)info.PackPos;
                        packStreamCount = info.PackSizes.Count;
                        packSize = info.PackSizes.Count > 0 ? info.PackSizes[0] : 0;
                        folderCount = info.FolderCount;
                        coders = info.FirstFolderCoders;
                        unpackSizes = info.FirstFolderUnpackSizes;
                        chainIsAesThenCopy = info.FirstFolderIsAesThenCopy;
                        chainIsAesFirst = info.FirstFolderIsAesFirst;

                        // kSubStreamsInfo 未出现时，每个 folder 默认 1 个子流
                        numUnpackStreams = info.NumUnpackStreams.Count > 0 ? info.NumUnpackStreams[0] : 1;
                        break;

                    case KAdditionalStreamsInfo:
                        // 与主数据无关，丢弃即可；仍要解析，否则定位不到后续段
                        if (!TryReadStreamsInfo(ref reader, out _))
                        {
                            return null;
                        }

                        break;

                    case KArchiveProperties:
                        if (!TrySkipProperties(ref reader))
                        {
                            return null;
                        }

                        break;

                    case KFilesInfo:
                        if (!TryReadFilesInfo(ref reader, out fileCount, out firstEntryIsEmpty, out entryName))
                        {
                            return null;
                        }

                        break;

                    default:
                        return null;
                }
            }

            if (!reachedEnd)
            {
                return null;
            }

            // 目标：单文件夹、单打包流、单文件，且编码链首是 AES
            if (folderCount != 1 || packStreamCount != 1 || fileCount != 1)
            {
                return null;
            }

            if (firstEntryIsEmpty || entryName is null || !chainIsAesFirst || coders.Length != 2)
            {
                return null;
            }

            if (coders[0].Properties is not { } aesProperties || unpackSizes.Length != 2 || numUnpackStreams != 1)
            {
                return null;
            }

            // 打包流必须落在 16 字节的整数倍上：AES-CBC 一定补零。
            // Copy 时它还必须正好等于「明文补齐后的长度」（多一位少一位都说明结构读错了）；
            // 压缩时打包长度与原文件大小无关，只校验对齐
            const int blockSize = SevenZipAesKeyDerivation.BlockSize;
            ulong contentSize = unpackSizes[1];

            if (chainIsAesThenCopy)
            {
                ulong expectedPackedSize = (contentSize + blockSize - 1) / blockSize * blockSize;
                if (packSize != expectedPackedSize)
                {
                    return null;
                }
            }

            if (packSize == 0 || packSize % blockSize != 0)
            {
                return null;
            }

            long packedOffset = signatureOffset + SignatureSize + packPos;
            if (packedOffset < 0)
            {
                return null;
            }

            return new SevenZipStoreLayout
            {
                AesProperties = aesProperties,
                PackedOffset = packedOffset,
                PackedSize = (long)packSize,
                EntryName = entryName,
                ContentMethod = coders[1].Method,
                ContentProperties = coders[1].Properties,
                ContentSize = contentSize,
            };
        }

        /// <summary>StreamsInfo 里与快速判错相关的部分（只保留第一个 folder 的细节）</summary>
        private struct StreamsInfo
        {
            public ulong PackPos;
            public List<ulong> PackSizes;
            public int FolderCount;
            public CoderInfo[] FirstFolderCoders;
            public ulong[] FirstFolderUnpackSizes;
            public bool FirstFolderIsAesThenCopy;

            /// <summary>第一个 folder 的链首是 AES（打包流先喂 AES）：能解密就知道密码对不对</summary>
            public bool FirstFolderIsAesFirst;

            public bool FirstFolderCrcDefined;
            public List<int> NumUnpackStreams;

            /// <summary>全部 folder 的 coder 链（在线共享要挑第一个加密 folder，可能在中间）</summary>
            public List<CoderInfo[]> AllFolderCoders;

            /// <summary>全部 folder 的 <c>CodersUnPackSize</c></summary>
            public List<ulong[]> AllFolderUnpackSizes;

            /// <summary>每个 folder 的链首是否为 AES</summary>
            public List<bool> AllFolderAesFirst;

            /// <summary>每个 folder 的 folder 级 CRC32；未定义时为 null（与 <see cref="AllFolderCoders"/> 同序）</summary>
            public List<uint?> AllFolderCrc;

            /// <summary>每个 folder 占用的打包流条数（一个 folder 可以吃掉多条打包流，导出时必须按累加计算偏移）</summary>
            public List<int> AllFolderPackStreamCount;

            /// <summary>每个 folder 第一个子流的解压后长度；子流数未知时与 folder 解压尺寸相同</summary>
            public List<ulong> AllFolderFirstSubstreamSize;

            /// <summary>每个 folder 第一个子流的 CRC32；未定义时为 null</summary>
            public List<uint?> AllFolderFirstSubstreamCrc;
        }

        /// <summary>一个 coder 的方法 ID 与属性（导出器需要按同一顺序解读 coder 链）</summary>
        internal readonly struct CoderInfo(byte[] method, byte[]? properties)
        {
            public byte[] Method { get; } = method;

            public byte[]? Properties { get; } = properties;
        }

        private static bool TryReadStreamsInfo(ref SpanReader reader, out StreamsInfo info)
        {
            info = new StreamsInfo
            {
                PackSizes = [],
                FirstFolderCoders = [],
                FirstFolderUnpackSizes = [],
                NumUnpackStreams = [],
                AllFolderCoders = [],
                AllFolderUnpackSizes = [],
                AllFolderAesFirst = [],
                AllFolderCrc = [],
                AllFolderPackStreamCount = [],
                AllFolderFirstSubstreamSize = [],
                AllFolderFirstSubstreamCrc = [],
            };

            while (reader.TryReadByte(out byte section))
            {
                switch (section)
                {
                    case KEnd:
                        // 可能整个 kSubStreamsInfo 段都不存在（单 folder 单子流时），
                        // 所以既要在这里兜底，也要在 kSubStreamsInfo 结束时兜底
                        FinalizeFirstSubstreamSizes(info);
                        return true;

                    case KPackInfo:
                        if (!TryReadPackInfo(ref reader, ref info))
                        {
                            return false;
                        }

                        break;

                    case KUnPackInfo:
                        if (!TryReadUnPackInfo(ref reader, ref info))
                        {
                            return false;
                        }

                        break;

                    case KSubStreamsInfo:
                        if (!TryReadSubStreamsInfo(ref reader, ref info))
                        {
                            return false;
                        }

                        break;

                    default:
                        return false;
                }
            }

            return false;
        }

        private static bool TryReadPackInfo(ref SpanReader reader, ref StreamsInfo info)
        {
            if (!reader.TryReadNumber(out ulong packPos) || !reader.TryReadNumber(out ulong count) || count > MaxFolders)
            {
                return false;
            }

            info.PackPos = packPos;
            for (ulong i = 0; i < count; i++)
            {
                info.PackSizes.Add(0);
            }

            while (reader.TryReadByte(out byte section))
            {
                switch (section)
                {
                    case KEnd:
                        return true;

                    case KSize:
                        for (int i = 0; i < info.PackSizes.Count; i++)
                        {
                            if (!reader.TryReadNumber(out ulong size))
                            {
                                return false;
                            }

                            info.PackSizes[i] = size;
                        }

                        break;

                    case KCRC:
                        if (!TrySkipDigests(ref reader, info.PackSizes.Count, out _))
                        {
                            return false;
                        }

                        break;

                    default:
                        return false;
                }
            }

            return false;
        }

        private static bool TryReadUnPackInfo(ref SpanReader reader, ref StreamsInfo info)
        {
            var folderCoders = new List<CoderInfo[]>();
            var folderChains = new List<bool>();
            var folderAesFirst = new List<bool>();
            var folderUnpackSizes = new List<ulong[]>();

            while (reader.TryReadByte(out byte section))
            {
                switch (section)
                {
                    case KEnd:
                        info.FolderCount = folderCoders.Count;
                        info.FirstFolderCoders = folderCoders.Count > 0 ? folderCoders[0] : [];
                        info.FirstFolderIsAesThenCopy = folderChains.Count > 0 && folderChains[0];
                        info.FirstFolderIsAesFirst = folderAesFirst.Count > 0 && folderAesFirst[0];
                        info.FirstFolderUnpackSizes = folderUnpackSizes.Count > 0 ? folderUnpackSizes[0] : [];
                        return true;

                    case KFolder:
                        {
                            if (!reader.TryReadNumber(out ulong folderCount) || folderCount > MaxFolders)
                            {
                                return false;
                            }

                            if (!reader.TryReadByte(out byte external) || external != 0)
                            {
                                // external == 1：folder 数据存在别处，不支持
                                return false;
                            }

                            for (ulong i = 0; i < folderCount; i++)
                            {
                                if (!TryReadFolder(ref reader, out CoderInfo[] folderCoderList, out bool isAesThenCopy, out bool isAesFirst, out int packedStreams))
                                {
                                    return false;
                                }

                                folderCoders.Add(folderCoderList);
                                folderChains.Add(isAesThenCopy);
                                folderAesFirst.Add(isAesFirst);
                                folderUnpackSizes.Add([]);
                                info.AllFolderCoders.Add(folderCoderList);
                                info.AllFolderUnpackSizes.Add([]);
                                info.AllFolderAesFirst.Add(isAesFirst);
                                info.AllFolderPackStreamCount.Add(packedStreams);
                                info.AllFolderCrc.Add(null);
                                info.AllFolderFirstSubstreamSize.Add(0);
                                info.AllFolderFirstSubstreamCrc.Add(null);
                            }

                            break;
                        }

                    case KCodersUnPackSize:
                        {
                            for (int f = 0; f < folderCoders.Count; f++)
                            {
                                int outStreams = folderCoders[f].Length;
                                var sizes = new ulong[outStreams];
                                for (int i = 0; i < outStreams; i++)
                                {
                                    if (!reader.TryReadNumber(out sizes[i]))
                                    {
                                        return false;
                                    }
                                }

                                folderUnpackSizes[f] = sizes;

                                if (f < info.AllFolderUnpackSizes.Count)
                                {
                                    info.AllFolderUnpackSizes[f] = sizes;
                                }
                            }

                            break;
                        }

                    case KCRC:
                        {
                            if (!TryReadDigests(ref reader, folderCoders.Count, out List<uint?> folderCrc))
                            {
                                return false;
                            }

                            if (folderCoders.Count > 0)
                            {
                                info.FirstFolderCrcDefined = folderCrc[0] is not null;
                            }

                            for (int f = 0; f < folderCrc.Count; f++)
                            {
                                if (f < info.AllFolderCrc.Count)
                                {
                                    info.AllFolderCrc[f] = folderCrc[f];
                                }
                            }

                            break;
                        }

                    default:
                        return false;
                }
            }

            return false;
        }

        /// <summary>
        /// 解析单个 folder 的 coder 列表、绑定对与打包流索引，并判断它是否恰为 [AES, Copy] 的直连链。
        /// 复杂 coder（多入多出）与 alternative methods 一律拒绝。
        /// </summary>
        private static bool TryReadFolder(ref SpanReader reader, out CoderInfo[] coders, out bool isAesThenCopy, out bool isAesFirst, out int packedStreamCount)
        {
            coders = [];
            isAesThenCopy = false;
            isAesFirst = false;
            packedStreamCount = 0;

            if (!reader.TryReadNumber(out ulong numCoders) || numCoders == 0 || numCoders > MaxCoders)
            {
                return false;
            }

            coders = new CoderInfo[numCoders];
            int totalInStreams = 0;
            int totalOutStreams = 0;

            for (int i = 0; i < coders.Length; i++)
            {
                if (!reader.TryReadByte(out byte flags))
                {
                    return false;
                }

                int methodSize = flags & 0x0F;
                if (methodSize == 0 || (flags & 0x10) != 0 || (flags & 0x80) != 0)
                {
                    // methodSize == 0 → 复杂 coder 的位掩码形式；
                    // bit4 → 多入多出；bit7 → alternative methods
                    return false;
                }

                if (!reader.TrySlice(methodSize, out ReadOnlySpan<byte> method))
                {
                    return false;
                }

                byte[]? properties = null;
                if ((flags & 0x20) != 0)
                {
                    if (!reader.TryReadNumber(out ulong propertiesSize) || propertiesSize > 1024)
                    {
                        return false;
                    }

                    if (!reader.TrySlice((int)propertiesSize, out ReadOnlySpan<byte> rawProperties))
                    {
                        return false;
                    }

                    properties = rawProperties.ToArray();
                }

                coders[i] = new CoderInfo(method.ToArray(), properties);
                totalInStreams++;
                totalOutStreams++;
            }

            // 绑定对：把某个 coder 的输出接到另一个 coder 的输入
            int bindPairCount = totalOutStreams - 1;
            int firstBindIn = -1;
            int firstBindOut = -1;
            for (int i = 0; i < bindPairCount; i++)
            {
                if (!reader.TryReadNumber(out ulong inIndex) || !reader.TryReadNumber(out ulong outIndex))
                {
                    return false;
                }

                if (i == 0)
                {
                    firstBindIn = (int)inIndex;
                    firstBindOut = (int)outIndex;
                }
            }

            // 打包流数为 1 时索引由约束推导，不占字节；多个时显式列出（每项一个 vint，不是每项一个字节）
            int folderPackedStreamCount = totalInStreams - bindPairCount;
            if (folderPackedStreamCount <= 0)
            {
                return false;
            }

            if (folderPackedStreamCount > 1)
            {
                for (int i = 0; i < folderPackedStreamCount; i++)
                {
                    if (!reader.TryReadNumber(out _))
                    {
                        return false;
                    }
                }
            }

            packedStreamCount = folderPackedStreamCount;

            // 只认「两个简单 coder，且第 2 个的输入来自第 1 个的输出」：
            // 这样唯一的未绑定输入是 coder[0]，即打包流先喂 AES、AES 的输出再喂 Copy
            bool aesIsFirst = firstBindIn == 1 && firstBindOut == 0;

            isAesThenCopy = coders.Length == 2
                && aesIsFirst
                && coders[0].Method.AsSpan().SequenceEqual(AesMethodId)
                && coders[1].Method.Length == 1
                && coders[1].Method[0] == CopyMethodId
                && coders[0].Properties is not null;

            // 链首是 AES 即可（后面接 Copy / LZMA2 / BZip2 都行）：在线共享只需要能派生密钥
            isAesFirst = coders.Length == 2
                && aesIsFirst
                && coders[0].Method.AsSpan().SequenceEqual(AesMethodId)
                && coders[0].Properties is not null;

            return true;
        }

        private static bool TryReadSubStreamsInfo(ref SpanReader reader, ref StreamsInfo info)
        {
            while (reader.TryReadByte(out byte section))
            {
                switch (section)
                {
                    case KEnd:
                        FinalizeFirstSubstreamSizes(info);
                        return true;

                    case KNumUnPackStream:
                        {
                            for (int i = 0; i < info.FolderCount; i++)
                            {
                                if (!reader.TryReadNumber(out ulong value) || value > int.MaxValue)
                                {
                                    return false;
                                }

                                info.NumUnpackStreams.Add((int)value);
                            }

                            break;
                        }

                    case KSize:
                        {
                            // 只有子流数 > 1 的 folder 才有条目，且每个只写 n-1 个（最后一个由 folder 大小推出）。
                            // 每个尺寸是一个 vint：不能按条目数跳字节（9F 40 这种两字节编码会立刻错位）
                            for (int i = 0; i < info.FolderCount; i++)
                            {
                                int streams = StreamsInFolder(info, i);
                                ulong folderTotal = 0;
                                if (i < info.AllFolderUnpackSizes.Count && info.AllFolderUnpackSizes[i].Length > 0)
                                {
                                    folderTotal = info.AllFolderUnpackSizes[i][^1];
                                }

                                // 子流数为 1 时，唯一子流就是整个 folder
                                ulong first = folderTotal;
                                if (streams > 1)
                                {
                                    if (!reader.TryReadNumber(out first))
                                    {
                                        return false;
                                    }

                                    for (int k = 1; k < streams - 1; k++)
                                    {
                                        if (!reader.TryReadNumber(out _))
                                        {
                                            return false;
                                        }
                                    }
                                }

                                if (i < info.AllFolderFirstSubstreamSize.Count)
                                {
                                    info.AllFolderFirstSubstreamSize[i] = first;
                                }
                            }

                            break;
                        }

                    case KCRC:
                        {
                            // 摘要数：子流数为 1 且 folder 级 CRC 已定义的 folder 不重复存
                            var slots = new List<(int Folder, int Index)>();
                            for (int i = 0; i < info.FolderCount; i++)
                            {
                                int streams = StreamsInFolder(info, i);
                                bool folderCrcDefined = i < info.AllFolderCrc.Count && info.AllFolderCrc[i] is not null;
                                if (streams == 1 && folderCrcDefined)
                                {
                                    continue;
                                }

                                for (int s = 0; s < streams; s++)
                                {
                                    slots.Add((i, s));
                                }
                            }

                            if (!TryReadDigests(ref reader, slots.Count, out List<uint?> crcs))
                            {
                                return false;
                            }

                            for (int k = 0; k < slots.Count; k++)
                            {
                                if (slots[k].Index != 0)
                                {
                                    continue;
                                }

                                if (slots[k].Folder < info.AllFolderFirstSubstreamCrc.Count)
                                {
                                    info.AllFolderFirstSubstreamCrc[slots[k].Folder] = crcs[k];
                                }
                            }

                            break;
                        }

                    default:
                        return false;
                }
            }

            return false;
        }

        private static int StreamsInFolder(StreamsInfo info, int folderIndex) =>
            folderIndex < info.NumUnpackStreams.Count ? info.NumUnpackStreams[folderIndex] : 1;

        /// <summary>
        /// 补齐第一个子流的长度。
        /// <para>
        /// <c>kSize</c> 段<b>只在子流数 &gt; 1 时出现</b>：子流数为 1 时「第一个子流」就是整个 folder，
        /// 尺寸由 <c>CodersUnPackSize</c> 给出，不会写进字节流。所以读不到 <c>kSize</c> 不代表没有尺寸，
        /// 而是要用 folder 的解压尺寸兜底——忘了这一步，单文件夹归档的 CRC 覆盖长度会恒为 0，
        /// 导出器就会把「完全正常」的归档判成缺校验值。
        /// </para>
        /// </summary>
        private static void FinalizeFirstSubstreamSizes(StreamsInfo info)
        {
            for (int i = 0; i < info.AllFolderFirstSubstreamSize.Count; i++)
            {
                if (info.AllFolderFirstSubstreamSize[i] != 0)
                {
                    continue;
                }

                if (i < info.AllFolderUnpackSizes.Count && info.AllFolderUnpackSizes[i].Length > 0)
                {
                    info.AllFolderFirstSubstreamSize[i] = info.AllFolderUnpackSizes[i][^1];
                }
            }
        }

        private static bool TryReadFilesInfo(
            ref SpanReader reader,
            out int fileCount,
            out bool firstEntryIsEmpty,
            out string? entryName)
        {
            fileCount = -1;
            firstEntryIsEmpty = false;
            entryName = null;

            if (!reader.TryReadNumber(out ulong count) || count > 1_000_000)
            {
                return false;
            }

            fileCount = (int)count;

            while (reader.TryReadByte(out byte property))
            {
                if (property == KEnd)
                {
                    return true;
                }

                if (!reader.TryReadNumber(out ulong size) || size > MaxHeaderSize)
                {
                    return false;
                }

                if (!reader.TrySlice((int)size, out ReadOnlySpan<byte> payload))
                {
                    return false;
                }

                switch (property)
                {
                    case KEmptyStream:
                        // 位图 MSB 优先：最高位对应第 0 个条目
                        firstEntryIsEmpty = payload.Length > 0 && (payload[0] & 0x80) != 0;
                        break;

                    case KName:
                        if (!TryReadFirstEntryName(payload, out entryName))
                        {
                            return false;
                        }

                        break;
                }
            }

            return false;
        }

        /// <summary>从 kName 属性里取第一个名字；UTF-16LE、以 0x0000 结尾</summary>
        private static bool TryReadFirstEntryName(ReadOnlySpan<byte> payload, out string? name)
        {
            name = null;

            if (payload.Length < 1 || payload[0] != 0)
            {
                // external == 1：名字存在别处，不支持
                return false;
            }

            ReadOnlySpan<byte> names = payload[1..];
            int end = 0;
            while (end + 1 < names.Length && !(names[end] == 0 && names[end + 1] == 0))
            {
                end += 2;
            }

            if (end == 0)
            {
                return false;
            }

            name = Encoding.Unicode.GetString(names[..end]);
            return true;
        }

        /// <summary>
        /// 跳过摘要表：先一个「是否全部定义」标记，未全定义时再跟一个位图，
        /// 然后每个已定义的条目 4 字节 CRC。<paramref name="firstDefined"/> 报告第 0 个条目是否已定义。
        /// </summary>
        private static bool TrySkipDigests(ref SpanReader reader, int count, out bool firstDefined)
        {
            firstDefined = false;

            if (count <= 0)
            {
                return true;
            }

            if (!reader.TryReadByte(out byte allAreDefined))
            {
                return false;
            }

            int defined = count;
            if (allAreDefined == 0)
            {
                int bitmapSize = (count + 7) / 8;
                if (!reader.TrySlice(bitmapSize, out ReadOnlySpan<byte> bitmap))
                {
                    return false;
                }

                defined = 0;
                for (int i = 0; i < count; i++)
                {
                    if ((bitmap[i >> 3] & (0x80 >> (i & 7))) != 0)
                    {
                        defined++;
                    }
                }

                firstDefined = (bitmap[0] & 0x80) != 0;
            }
            else
            {
                firstDefined = true;
            }

            return reader.TrySkip(defined * sizeof(uint));
        }

        /// <summary>
        /// 读出摘要表（与 <see cref="TrySkipDigests"/> 同一编码，但保留 CRC 值）。
        /// 未定义的条目在结果里是 <see langword="null"/>——「没存 CRC」与「CRC 恰好是 0」必须区分，
        /// 否则导出器会把缺校验值的 folder 当成可用。
        /// </summary>
        private static bool TryReadDigests(ref SpanReader reader, int count, out List<uint?> values)
        {
            values = new List<uint?>(Math.Max(0, count));

            if (count <= 0)
            {
                return true;
            }

            if (!reader.TryReadByte(out byte allAreDefined))
            {
                return false;
            }

            bool[] defined = new bool[count];
            if (allAreDefined == 0)
            {
                int bitmapSize = (count + 7) / 8;
                if (!reader.TrySlice(bitmapSize, out ReadOnlySpan<byte> bitmap))
                {
                    return false;
                }

                for (int i = 0; i < count; i++)
                {
                    defined[i] = (bitmap[i >> 3] & (0x80 >> (i & 7))) != 0;
                }
            }
            else
            {
                Array.Fill(defined, true);
            }

            for (int i = 0; i < count; i++)
            {
                if (!defined[i])
                {
                    values.Add(null);
                    continue;
                }

                if (!reader.TrySlice(sizeof(uint), out ReadOnlySpan<byte> raw))
                {
                    return false;
                }

                values.Add(BinaryPrimitives.ReadUInt32LittleEndian(raw));
            }

            return true;
        }

        private static bool TrySkipProperties(ref SpanReader reader)
        {
            while (reader.TryReadByte(out byte property))
            {
                if (property == KEnd)
                {
                    return true;
                }

                if (!reader.TryReadNumber(out ulong size) || size > MaxHeaderSize)
                {
                    return false;
                }

                if (!reader.TrySkip((int)size))
                {
                    return false;
                }
            }

            return false;
        }

        private static bool TryReadExactly(Stream stream, byte[] buffer) =>
            stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false) == buffer.Length;

        /// <summary>7z 头部字节流上的顺序读取器</summary>
        private ref struct SpanReader
        {
            private readonly byte[] _data;
            private int _position;

            public SpanReader(byte[] data, int start = 0)
            {
                _data = data;
                _position = start;
            }

            public bool TryReadByte(out byte value)
            {
                if (_position >= _data.Length)
                {
                    value = 0;
                    return false;
                }

                value = _data[_position++];
                return true;
            }

            /// <summary>
            /// 7z 的变长整数：首字节从高位起每遇到 1 就多读一个字节，
            /// 遇到第一个 0 后用该位以下的剩余位作为最高一段。
            /// </summary>
            public bool TryReadNumber(out ulong value)
            {
                value = 0;

                if (!TryReadByte(out byte first))
                {
                    return false;
                }

                byte mask = 0x80;
                for (int i = 0; i < 8; i++)
                {
                    if ((first & mask) == 0)
                    {
                        value |= (ulong)(first & (mask - 1)) << (8 * i);
                        return true;
                    }

                    if (!TryReadByte(out byte next))
                    {
                        return false;
                    }

                    value |= (ulong)next << (8 * i);
                    mask >>= 1;
                }

                return true;
            }

            public bool TrySlice(int count, out ReadOnlySpan<byte> value)
            {
                if (count < 0 || count > _data.Length - _position)
                {
                    value = default;
                    return false;
                }

                value = _data.AsSpan(_position, count);
                _position += count;
                return true;
            }

            public bool TrySkip(int count) => TrySlice(count, out _);
        }
    }

    /// <summary>单个 folder 的导出信息</summary>
    internal sealed class SevenZipHashFolder
    {
        /// <summary>coder 链（顺序即数据流经过的顺序）</summary>
        public required SevenZipHeaderReader.CoderInfo[] Coders { get; init; }

        /// <summary>每个 coder 输出的解压后长度（与本 folder 的 coder 链同序）</summary>
        public required ulong[] CoderUnpackSizes { get; init; }

        /// <summary>打包流在文件中的绝对偏移</summary>
        public required long PackedOffset { get; init; }

        /// <summary>本 folder 占用的打包流总长度</summary>
        public required long PackedSize { get; init; }

        /// <summary>可用于校验的 CRC32；未定义时为 <see langword="null"/></summary>
        public required uint? Crc32 { get; init; }

        /// <summary>这个 CRC 覆盖的解压后字节数（首个子流长度）</summary>
        public required ulong CrcDataLength { get; init; }
    }

    /// <summary>7z 归档里可导出的 folder 集合</summary>
    internal sealed class SevenZipHashLayout
    {
        /// <summary>是否为编码头形态（<c>-mhe</c> 或头被压缩）：此时唯一的 folder 就是头本身</summary>
        public required bool IsEncodedHeader { get; init; }

        /// <summary>全部 folder（顺序与归档中的顺序一致，偏移已换算成文件绝对位置）</summary>
        public required List<SevenZipHashFolder> Folders { get; init; }
    }
}
