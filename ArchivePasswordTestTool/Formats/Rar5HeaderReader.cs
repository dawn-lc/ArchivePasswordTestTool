namespace ArchivePasswordTestTool
{
    /// <summary>RAR5 头块（<c>HEAD_*</c>）的通用解析结果</summary>
    internal readonly struct Rar5Header
    {
        /// <summary>头类型：<c>HEAD_MAIN = 1</c> / <c>HEAD_FILE = 2</c> / <c>HEAD_CRYPT = 4</c> / <c>HEAD_END = 5</c></summary>
        public required byte Type { get; init; }

        /// <summary>整块字节（4 字节 CRC + 长度 vint + 头体），可直接拼进材料</summary>
        public required byte[] Raw { get; init; }

        /// <summary>头体（不含 4 字节 CRC 与长度 vint）</summary>
        public required byte[] Body { get; init; }

        /// <summary>extra 区字节（<c>HFL_EXTRA</c> 未置时为空）</summary>
        public required byte[] Extra { get; init; }

        public required bool HasDataSize { get; init; }

        public required long DataSize { get; init; }

        /// <summary>整块长度（CRC + 长度字段 + 头体），不含数据区</summary>
        public required long TotalSize { get; init; }
    }

    /// <summary>
    /// RAR5 加密参数。哈希导出与在线共享材料都要它，因此从归档里读一次就够。
    /// <para>
    /// <b>两种布局必须分开：</b>
    /// <c>HEAD_CRYPT</c>（头加密）头体是 <c>version flags kdfCount salt(16) [pswCheck(8) + csum(4)]</c>，<b>没有 IV</b>；
    /// 文件头的加密记录（extra 类型 <c>0x01</c>，<c>-p</c> 只加密数据）在 salt 之后<b>多 16 字节 IV</b>。
    /// 把两者当成同一种布局，就会在仅数据加密的归档上把 IV 的前 8 字节读成密码校验值——
    /// 恰好都能通过长度校验，于是错得很安静。
    /// </para>
    /// <para>
    /// 密码校验值的算法是 <c>HMAC-SHA256(派生密钥, IV)</c> 的前 8 字节；头加密时 IV 不存在，按 16 个零字节参与计算。
    /// </para>
    /// </summary>
    internal readonly struct Rar5CryptParameters
    {
        /// <summary>16 字节盐</summary>
        public required byte[] Salt { get; init; }

        /// <summary>KDF 迭代次数的以 2 为底的对数（RAR5 上限 24）</summary>
        public required int KdfCount { get; init; }

        /// <summary>16 字节 IV；头加密时为全零（归档里没有这个字段）</summary>
        public required byte[] Iv { get; init; }

        /// <summary>8 字节密码校验值；<c>flags</c> 未置 <c>0x01</c> 时不存在</summary>
        public required byte[] PswCheck { get; init; }

        /// <summary>是否带密码校验值（不带时只能靠解数据校验，不能导出 hashcat 串）</summary>
        public bool HasPswCheck => PswCheck.Length > 0;
    }

    /// <summary>
    /// RAR5 头块读取：vint 解码、头块切分、加密参数提取。
    /// <para>
    /// 从 <see cref="ProofMaterialReader"/> 抽出，因为「在线共享材料」与「hashcat hash 导出」都要按同一套字节规则走一遍头部；
    /// 两份实现必然会在某次格式细节修正时分叉，而分叉的表现是「材料能提、hash 算不出」这类难以定位的错。
    /// </para>
    /// </summary>
    internal static class Rar5HeaderReader
    {
        /// <summary>RAR5 签名</summary>
        public static readonly byte[] Signature = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];

        public const byte HeadEnd = 5;
        public const byte HeadMain = 1;
        public const byte HeadFile = 2;
        public const byte HeadCrypt = 4;

        /// <summary>加密记录里的 salt 长度</summary>
        public const int CryptSaltSize = 16;

        /// <summary>密码校验值长度</summary>
        public const int CryptPswCheckSize = 8;

        /// <summary>密码校验值的 4 字节校验和</summary>
        public const int CryptCsumSize = 4;

        /// <summary>加密记录里的 <c>kdfCount</c> 上限（与服务端同一常量）</summary>
        public const int MaxKdfCount = 24;

        /// <summary>单个头部的合理长度上限（防御畸形文件把窗口撑爆）</summary>
        private const int MaxHeaderSize = 0x10000;

        /// <summary>
        /// 从归档里读出 RAR5 加密参数。头加密时读 <c>HEAD_CRYPT</c>，只加密数据时读文件头的加密记录。
        /// 读不到（未加密 / 结构异常 / 没有校验值）时返回 <see langword="false"/>。
        /// </summary>
        public static bool TryReadCryptParameters(Stream stream, long signatureOffset, out Rar5CryptParameters parameters)
        {
            parameters = default;

            long position = signatureOffset + Signature.Length;

            for (int guard = 0; guard < 64; guard++)
            {
                if (position >= stream.Length)
                {
                    return false;
                }

                long headerStart = position;
                if (!TryReadHeader(stream, headerStart, out Rar5Header header))
                {
                    return false;
                }

                switch (header.Type)
                {
                    case HeadCrypt:
                        return TryParseCryptBody(header.Body, hasIv: false, out parameters);

                    case HeadFile:
                        if (TryFindCryptRecord(header.Extra, out parameters))
                        {
                            return true;
                        }

                        position = headerStart + header.TotalSize + header.DataSize;
                        break;

                    case HeadEnd:
                        return false;

                    default:
                        position = headerStart + header.TotalSize + header.DataSize;
                        break;
                }
            }

            return false;
        }

        /// <summary>
        /// 解析加密记录的头体，提取盐 / KDF 次数 / IV / 密码校验值。
        /// <para>
        /// 返回值只表示<b>结构是否合法</b>，不要求一定带 <c>pswCheck</c>：RAR5 允许 <c>flags</c> 的 <c>0x01</c> 位不置位
        /// （此时没有密码校验值，只能靠解开数据判错）。调用方要用 <see cref="Rar5CryptParameters.HasPswCheck"/>
        /// 自己区分「能不能只靠 KDF 校验密码」——这两件事的语义必须分开，混在一起会让「结构合法但无校验值」被误判成结构错误。
        /// </para>
        /// </summary>
        /// <param name="body">加密记录头体</param>
        /// <param name="hasIv">文件加密记录在 salt 之后还有 16 字节 IV；<c>HEAD_CRYPT</c> 没有</param>
        public static bool TryParseCryptBody(byte[] body, bool hasIv, out Rar5CryptParameters parameters)
        {
            parameters = default;

            int cursor = 0;
            if (!TryReadVint(body, ref cursor, out ulong version) || version > 0xFF)
            {
                return false;
            }

            if (!TryReadVint(body, ref cursor, out ulong flags) || flags > 0xFF)
            {
                return false;
            }

            if (cursor >= body.Length)
            {
                return false;
            }

            byte kdfCount = body[cursor++];
            if (kdfCount > MaxKdfCount)
            {
                return false;
            }

            bool hasPswCheck = (flags & 0x01) != 0;
            int required = CryptSaltSize
                + (hasIv ? CryptSaltSize : 0)
                + (hasPswCheck ? CryptPswCheckSize + CryptCsumSize : 0);

            if (cursor + required > body.Length)
            {
                return false;
            }

            byte[] salt = body.AsSpan(cursor, CryptSaltSize).ToArray();
            cursor += CryptSaltSize;

            byte[] iv = hasIv
                ? body.AsSpan(cursor, CryptSaltSize).ToArray()
                : new byte[CryptSaltSize];

            if (hasIv)
            {
                cursor += CryptSaltSize;
            }

            byte[] pswCheck = hasPswCheck
                ? body.AsSpan(cursor, CryptPswCheckSize).ToArray()
                : [];

            parameters = new Rar5CryptParameters
            {
                Salt = salt,
                KdfCount = kdfCount,
                Iv = iv,
                PswCheck = pswCheck,
            };

            return true;
        }

        /// <summary>
        /// 在文件头的 extra 区里找加密记录（类型 <c>0x01</c>）。
        /// extra 是 TLV 序列：每条 <c>size(vint)</c> <c>+ type(vint) + 内容</c>。
        /// <para>
        /// <b><c>size</c> 从 <c>type</c> 字段算起，不含 <c>size</c> 字段自身</b>——这一点用真实 WinRAR 7.21
        /// 的样本标定过：一份 <c>-ma5 -p -m0</c> 归档的 extra 是
        /// <c>30 01 00 03 0f &lt;salt16&gt; &lt;iv16&gt; &lt;pswCheck8&gt; &lt;csum4&gt;</c>，
        /// 首字节 <c>0x30 = 48</c> 恰好等于「type 到 csum」的长度（1+1+1+1+16+16+8+4），而整个 extra 区是 60 字节
        /// （后面还有一条 11 字节的记录）。按「包含自身」解读会少算 1 字节，让 body 差一位——
        /// 差一位恰好能通过旧的宽松校验，却会读出错位的盐与 IV。
        /// </para>
        /// </summary>
        public static bool TryFindCryptRecord(byte[] extra, out Rar5CryptParameters parameters)
        {
            parameters = default;

            int cursor = 0;
            while (cursor < extra.Length)
            {
                if (!TryReadVint(extra, ref cursor, out ulong size)
                    || size == 0
                    || size > (ulong)(extra.Length - cursor))
                {
                    return false;
                }

                // size 不计 size 字段自身的字节数
                int recordEnd = cursor + (int)size;

                if (!TryReadVint(extra, ref cursor, out ulong recordType))
                {
                    return false;
                }

                if (recordType == 0x01)
                {
                    // 文件加密记录：salt 之后多一个 IV
                    return TryParseCryptBody(extra[cursor..recordEnd], hasIv: true, out parameters);
                }

                cursor = recordEnd;
            }

            return false;
        }

        /// <summary>读一个头块：4 字节 CRC + 长度 vint + 头体；越界或结构不符时返回 false</summary>
        public static bool TryReadHeader(Stream stream, long headerStart, out Rar5Header header)
        {
            header = default;

            // 先读 7 字节：4 字节 CRC + 至少 1 字节长度 + 至少 2 字节（类型、flags）
            if (!TryReadHeaderBytes(stream, headerStart, 7, out byte[] probe))
            {
                return false;
            }

            int cursor = 4;
            if (!TryReadVint(probe, ref cursor, out ulong blockSize) || blockSize == 0 || blockSize > MaxHeaderSize)
            {
                return false;
            }

            int sizeBytes = cursor - 4;
            long totalSize = 4L + sizeBytes + (long)blockSize;
            if (totalSize > MaxHeaderSize + 16 || headerStart + totalSize > stream.Length)
            {
                return false;
            }

            byte[] raw = ReadExactly(stream, headerStart, (int)totalSize);
            if (raw.Length != totalSize)
            {
                return false;
            }

            byte[] body = raw[(4 + sizeBytes)..];
            int bodyCursor = 0;
            if (!TryReadVint(body, ref bodyCursor, out ulong type) || type > byte.MaxValue)
            {
                return false;
            }

            if (!TryReadVint(body, ref bodyCursor, out ulong flags))
            {
                return false;
            }

            ulong extraSize = 0;
            if ((flags & 0x0001) != 0 && !TryReadVint(body, ref bodyCursor, out extraSize))
            {
                return false;
            }

            ulong dataSize = 0;
            if ((flags & 0x0002) != 0 && !TryReadVint(body, ref bodyCursor, out dataSize))
            {
                return false;
            }

            byte[] extra = [];
            if (extraSize > 0)
            {
                if (extraSize > (ulong)body.Length)
                {
                    return false;
                }

                extra = body[(body.Length - (int)extraSize)..];
            }

            header = new Rar5Header
            {
                Type = (byte)type,
                Raw = raw,
                Body = body,
                Extra = extra,
                HasDataSize = (flags & 0x0002) != 0,
                DataSize = (long)dataSize,
                TotalSize = totalSize,
            };

            return true;
        }

        /// <summary>RAR5 的变长整数：低位在前，每字节最高位是继续标志（与小端补齐的字节序一致）</summary>
        public static bool TryReadVint(byte[] source, ref int cursor, out ulong value)
        {
            value = 0;
            int shift = 0;

            while (cursor < source.Length)
            {
                byte current = source[cursor++];
                value |= (ulong)(current & 0x7F) << shift;

                if ((current & 0x80) == 0)
                {
                    return true;
                }

                shift += 7;
                if (shift > 63)
                {
                    return false;
                }
            }

            return false;
        }

        /// <summary>在指定偏移读出恰好 <paramref name="count"/> 字节；不足时返回实际读到的部分</summary>
        public static byte[] ReadExactly(Stream stream, long offset, int count)
        {
            if (count <= 0 || offset < 0 || offset >= stream.Length)
            {
                return [];
            }

            count = (int)Math.Min(count, stream.Length - offset);
            byte[] buffer = new byte[count];
            stream.Position = offset;

            int total = 0;
            while (total < count)
            {
                int read = stream.Read(buffer, total, count - total);
                if (read <= 0)
                {
                    break;
                }

                total += read;
            }

            return total == count ? buffer : buffer[..total];
        }

        private static bool TryReadHeaderBytes(Stream stream, long offset, int count, out byte[] bytes)
        {
            bytes = ReadExactly(stream, offset, count);
            return bytes.Length == count;
        }
    }
}
