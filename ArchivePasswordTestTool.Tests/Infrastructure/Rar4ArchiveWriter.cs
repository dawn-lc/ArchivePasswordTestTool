using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 合成 RAR4（WinRAR -ma4）存档，仅供测试使用。
/// <para>
/// 「快速判错」的正确性必须有一个**已知密码**的 RAR4 存档才能验证，而托管 CI 上没有 WinRAR（闭源付费软件），
/// 所以这里直接按格式合成。RAR5 的对应实现见 <see cref="Rar5ArchiveWriter"/>。
/// </para>
/// <para>
/// 关键点：这里用生产代码的 <see cref="Rar4KeyDerivation"/> 派生密钥并加密。
/// 若该 KDF 与真实 RAR4 算法有任何偏差，7-Zip 将无法解开本函数生成的存档——
/// 因此「用主程序/7-Zip 解开合成存档」这一断言同时反向验证了 KDF 实现。
/// 存档未压缩（method 0x30），与真实快速判错的目标场景一致。
/// </para>
/// </summary>
internal static class Rar4ArchiveWriter
{
    private const byte MainHeadType = 0x73;
    private const byte FileHeadType = 0x74;
    private const byte EndHeadType = 0x7B;

    private const ushort LhdPassword = 0x0004;
    private const ushort LhdSalt = 0x0400;

    /// <summary>文件/服务头标志 <c>LHD_LONG_BLOCK</c>：真实归档的文件头都会置位</summary>
    private const ushort LhdLongBlock = 0x8000;

    /// <summary>主头标志 <c>MHD_PASSWORD</c>：置位表示主头之后的全部头部都被加密（WinRAR 的 <c>-hp</c>）</summary>
    private const ushort MhdPassword = 0x0080;

    /// <summary>
    /// 结束头标志。WinRAR 实际写出的是 <c>0x4000</c>，而这个值决定了结束头的 <c>HEAD_CRC</c>——
    /// hashcat 的 <c>-m 12500</c> 把「结束头解密后的 16 字节」写死为 <c>c4 3d 7b 00 40 07 00 …</c>，
    /// 写 0 会让合成的样本永远对不上 hashcat 的期望值。
    /// </summary>
    private const ushort EndHeaderFlags = 0x4000;

    private const byte UnpackVersion = 29;
    private const byte MethodStored = 0x30;

    /// <summary>RAR 的 <c>METHOD</c> 字节：<c>0x33</c> = Normal 压缩（对应 hashcat <c>-m 23800</c>）</summary>
    private const byte MethodCompressed = 0x33;

    /// <summary>
    /// 生成一个「单文件 + 仅数据加密 + <c>METHOD = 0x33</c>」的 RAR4 <b>头部探针</b>，对应 hashcat <c>-m 23800</c>。
    /// <para>
    /// <b>它不是可解归档。</b>RAR 的 <c>0x31–0x35</c> 是私有压缩算法（UnRAR 只有解压器、没有压缩器），
    /// 这里用 Deflate 填充数据区仅仅是为了让头部字段（<c>PACK_SIZE &lt; UNP_SIZE</c>、<c>METHOD = 0x33</c>）成立——
    /// 7-Zip 尝试解压会报 <c>Data Error in encrypted file</c>，这一点已实测确认。
    /// 因此本方法只能用来验证「导出器对压缩条目选对了 hashcat 模式且字段布局无误」，
    /// 绝不能当成「23800 可解样本」使用。
    /// </para>
    /// </summary>
    /// <param name="path">输出路径</param>
    /// <param name="entryName">归档内文件名</param>
    /// <param name="plaintext">名义上的原始内容（只用于算 CRC 与 <c>UNP_SIZE</c>）</param>
    /// <param name="password">密码</param>
    /// <param name="salt">8 字节盐</param>
    public static void CreateCompressedProbeEncrypted(string path, string entryName, byte[] plaintext, string password, byte[] salt)
    {
        byte[] packed = Deflate(plaintext);
        if (packed.Length >= plaintext.Length)
        {
            throw new InvalidOperationException("明文不可压缩：请换用可压缩的样本内容。");
        }

        byte[] cipher = Encrypt(packed, PasswordBytes(password), salt);
        byte[] fileHeader = BuildFileHeader(entryName, plaintext, cipher, salt, MethodCompressed);

        using var output = File.Create(path);
        WriteArchive(output, fileHeader, cipher);
    }

    /// <summary>
    /// 生成一个「单文件 + 不加密 + 存储模式」的 RAR4 存档，用于验证「未加密必须拒绝导出」。
    /// </summary>
    public static void CreateStored(string path, string entryName, byte[] plaintext)
    {
        byte[] fileHeader = BuildFileHeader(entryName, plaintext, plaintext, salt: [], MethodStored);

        using var output = File.Create(path);
        WriteArchive(output, fileHeader, plaintext);
    }

    /// <summary>
    /// 向已有存档追加一个「仅数据加密 + 存储模式」的条目。
    /// <para>
    /// 追加时必须先抹掉末尾的结束头（<c>HEAD_TYPE = 0x7B</c>，固定 7 字节），
    /// 否则新头会被读取方当成结束头之后的垃圾数据而忽略。
    /// </para>
    /// </summary>
    public static void AppendStoredEncrypted(string path, string entryName, byte[] plaintext, string password, byte[] salt)
    {
        byte[] existing = File.ReadAllBytes(path);
        const int EndHeaderSize = 7;
        if (existing.Length <= EndHeaderSize || existing[^5] != EndHeadType)
        {
            throw new InvalidOperationException("目标存档没有以结束头结尾，无法追加。");
        }

        byte[] cipher = Encrypt(plaintext, PasswordBytes(password), salt);
        byte[] fileHeader = BuildFileHeader(entryName, plaintext, cipher, salt, MethodStored);

        using var output = File.Create(path);
        output.Write(existing, 0, existing.Length - EndHeaderSize);
        output.Write(fileHeader);
        output.Write(cipher);
        output.Write(BuildEndHeader());
    }

    /// <summary>写出「签名 + 主头 + 文件头 + 数据 + 结束头」</summary>
    private static void WriteArchive(Stream output, byte[] fileHeader, byte[] data)
    {
        output.Write(Rar4Signature);

        byte[] mainHeader = new byte[13];
        mainHeader[2] = MainHeadType;
        BinaryPrimitives.WriteUInt16LittleEndian(mainHeader.AsSpan(5), (ushort)mainHeader.Length);
        WriteHeadCrc(mainHeader);
        output.Write(mainHeader);

        output.Write(fileHeader);
        output.Write(data);
        output.Write(BuildEndHeader());
    }

    private static byte[] BuildEndHeader()
    {
        byte[] endHeader = new byte[7];
        endHeader[2] = EndHeadType;
        BinaryPrimitives.WriteUInt16LittleEndian(endHeader.AsSpan(3), EndHeaderFlags);
        BinaryPrimitives.WriteUInt16LittleEndian(endHeader.AsSpan(5), (ushort)endHeader.Length);
        WriteHeadCrc(endHeader);
        return endHeader;
    }

    /// <summary>
    /// 构造一个文件头。加密条目带 <c>LHD_PASSWORD | LHD_SALT</c> 并在名字之后追加 8 字节盐；
    /// 未加密条目两者都不带，头长度相应少 8 字节。
    /// </summary>
    private static byte[] BuildFileHeader(string entryName, byte[] plaintext, byte[] data, byte[] salt, byte method)
    {
        bool encrypted = salt.Length > 0;
        if (encrypted && salt.Length != Rar4KeyDerivation.SaltSize)
        {
            throw new ArgumentException($"盐必须为 {Rar4KeyDerivation.SaltSize} 字节", nameof(salt));
        }

        byte[] name = Encoding.ASCII.GetBytes(entryName);
        int fileHeaderSize = 32 + name.Length + salt.Length;
        byte[] fileHeader = new byte[fileHeaderSize];

        fileHeader[2] = FileHeadType;
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(3), encrypted ? (ushort)(LhdPassword | LhdSalt) : (ushort)0);
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(5), (ushort)fileHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(7), (uint)data.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(11), (uint)plaintext.Length);
        fileHeader[15] = 2;                                                  // HOST_OS = Win32
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(16), Crc32.Compute(plaintext));
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(20), DosTimestamp(new DateTime(2024, 1, 2, 3, 4, 6)));
        fileHeader[24] = UnpackVersion;
        fileHeader[25] = method;
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(26), (ushort)name.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(28), 0x20); // FILE_ATTRIBUTE_ARCHIVE
        name.CopyTo(fileHeader, 32);
        salt.CopyTo(fileHeader, 32 + name.Length);
        WriteHeadCrc(fileHeader);

        return fileHeader;
    }

    private static byte[] PasswordBytes(string password) => Encoding.Unicode.GetBytes(password);

    /// <summary>RAR 的 deflate 是裸流（无 zlib 头）：<see cref="DeflateStream"/> 正好也是裸流</summary>
    private static byte[] Deflate(byte[] data)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(data);
        }

        return buffer.ToArray();
    }

    /// <summary>
    /// 生成一个「单文件 + 仅数据加密 + 存储模式」的 RAR4 存档。
    /// </summary>
    /// <param name="path">输出路径</param>
    /// <param name="entryName">归档内文件名（扩展名决定快速判错用的签名）</param>
    /// <param name="plaintext">明文内容</param>
    /// <param name="password">密码</param>
    /// <param name="salt">8 字节盐（测试传固定值以保证可重复）</param>
    public static void CreateStoredEncrypted(string path, string entryName, byte[] plaintext, string password, byte[] salt)
    {
        byte[] cipher = Encrypt(plaintext, PasswordBytes(password), salt);
        byte[] fileHeader = BuildFileHeader(entryName, plaintext, cipher, salt, MethodStored);

        using var output = File.Create(path);
        WriteArchive(output, fileHeader, cipher);
    }

    /// <summary>
    /// 生成一个「单文件 + 头部与数据都加密」（WinRAR 的 <c>-hp</c>）的 RAR4 存档。
    /// <para>
    /// WinRAR 7 已不再支持 <c>-ma4</c>（<c>Rar.exe a -ma4 …</c> 报 <c>ERROR: Unknown option: ma4</c>），
    /// 所以真实 <c>-hp</c> 样本只能自己合成。布局按 UnRAR <c>ReadHeader15</c> / <c>FullHeaderSize</c>：
    /// 主头明文（否则读不到 <c>MHD_PASSWORD</c>），之后每个头 = 8 字节盐 + <c>align16(HeadSize)</c> 密文，
    /// CBC 在每个头重启。
    /// </para>
    /// <para>
    /// 反向验证方式是外部的：把本函数产出的存档交给 WinRAR / 7-Zip 解，它们若能用同一密码解开，
    /// 就说明这里的布局与真实实现一致（这两个实现都不读本仓库的代码）。
    /// </para>
    /// </summary>
    /// <param name="path">输出路径</param>
    /// <param name="entryName">归档内文件名</param>
    /// <param name="plaintext">明文内容</param>
    /// <param name="password">密码</param>
    /// <param name="saltSeed">盐种子：三个盐（数据 / 文件头 / 结束头）由它确定性派生</param>
    public static void CreateHeaderEncrypted(string path, string entryName, byte[] plaintext, string password, byte saltSeed)
    {
        byte[] passwordBytes = Encoding.Unicode.GetBytes(password);
        byte[] name = Encoding.ASCII.GetBytes(entryName);

        // 数据：用文件头里携带的盐单独派生
        byte[] dataSalt = MakeSalt(saltSeed, 0);
        byte[] dataCipher = Encrypt(plaintext, passwordBytes, dataSalt);

        int fileHeaderSize = 32 + name.Length + dataSalt.Length;
        byte[] fileHeader = new byte[fileHeaderSize];
        fileHeader[2] = FileHeadType;
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(3), LhdLongBlock | LhdPassword | LhdSalt);
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(5), (ushort)fileHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(7), (uint)dataCipher.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(11), (uint)plaintext.Length);
        fileHeader[15] = 2;
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(16), Crc32.Compute(plaintext));
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(20), DosTimestamp(new DateTime(2024, 1, 2, 3, 4, 6)));
        fileHeader[24] = UnpackVersion;
        fileHeader[25] = MethodStored;
        BinaryPrimitives.WriteUInt16LittleEndian(fileHeader.AsSpan(26), (ushort)name.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(fileHeader.AsSpan(28), 0x20);
        name.CopyTo(fileHeader, 32);
        dataSalt.CopyTo(fileHeader, 32 + name.Length);
        WriteHeadCrc(fileHeader);

        // 主头：明文，但带上 MHD_PASSWORD 表示后面全是密文
        byte[] mainHeader = new byte[13];
        mainHeader[2] = MainHeadType;
        BinaryPrimitives.WriteUInt16LittleEndian(mainHeader.AsSpan(3), MhdPassword);
        BinaryPrimitives.WriteUInt16LittleEndian(mainHeader.AsSpan(5), (ushort)mainHeader.Length);
        WriteHeadCrc(mainHeader);

        byte[] endHeader = BuildEndHeader();

        using var output = File.Create(path);
        output.Write(Rar4Signature);
        output.Write(mainHeader);
        WriteEncryptedHeader(output, fileHeader, passwordBytes, MakeSalt(saltSeed, 1));
        output.Write(dataCipher);
        WriteEncryptedHeader(output, endHeader, passwordBytes, MakeSalt(saltSeed, 2));
    }

    /// <summary>每个加密头：8 字节盐 ‖ AES-CBC(补零到 16 的倍数的明文头)</summary>
    private static void WriteEncryptedHeader(Stream output, byte[] header, byte[] passwordBytes, byte[] salt)
    {
        output.Write(salt);
        output.Write(Encrypt(header, passwordBytes, salt));
    }

    private static byte[] Encrypt(byte[] plaintext, byte[] passwordBytes, byte[] salt)
    {
        int paddedLength = (plaintext.Length + 15) / 16 * 16;
        byte[] padded = new byte[paddedLength];
        plaintext.CopyTo(padded, 0);

        byte[] key = new byte[16];
        byte[] iv = new byte[16];
        Rar4KeyDerivation.DeriveKey(passwordBytes, salt, key, iv);

        using Aes aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.Key = key;
        aes.IV = iv;
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(padded, 0, padded.Length);
    }

    private static byte[] MakeSalt(byte seed, int index)
    {
        byte[] salt = new byte[Rar4KeyDerivation.SaltSize];
        for (int i = 0; i < salt.Length; i++)
        {
            salt[i] = (byte)(seed + index * 0x11 + i * 0x07 + 1);
        }

        return salt;
    }

    /// <summary>
    /// 构造一个以 MP4 首盒开头的明文（长度 40 → 密文 48），
    /// 使其命中快速判错的 MP4 签名路径。
    /// </summary>
    public static byte[] CreateMp4LikePlaintext()
    {
        byte[] plaintext = new byte[40];
        BinaryPrimitives.WriteUInt32BigEndian(plaintext, 0x18);            // box size = 24
        Encoding.ASCII.GetBytes("ftyp").CopyTo(plaintext, 4);
        Encoding.ASCII.GetBytes("isom").CopyTo(plaintext, 8);
        BinaryPrimitives.WriteUInt32BigEndian(plaintext.AsSpan(12), 0x200);
        Encoding.ASCII.GetBytes("isomiso2").CopyTo(plaintext, 16);
        for (int i = 24; i < plaintext.Length; i++)
        {
            plaintext[i] = (byte)(i * 7 + 3);
        }

        return plaintext;
    }

    private static readonly byte[] Rar4Signature = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];

    /// <summary>RAR4 头部校验：HEAD_CRC = CRC32(header[2..]) 的低 16 位</summary>
    private static void WriteHeadCrc(byte[] header)
    {
        ushort crc = (ushort)Crc32.Compute(header.AsSpan(2));
        BinaryPrimitives.WriteUInt16LittleEndian(header, crc);
    }

    private static uint DosTimestamp(DateTime time) =>
        (uint)(((time.Year - 1980) << 25) | (time.Month << 21) | (time.Day << 16)
               | (time.Hour << 11) | (time.Minute << 5) | (time.Second / 2));
}
