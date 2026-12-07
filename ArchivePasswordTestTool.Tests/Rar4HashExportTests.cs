using System.Globalization;
using System.Text;
using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// RAR4 导出器测试。
/// <para>
/// RAR4 样本没有可靠的外部来源（WinRAR 7 已移除 <c>-ma4</c>），所以样本由 <see cref="Rar4ArchiveWriter"/> 按
/// UnRAR 的头部布局合成。这带来一个真实风险：如果合成器与导出器共享同一个误解，测试会「互相印证」而一起错。
/// 因此这里的断言只覆盖<b>可以独立推导的部分</b>——字段顺序、进制、字节序、条目选择——而「hashcat 能不能真的
/// 用这个串敲出密码」由外部真实 hashcat 校准（见 <c>docs/HASHCAT-BACKEND.md</c> 的标定表）负责。
/// </para>
/// </summary>
public sealed class Rar4HashExportTests
{
    private const string Password = "Correct123!";

    private static readonly byte[] Salt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];

    [Fact]
    public void StoredArchiveExportsUncompressedMode()
    {
        using var sample = new TempArchive();

        Rar4ArchiveWriter.CreateStoredEncrypted(
            sample.Path, "payload.bin", new byte[64], Password, Salt);

        HashcatExport export = Export(sample.Path);

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.Rar4Stored, export.Mode);

        string[] fields = Split(export.HashLine!);
        Assert.Equal(9, fields.Length);
        Assert.Equal("1", fields[1]);
        Assert.Equal("30", fields[8]);  // METHOD 以十六进制写出：0x30 = 存储
    }

    [Fact]
    public void DeflateArchiveExportsCompressedMode()
    {
        using var sample = new TempArchive();

        Rar4ArchiveWriter.CreateCompressedProbeEncrypted(
            sample.Path, "payload.bin", CompressibleText(), Password, Salt);

        HashcatExport export = Export(sample.Path);

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.Rar4Compressed, export.Mode);

        string[] fields = Split(export.HashLine!);
        Assert.Equal("33", fields[8]);  // METHOD 以十六进制写出：0x33 = Normal 压缩
    }

    [Fact]
    public void HeaderEncryptedArchiveExportsHeaderMode()
    {
        using var sample = new TempArchive();

        Rar4ArchiveWriter.CreateHeaderEncrypted(sample.Path, "payload.bin", new byte[64], Password, saltSeed: 0x11);

        HashcatExport export = Export(sample.Path);

        Assert.True(export.IsSupported, export.Detail);
        Assert.Equal(HashcatMode.Rar4Header, export.Mode);

        string[] fields = Split(export.HashLine!);
        Assert.Equal(4, fields.Length);            // 空串 / 0 / 盐 / 密文
        Assert.Equal("0", fields[1]);
        Assert.Equal(16, fields[2].Length);        // 8 字节盐
        Assert.Equal(32, fields[3].Length);        // 一 AES 块 = 16 字节
    }

    /// <summary>
    /// 盐与 CRC 必须原样搬进 hash 行。CRC 尤其容易写错：hashcat 把这段 hex 直接解码进 <c>u32</c> 再按机器字节序解释，
    /// 所以正确写法是<b>小端字节序</b>而不是 <c>ToString("x8")</c>（后者会让字典里存在的密码报 exhausted，且不报任何错）。
    /// </summary>
    [Fact]
    public void SaltAndChecksumAreCopiedVerbatim()
    {
        using var sample = new TempArchive();

        byte[] plaintext = new byte[64];
        plaintext[0] = 0x11;
        plaintext[63] = 0x22;

        Rar4ArchiveWriter.CreateStoredEncrypted(sample.Path, "payload.bin", plaintext, Password, Salt);

        string[] fields = Split(Export(sample.Path).HashLine!);

        Assert.Equal(Convert.ToHexStringLower(Salt), fields[2]);

        uint crc = Crc32.Compute(plaintext);
        string expected = string.Create(8, crc, static (span, value) =>
        {
            _ = value.TryFormat(span, out _, "x8", CultureInfo.InvariantCulture);
        });

        // 小端字节序：0x11223344 → "44332211"
        string littleEndian = string.Concat(
            expected.AsSpan(6, 2).ToString(),
            expected.AsSpan(4, 2).ToString(),
            expected.AsSpan(2, 2).ToString(),
            expected.AsSpan(0, 2).ToString());

        Assert.Equal(littleEndian, fields[3]);
    }

    /// <summary>压缩后长度与原始长度都是十进制，且密文长度必须等于 PACK_SIZE</summary>
    [Fact]
    public void PackAndUnpackSizesAreDecimal()
    {
        using var sample = new TempArchive();

        Rar4ArchiveWriter.CreateStoredEncrypted(sample.Path, "payload.bin", new byte[64], Password, Salt);

        string[] fields = Split(Export(sample.Path).HashLine!);
        int packSize = int.Parse(fields[4], CultureInfo.InvariantCulture);
        int unpackSize = int.Parse(fields[5], CultureInfo.InvariantCulture);

        Assert.Equal(64, unpackSize);
        Assert.Equal(64, packSize);               // 64 正好是 16 的倍数，无需补零
        Assert.Equal(fields[7].Length, packSize * 2);
    }

    /// <summary>
    /// 多个加密条目时只导出一个——仍然要能导出，且导出的必须是最小的那个
    /// （hash 行长度与密文长度成正比；这里用大小差异可辨识的两个条目来锁这条规则）。
    /// </summary>
    [Fact]
    public void MultipleEntriesExportsSmallestOne()
    {
        using var sample = new TempArchive();

        Rar4ArchiveWriter.CreateStoredEncrypted(sample.Path, "first.bin", new byte[32], Password, Salt);
        Rar4ArchiveWriter.AppendStoredEncrypted(sample.Path, "second.bin", new byte[48], Password, SecondSalt);

        HashcatExport export = Export(sample.Path);

        Assert.True(export.IsSupported, export.Detail);

        string[] fields = Split(export.HashLine!);
        Assert.Equal(32, int.Parse(fields[5], CultureInfo.InvariantCulture));
    }

    /// <summary>未加密的归档必须明确拒绝，而不是导出一个验证不了的空串</summary>
    [Fact]
    public void PlainArchiveIsRejected()
    {
        string path = Path.Combine(Path.GetTempPath(), $"aptt-plain-rar4-{Guid.NewGuid():N}.rar");
        try
        {
            Rar4ArchiveWriter.CreateStored(path, "payload.bin", new byte[64]);

            HashcatExport export = HashcatExporter.TryExport([path], CreateInfo(path, isEncrypted: false));

            Assert.False(export.IsSupported);
            Assert.Equal(HashcatUnsupportedReason.NotEncrypted, export.Reason);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 用 hashcat 自带的两条官方样例（<c>module_23700</c> / <c>module_23800</c> 的 <c>ST_HASH</c>）反推编码规则。
    /// <para>
    /// 这是 23800 唯一的格式证据：RAR 的压缩算法是私有的，本地合成不出「hashcat 真能解压」的样本，
    /// 所以 23800 拿不到端到端校准。把官方样例的各字段解码后再用<b>生产代码</b>的编码函数重新拼一遍，
    /// 结果必须逐字节相同——进制写错（十进制 vs 十六进制）、CRC 字节序写反、字段顺序错位，
    /// 任何一种都会让往返结果不等。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData("e54a73729887cb53", "49b0a846", 16u, 14u, "30",
        "34620bcca8176642a210b1051901921e",
        "$RAR3$*1*e54a73729887cb53*49b0a846*16*14*1*34620bcca8176642a210b1051901921e*30")]
    [InlineData("ad56eb40219c9da2", "834064ce", 32u, 13u, "33",
        "eb47b1abe17a1a75bce6c92ab1cef3f4126035ea95deaf08b3f32a0c7b8078e1",
        "$RAR3$*1*ad56eb40219c9da2*834064ce*32*13*1*eb47b1abe17a1a75bce6c92ab1cef3f4126035ea95deaf08b3f32a0c7b8078e1*33")]
    public void OfficialExampleHashesRoundTrip(
        string saltHex,
        string crcHex,
        uint packSize,
        uint unpackSize,
        string methodHex,
        string cipherHex,
        string expected)
    {
        // 官方样例的 CRC 字段就是「小端字节序的十六进制」，按同一规则解码回数值
        uint crc = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(Convert.FromHexString(crcHex));

        var entry = new Rar4FileEntry
        {
            Name = "example.bin",
            PackSize = packSize,
            UnpackSize = unpackSize,
            Crc32 = crc,
            UnpackVersion = 29,
            Method = byte.Parse(methodHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture),
            DataOffset = 0,
            Salt = Convert.FromHexString(saltHex),
            IsDirectory = false,
            IsSplit = false,
            HasLargeSize = false,
            IsEncrypted = true,
        };

        string actual = Rar4HashExporter.BuildDataHashLine(entry, Convert.FromHexString(cipherHex));

        Assert.Equal(expected, actual);
    }

    private static readonly byte[] SecondSalt = [0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01];

    private static HashcatExport Export(string path) =>
        HashcatExporter.TryExport([path], CreateInfo(path, isEncrypted: true));

    /// <summary>导出器只依赖「格式 + 起始偏移 + 是否加密」，不必为此打开 7z.dll</summary>
    private static ArchiveInfo CreateInfo(string path, bool isEncrypted)
    {
        var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(path);

        return new ArchiveInfo
        {
            Type = SevenZipGuids.CLSID_CFormatRar,
            SignatureOffset = signatureOffset,
            IsEncrypted = isEncrypted,
        };
    }

    /// <summary>把 <c>$RAR3$*1*…</c> 按 <c>*</c> 切开：首个字段恒为空串，因为前缀恰好以 <c>*</c> 结尾</summary>
    private static string[] Split(string hashLine) => hashLine["$RAR3$".Length..].Split('*');

    private static byte[] CompressibleText()
    {
        byte[] data = new byte[4096];
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)('A' + i % 4);
        }

        return data;
    }

    /// <summary>临时归档：测试结束即删</summary>
    private sealed class TempArchive : IDisposable
    {
        public TempArchive()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"aptt-rar4-{Guid.NewGuid():N}.rar");
        }

        public string Path { get; }

        public void Dispose()
        {
            if (File.Exists(Path))
            {
                File.Delete(Path);
            }
        }
    }
}
