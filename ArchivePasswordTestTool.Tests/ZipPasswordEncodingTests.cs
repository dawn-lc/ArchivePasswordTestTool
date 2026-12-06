using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 锁定 ZIP 密码字节编码的实测结论（docs/ONLINE-SHARE-PROOF.md §5.2）。
/// <para>
/// 结论：7-Zip 用 <c>WideCharToMultiByte(CP_ACP, …)</c> 把密码字符串转成字节——即**当前运行机器的 ANSI 代码页**，
/// 不是 UTF-8，不是低字节截断，也不是 UTF-16LE。源码依据是 <c>Archive/Zip/ZipHandler.cpp</c> 的
/// <c>CZipDecoder::Decode</c>，其中按 HostOS 走 UTF-8 的分支整段被 <c>#if 0</c> 关掉。
/// </para>
/// <para>
/// 这条结论必须由真实 7-Zip 复现，不能只靠读源码推定：测试生成四份**内容完全相同、只有密码字节不同**的归档，
/// 断言只有与当前机器 ACP 一致的那份能被解开。这条性质直接决定了在线共享能不能收 ZIP 的非 ASCII 密码，
/// 以及服务端为什么要按一组固定代码页枚举候选（而不是钉死一条规则）。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class ZipPasswordEncodingTests(TestDataFixture fx)
{
    private const string EntryName = "Payload.bin";

    /// <summary>两个 CJK 字符：CP936 得 <c>C3 DC C2 EB</c>，UTF-8 得 <c>E5 AF 86 E7 A0 81</c>，低字节截断得 <c>C6 01</c>，四者互不相同</summary>
    private const string NonAsciiPassword = "\u5BC6\u7801";

    private const string AsciiPassword = "Secret123";

    /// <summary>服务端候选枚举用的代码页集合（docs/ONLINE-SHARE-PROOF.md §5.2）：Windows 上可能成为 ACP 的 ANSI/OEM 代码页 + UTF-8</summary>
    private static readonly int[] CandidateCodePages =
    [
        437, 850, 852, 855, 857, 862, 866, 869, 874,
        932, 936, 949, 950,
        1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
        65001,
    ];

    private static readonly byte[] Plaintext = CreatePlaintext();

    static ZipPasswordEncodingTests()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    /// <summary>7-Zip 用当前机器 ACP 编码密码；其它三种常见「猜法」都必须被拒</summary>
    [Fact]
    public void SevenZipUsesAnsiCodePageForZipPasswordBytes()
    {
        byte[] ansiBytes = EncodeWithAnsiCodePage(NonAsciiPassword);

        Assert.True(TryOpen(NonAsciiPassword, ansiBytes), $"7-Zip 没能用 ACP{GetAnsiCodePage()} 编码的字节解开归档，说明 7-Zip 的密码编码假设不成立");

        foreach ((string label, byte[] bytes) in GetAlternativeEncodings(NonAsciiPassword))
        {
            if (bytes.AsSpan().SequenceEqual(ansiBytes))
            {
                continue;
            }

            Assert.False(TryOpen(NonAsciiPassword, bytes), $"{label} 编码不该被 7-Zip 接受（当前 ACP = {GetAnsiCodePage()}）");
        }
    }

    /// <summary>纯 ASCII 密码在所有候选代码页下字节相同——这正是在线共享里纯 ASCII 只需要一个候选、不打折强度的原因</summary>
    [Fact]
    public void AsciiPasswordBytesAreIdenticalAcrossCodePages()
    {
        byte[] expected = Encoding.ASCII.GetBytes(AsciiPassword);
        Assert.Equal(expected, EncodeWithAnsiCodePage(AsciiPassword));

        var distinct = new HashSet<string>(StringComparer.Ordinal);
        foreach (int codePage in CandidateCodePages)
        {
            distinct.Add(Convert.ToHexString(EncodeWithCodePage(codePage, AsciiPassword)));
        }

        // 候选枚举去重后只剩一个：ASCII 密码不因为「编码不确定」而损失判据强度
        Assert.Single(distinct);
        Assert.Equal(Convert.ToHexString(expected), distinct.Single());

        Assert.True(TryOpen(AsciiPassword, expected));
    }

    /// <summary>不可映射字符按 7-Zip 的 <c>k_DefultChar</c> 替换成 <c>'_'</c>，不是 .NET 默认的 <c>'?'</c></summary>
    [Fact]
    public void UnmappableCharactersBecomeUnderscore()
    {
        // U+5BC6 在 CP437 里没有映射
        byte[] bytes = EncodeWithCodePage(437, "\u5BC6");
        Assert.Equal([(byte)'_'], bytes);
    }

    // ---------- 工具 ----------

    /// <summary>用给定密码字节造一个 ZipCrypto 归档，交给真实 7-Zip 判定 <paramref name="password"/> 对不对</summary>
    private bool TryOpen(string password, byte[] passwordBytes)
    {
        string directory = Path.Combine(Path.GetTempPath(), $"ApttZipPwd{Guid.NewGuid():N}");
        _ = Directory.CreateDirectory(directory);

        try
        {
            string archivePath = Path.Combine(directory, "Probe.zip");
            ZipCryptoArchiveWriter.CreateStoredCrypto(archivePath, EntryName, Plaintext, passwordBytes);

            using var context = new ArchiveContext(SevenZipDll, archivePath, password: null);
            return context.TestPassword(password);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static (string Label, byte[] Bytes)[] GetAlternativeEncodings(string password) =>
    [
        ("UTF-8", Encoding.UTF8.GetBytes(password)),
        ("低字节截断", [.. password.Select(c => (byte)(c & 0xFF))]),
        ("UTF-16LE", Encoding.Unicode.GetBytes(password)),
    ];

    private static byte[] EncodeWithAnsiCodePage(string password) => EncodeWithCodePage(GetAnsiCodePage(), password);

    /// <summary>与 7-Zip 的 <c>UnicodeStringToMultiByte2</c> 对齐：不可映射字符替换成 <c>'_'</c>（<c>k_DefultChar</c>）</summary>
    private static byte[] EncodeWithCodePage(int codePage, string password)
    {
        if (codePage == Encoding.UTF8.CodePage)
        {
            return Encoding.UTF8.GetBytes(password);
        }

        var encoding = Encoding.GetEncoding(codePage, new EncoderReplacementFallback("_"), DecoderFallback.ReplacementFallback);
        return encoding.GetBytes(password);
    }

    private static int GetAnsiCodePage() => (int)GetACP();

    [DllImport("kernel32.dll")]
    private static extern uint GetACP();

    private string SevenZipDll => Path.ChangeExtension(fx.SevenZipExe, ".dll");

    private static byte[] CreatePlaintext()
    {
        // 首字节刻意不是 0，避免与任何「零填充」判据混淆
        var plaintext = new byte[4096];
        new Random(20241106).NextBytes(plaintext);
        return plaintext;
    }
}
