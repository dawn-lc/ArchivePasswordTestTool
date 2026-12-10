using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// LZMA1 原始流解码器的回归测试。
/// <para>
/// 它是「多文件 7z 支持」的唯一障碍：多文件 7z 的头默认被 LZMA1 压缩（未加密），
/// AES 的盐与 IV 就在压缩头里。没有解码器就拿不到这两个参数。
/// </para>
/// <para>
/// 测试向量由 liblzma（Python <c>lzma</c> 模块的 <c>FILTER_LZMA1</c> raw 模式）生成并在此内联，
/// 所以不依赖任何外部工具就能在 CI 上跑——这是唯一能挡住「自己实现自洽但不符合规范」的实证手段。
/// 开发期用过 18 组向量做过正/反位树组合的穷举，结论记在 <see cref="LzmaDecoder"/> 的注释里。
/// </para>
/// <para>
/// 后两个用例读 <c>TestData</c> 里的多文件样本，因此归入 <see cref="TestDataCollection"/>：
/// 夹具保证样本已生成，用例本身只断言它存在——不能再用「缺失就 return」的写法，
/// 那会把最关键的「头能解成 well-formed 结构」断言变成永远不执行的绿灯。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class LzmaDecoderTests(ITestOutputHelper output)
{
    /// <summary>lc=3 / lp=0 / pb=2 / dict=4096（7z 压缩头部时用的属性：<c>5D 00 10 00 00</c>）</summary>
    private static readonly byte[] Properties = [0x5D, 0x00, 0x10, 0x00, 0x00];

    /// <summary>零串 + 字面量尾部：覆盖 rep 匹配与长度解码的中段</summary>
    [Fact]
    public void DecodesRepMatchAndLiterals()
    {
        byte[] packed = Convert.FromHexString("000600374d8c884d17a97ffffef9d000");
        byte[] expected = Convert.FromHexString("0c000000000000000000000000115f78");

        byte[]? actual = LzmaDecoder.TryDecode(Properties, packed, expected.Length, 1 << 20);

        Assert.NotNull(actual);
        Assert.Equal(expected, actual);
    }

    /// <summary>重复的 7z 头部片段：覆盖长距离重复（多 folder 头部的真实形态）</summary>
    [Fact]
    public void DecodesRepeatedHeaderPattern()
    {
        byte[] packed = Convert.FromHexString(
            "000109caa1642513dcc43235bc433afd6430a4cb4e01685b93b48abc1c02b133317b9778ed0e2547ffffeddb8000");

        const string pattern = "022406f1070112530fd562d3832e6c3a7d1f28ef7b2da3231f212101020100";
        byte[] single = Convert.FromHexString(pattern);
        byte[] expected = Enumerable.Repeat(single, 5).SelectMany(part => part).ToArray();

        byte[]? actual = LzmaDecoder.TryDecode(Properties, packed, expected.Length, 1 << 20);

        Assert.NotNull(actual);
        Assert.Equal(expected, actual);
        output.WriteLine($"decoded={actual!.Length}");
    }

    /// <summary>输出尺寸超限或属性不合法时必须返回 null（不提交，而不是产出垃圾）</summary>
    [Fact]
    public void RejectsInvalidRequests()
    {
        byte[] packed = Convert.FromHexString("000600374d8c884d17a97ffffef9d000");

        Assert.Null(LzmaDecoder.TryDecode(Properties, packed, 0, 1 << 20));
        Assert.Null(LzmaDecoder.TryDecode(Properties, packed, 16, 8));
        Assert.Null(LzmaDecoder.TryDecode([0x5D], packed, 16, 1 << 20));
        Assert.Null(LzmaDecoder.TryDecode(Properties, [], 16, 1 << 20));
    }

    /// <summary>解码结果必须是完整、可解析的 7z 头：首字节 kHeader、末字节 kEnd</summary>
    [Theory]
    [InlineData("MultiSolid.7z")]
    [InlineData("MultiNonSolid.7z")]
    public void MultiFileHeaderDecodesToWellFormedHeader(string fileName)
    {
        string path = Path.Combine(TestPaths.TestDataDir, fileName);
        Assert.True(File.Exists(path), $"样本未生成：{path}");

        ProofMaterial? material = ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormat7z, 0);

        Assert.NotNull(material);
        Assert.Equal(0x01, material!.Header[32]);
        Assert.Equal(0x00, material.Header[^1]);
        Assert.NotEmpty(material.Sample);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }
}
