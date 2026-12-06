using System.Text;
using ArchivePasswordTestTool.Hashcat;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 字典准备测试。
/// <para>
/// 这一层的价值全在「避免假阴性」：hashcat 默认按 UTF-8 读字典，而非 UTF-8 字典要能被正确转换。
/// 编码对不上时 hashcat 会跑完全部候选然后说没找到，与「密码确实不在字典里」完全无法区分。
/// 所以断言的重点不是「文件写出来了」，而是<b>写出来的字节能被按 UTF-8 逐条读回原来的密码</b>。
/// </para>
/// </summary>
public sealed class HashcatDictionaryTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"ApttDict{Guid.NewGuid():N}");

    public HashcatDictionaryTests()
    {
        Directory.CreateDirectory(_directory);
    }

    /// <summary>
    /// 非 UTF-8 字典必须被重写成 UTF-8，且内容可逐条还原。
    /// 样本按运行机器的 ANSI 代码页生成（见 <see cref="AnsiText"/>），因此与区域设置无关。
    /// </summary>
    [LegacyAnsiFact]
    public void AnsiDictionaryIsRewrittenAsUtf8()
    {
        string sample = AnsiText.NonAsciiSample();
        // 只用 ASCII 后缀做区分：非 ASCII 部分必须能在当前 ANSI 代码页无损表示，
        // 否则断言「读回来与原文相同」会因为编码丢失而失败（那是测试样本的问题，不是实现的问题）
        string[] passwords = [sample, sample + "1", "Correct123!"];
        string source = Path.Combine(_directory, "ansi.txt");

        File.WriteAllLines(source, passwords, AnsiText.Ansi);

        HashcatDictionaryResult result = HashcatDictionaryFile.Prepare(source, Path.Combine(_directory, "out"));

        Assert.True(result.Rewritten);
        Assert.Equal(passwords.Length, result.PasswordCount);
        Assert.Equal(HashcatDictionaryFile.Utf8EncodingName, result.EncodingFrom);
        Assert.Contains(result.Notes, note => note.Contains("UTF-8", StringComparison.Ordinal));

        // 关键断言：按 UTF-8 读回来必须与原文逐条相同
        Assert.Equal(passwords, File.ReadAllLines(result.Path, Encoding.UTF8));
    }

    [Fact]
    public void DuplicatesAndEmptyLinesAreRemoved()
    {
        string source = Path.Combine(_directory, "dup.txt");
        File.WriteAllText(source, "alpha\n\nbeta\nalpha\n\nCorrect123!\nbeta\n", new UTF8Encoding(false));

        HashcatDictionaryResult result = HashcatDictionaryFile.Prepare(source, Path.Combine(_directory, "out"));

        Assert.Equal(3, result.PasswordCount);
        Assert.Equal(["alpha", "beta", "Correct123!"], File.ReadAllLines(result.Path, Encoding.UTF8));
        Assert.True(result.Rewritten);
    }

    [Fact]
    public void CleanDictionaryIsUsedInPlace()
    {
        string source = Path.Combine(_directory, "clean.txt");
        File.WriteAllText(source, "alpha\nbeta\n", new UTF8Encoding(false));

        HashcatDictionaryResult result = HashcatDictionaryFile.Prepare(source, Path.Combine(_directory, "out"));

        // 没有需要修正的地方就不该复制：2 GiB 的密码本白写一份同样大的副本是实打实的代价
        Assert.False(result.Rewritten);
        Assert.Equal(source, result.Path);
        Assert.Equal(2, result.PasswordCount);
    }

    /// <summary>
    /// BOM 必须去掉：BOM 会被 <see cref="StreamReader"/> 悄悄吃掉，但 hashcat 读第一条密码时会把它算进字节里，
    /// 于是「字典里明明有这条密码」却永远匹配不上。
    /// </summary>
    [Fact]
    public void Utf8BomIsStripped()
    {
        string source = Path.Combine(_directory, "bom.txt");
        File.WriteAllText(source, "alpha\nbeta\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        Assert.True(HashcatDictionaryFile.HasUtf8Bom(source));

        HashcatDictionaryResult result = HashcatDictionaryFile.Prepare(source, Path.Combine(_directory, "out"));

        Assert.True(result.Rewritten);
        Assert.False(HashcatDictionaryFile.HasUtf8Bom(result.Path));
        Assert.Equal(["alpha", "beta"], File.ReadAllLines(result.Path, Encoding.UTF8));
    }

    /// <summary>
    /// 重写时行尾统一成 LF。注意：<b>干净的 CRLF 字典不会触发重写</b>——hashcat 本身就能处理 CRLF，
    /// 为了行尾去复制一份 2 GiB 的密码本不划算；这里断言的是「一旦重写，就不会留下 CR」，
    /// 因为带 CR 的密码会是一个永远匹配不上的候选。
    /// </summary>
    [LegacyAnsiFact]
    public void RewrittenDictionaryUsesLfOnly()
    {
        string source = Path.Combine(_directory, "crlf-ansi.txt");
        string sample = AnsiText.NonAsciiSample();

        File.WriteAllText(source, $"{sample}\r\nCorrect123!\r\n", AnsiText.Ansi);

        HashcatDictionaryResult result = HashcatDictionaryFile.Prepare(source, Path.Combine(_directory, "out"));
        byte[] written = File.ReadAllBytes(result.Path);

        Assert.True(result.Rewritten);
        Assert.DoesNotContain((byte)'\r', written);
        Assert.Equal([sample, "Correct123!"], File.ReadAllLines(result.Path, Encoding.UTF8));
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (Exception)
        {
            // 清理失败不影响结论
        }
    }
}
