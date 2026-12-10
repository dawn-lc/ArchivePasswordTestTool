using System.Diagnostics;
using System.Text;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 「密码正确」的判定口径：<b>每个被测条目都成功</b>，而不是「最后一次回调没报错」。
/// <para>
/// 场景：多条目 encrypted 归档里，前面的条目数据损坏、最后的条目完好。
/// 7-Zip 在 test 模式下对逐个条目的失败仍返回 <c>S_OK</c>，只在
/// <c>SetOperationResult</c> 里报 <c>kCRCError</c>；如果判定只看最后一条，
/// 就会把「你的文件坏了」说成「密码找到了」。
/// </para>
/// <para>
/// 这条用例用两个都小于 32 字节的条目：这样归档里没有合格的「快速测试目标」，
/// 测密会覆盖全部条目，从而真正走到聚合判定这条路径上。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class MixedResultArchiveTests(TestDataFixture fx, ITestOutputHelper output) : IDisposable
{
    private const string Password = TestDataFixture.CorrectPassword;

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"ApttMixed{Guid.NewGuid():N}");

    private string Directory2 => _directory;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // 样本残留不影响后续用例（目录名带随机后缀）
        }
    }

    /// <summary>两个条目都完好时，正确密码必须被找到（对照：证明本用例的样本构造没有引入额外失败）</summary>
    [Fact]
    public void IntactEntriesReportThePassword()
    {
        string archive = CreateTwoEntryZip(damageFirstEntry: false);

        (int exitCode, string text) = RunDecode(archive);

        output.WriteLine(text);
        Assert.Equal(0, exitCode);
        Assert.Contains(Password, text, StringComparison.Ordinal);
    }

    /// <summary>前一个条目数据损坏、后一个完好时，正确密码也不得被报为「找到」</summary>
    [Fact]
    public void DamagedEntryIsNotReportedAsPasswordFound()
    {
        string archive = CreateTwoEntryZip(damageFirstEntry: true);

        (int exitCode, string text) = RunDecode(archive);

        output.WriteLine(text);

        // 单包测密失败不算「程序出错」，退出码仍是 0（与「未找到密码」一致）
        Assert.Equal(0, exitCode);
        Assert.DoesNotContain(Password, text, StringComparison.Ordinal);
    }

    /// <summary>跑一次完整测密；关掉快筛，确保走到 7-Zip 的逐条目判定</summary>
    private (int ExitCode, string Output) RunDecode(string archive)
    {
        string dictionary = Path.Combine(_directory, "Dict.txt");
        File.WriteAllLines(dictionary, ["DefinitelyWrong1", Password, "DefinitelyWrong2"]);

        return ToolRunner.Run(dictionary, archive, ("APTT_NO_FAST_FILTER", "1"));
    }

    /// <summary>
    /// 用 7-Zip 造一个「两条目、全部加密、store、ZipCrypto」的 ZIP。
    /// <para>
    /// store（<c>-mx=0</c>）让每个条目的密文长度与明文一一对应，于是可以精确地把
    /// 第一个条目的数据区翻掉一个字节——结构（中央目录、CRC 字段）保持完好，
    /// 只有「用正确密码解出来的数据」与 CRC 对不上，正是要复现的那种损坏。
    /// </para>
    /// </summary>
    private string CreateTwoEntryZip(bool damageFirstEntry)
    {
        Directory.CreateDirectory(_directory);

        // 载荷取 PNG 头：内容可识别，快筛被关掉时也不会因「签名不符」被另作处理
        byte[] payloadA = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];
        byte[] payloadB = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x02];

        string first = Path.Combine(_directory, "First.png");
        string second = Path.Combine(_directory, "Second.png");
        File.WriteAllBytes(first, payloadA);
        File.WriteAllBytes(second, payloadB);

        string archive = Path.Combine(_directory, "Mixed.zip");

        var startInfo = new ProcessStartInfo(fx.SevenZipExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = _directory,
        };

        foreach (string argument in new[]
        {
            "a", "-tzip", "-mx=0", "-mem=ZipCrypto", "-p" + Password, "-y", archive,
            Path.GetFileName(first), Path.GetFileName(second),
        })
        {
            startInfo.ArgumentList.Add(argument);
        }

        using (var process = Process.Start(startInfo)!)
        {
            string stdout = process.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"7-Zip 创建样本失败：{stdout}{stderr}");
        }

        if (damageFirstEntry)
        {
            DamageFirstEntryData(archive);
        }

        return archive;
    }

    /// <summary>
    /// 把第一个条目的密文数据区翻掉一个字节。
    /// <para>
    /// ZipCrypto 是流密码，密文每一位只影响对应的明文位，因此这个改动只让该条目的数据错一个字节，
    /// 长度、结构、中央目录都不变——唯一的后果是它的 CRC 校验失败。
    /// </para>
    /// </summary>
    private static void DamageFirstEntryData(string archive)
    {
        byte[] bytes = File.ReadAllBytes(archive);
        int localHeader = IndexOf(bytes, [0x50, 0x4B, 0x03, 0x04]);

        Assert.True(localHeader >= 0, "样本里找不到本地文件头");

        // 本地头固定 30 字节 + 文件名 + extra，之后紧接 12 字节加密头 + 数据
        int nameLength = BitConverter.ToUInt16(bytes, localHeader + 26);
        int extraLength = BitConverter.ToUInt16(bytes, localHeader + 28);
        int dataOffset = localHeader + 30 + nameLength + extraLength;

        // 跳过 12 字节加密头，翻掉数据区的第一个字节
        int target = dataOffset + 12;
        Assert.True(target < bytes.Length, "样本数据区越界");

        bytes[target] ^= 0xFF;
        File.WriteAllBytes(archive, bytes);
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
            {
                return i;
            }
        }

        return -1;
    }
}
