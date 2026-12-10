using System.Globalization;
using ArchivePasswordTestTool.Properties;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 截断 / 分卷缺失必须在开测前被拦下，而且不能拦错——两侧都是真的用户损失。
/// <para>
/// 漏报的代价：文件被截断时 7-Zip 打开后条目数照常大于 0，但每个候选密码都读越界、报「数据错误」，
/// 于是程序跑完整本字典、以退出码 0 宣布「未找到正确的解压密码」——把「文件不全」说成「字典里没这个词」，
/// 用户会去换更大的字典。实测 RAR5 切掉尾部 100 字节即可复现。
/// </para>
/// <para>
/// 误报的代价：尾部只丢了 EOCD（ZIP）或几个结束块（RAR）的包，数据其实完好、密码完全可以验证，
/// 拦下它就等于拒绝了一个能给出正确答案的任务。因此判据只认「声明的数据末尾越过实际字节数」这一条正向证据。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class ArchiveTruncationTests(TestDataFixture fx, ITestOutputHelper output) : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ApttTruncation").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
            // 临时目录清不掉不影响结论，交给系统清理
        }
    }

    private string Target(string fileName) => Path.Combine(_directory, fileName);

    private string SevenZipDll => Path.ChangeExtension(fx.SevenZipExe, ".dll");

    private ArchiveContext Open(string archivePath) => new(SevenZipDll, archivePath, password: null);

    /// <summary>复制样本并切掉尾部若干字节</summary>
    private string Truncated(string sourceName, string targetName, int cutBytes)
    {
        byte[] whole = File.ReadAllBytes(fx.Archive(sourceName));
        string path = Target(targetName);
        File.WriteAllBytes(path, whole[..^cutBytes]);
        return path;
    }

    // ---------- 完整归档：一条都不能拦 ----------

    [Fact]
    public void CompleteRarIsNotFlagged()
    {
        using var context = Open(fx.Archive("Rar5Single.rar"));

        Assert.Equal(1u, context.Info.FileCount);
        Assert.True(context.TestPassword(TestDataFixture.CorrectPassword));
    }

    [Fact]
    public void CompleteSplitRarIsNotFlagged()
    {
        // handler 自己按 .partN 链接卷；三卷齐全时条目表里的打包大小是整份文件的，
        // 判据必须按各卷之和比较，否则每个正常的分卷 RAR 都会被判成截断
        using var context = Open(fx.Archive("Rar5Split.part1.rar"));

        Assert.Equal(1u, context.Info.FileCount);
        Assert.Equal(3, context.Info.VolumeCount);
        Assert.True(context.TestPassword(TestDataFixture.CorrectPassword));
    }

    [Fact]
    public void CompleteSplitSevenZipIsNotFlagged()
    {
        using var context = Open(fx.Archive("SecretSplit.7z.001"));

        Assert.Equal(1u, context.Info.FileCount);
        Assert.True(context.TestPassword(TestDataFixture.CorrectPassword));
    }

    /// <summary>尾部只丢了几字节（仍能读全部数据）：不能拦，密码本来就是对的</summary>
    [Fact]
    public void ShallowTailCutStillTestsPasswords()
    {
        using var context = Open(Truncated("Rar5Single.rar", "Shallow.rar", 1));

        Assert.True(context.TestPassword(TestDataFixture.CorrectPassword));
    }

    /// <summary>
    /// ZIP 尾部切掉 100 字节：EOCD 没了，但中央目录与数据都在，7-Zip 仍能验证密码。
    /// 这一条守着「别拿 EOCD 消失当截断」——那会把一个能给出正确答案的包拦在门外。
    /// </summary>
    [Fact]
    public void ZipWithLostEndRecordStillTestsPasswords()
    {
        using var context = Open(Truncated("SecretZip.zip", "LostEndRecord.zip", 100));

        Assert.True(context.TestPassword(TestDataFixture.CorrectPassword));
    }

    // ---------- 真正残缺：必须拦，且要说清缺什么 ----------

    [Fact]
    public void TruncatedRarNamesTheRequiredAndActualBytes()
    {
        string path = Truncated("Rar5Single.rar", "Cut.rar", 100);
        long actual = new FileInfo(path).Length;

        var ex = Assert.Throws<ArchiveIncompleteException>(() => Open(path));

        output.WriteLine(ex.Message);

        // 提示里的「需要」来自条目表声明的打包大小，必须真的大于实际字节数
        Assert.Contains(actual.ToString(CultureInfo.InvariantCulture), ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Resources.ArchiveIncomplete, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void TruncatedZipNamesTheRequiredAndActualBytes()
    {
        string path = Truncated("SecretZip.zip", "Cut.zip", 2000);
        long actual = new FileInfo(path).Length;

        var ex = Assert.Throws<ArchiveIncompleteException>(() => Open(path));

        output.WriteLine(ex.Message);

        Assert.Contains(actual.ToString(CultureInfo.InvariantCulture), ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Resources.ArchiveIncomplete, ex.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// 分卷 7z 的尾卷被截断：起始头在首卷里、是明文，它声明的总长跨越全部卷，
    /// 因此把各卷拼成逻辑流一比就能确凿判定。
    /// </summary>
    [Fact]
    public void TruncatedLastVolumeOfSplitSevenZipIsReported()
    {
        foreach (string volume in Directory.EnumerateFiles(fx.TestDataDir, "SecretSplit.7z.*"))
        {
            File.Copy(volume, Target(Path.GetFileName(volume)));
        }

        string last = Target("SecretSplit.7z.007");

        using (FileStream stream = File.OpenWrite(last))
        {
            _ = stream.Seek(0, SeekOrigin.Begin);
            stream.SetLength(1000);
        }

        long cut = Directory.EnumerateFiles(_directory, "SecretSplit.7z.*").Sum(path => new FileInfo(path).Length);

        var ex = Assert.Throws<ArchiveIncompleteException>(() => Open(Target("SecretSplit.7z.001")));

        output.WriteLine(ex.Message);

        // 提示里给出的是「实际只有」，即各卷之和
        Assert.Contains(cut.ToString(CultureInfo.InvariantCulture), ex.Message, StringComparison.Ordinal);
    }

    /// <summary>RAR 分卷缺中间卷：文件名层面就能确凿判定，要直接点名缺的是 part2</summary>
    [Fact]
    public void MissingMiddleRarVolumeIsNamed()
    {
        File.Copy(fx.Archive("Rar5Split.part1.rar"), Target("Rar5Split.part1.rar"));
        File.Copy(fx.Archive("Rar5Split.part3.rar"), Target("Rar5Split.part3.rar"));

        var ex = Assert.Throws<ArchiveIncompleteException>(() => Open(Target("Rar5Split.part1.rar")));

        output.WriteLine(ex.Message);
        Assert.Equal(string.Format(Resources.ArchiveVolumeMissing, "Rar5Split.part2.rar"), ex.Message);
    }

    /// <summary>
    /// 只有首卷的 RAR：文件名无从证明后面还有卷，但首卷的结束头写着「后面还有卷」——
    /// 这是结构层的正向证据，因此能点名缺的是 part2，而不是笼统地说文件不全。
    /// </summary>
    [Fact]
    public void LoneFirstRarVolumeIsReportedAsIncomplete()
    {
        File.Copy(fx.Archive("Rar5Split.part1.rar"), Target("Rar5Split.part1.rar"));

        var ex = Assert.Throws<ArchiveIncompleteException>(() => Open(Target("Rar5Split.part1.rar")));

        output.WriteLine(ex.Message);
        Assert.Equal(string.Format(Resources.ArchiveVolumeMissing, "Rar5Split.part2.rar"), ex.Message);
    }

    // ---------- 端到端 ----------

    /// <summary>
    /// 端到端：截断的 RAR 必须以退出码 1 报错，输出里不能出现「未找到正确的解压密码」。
    /// 断言字节数而不是整句文案：界面会按宽度折行，数字才是稳定的判据。
    /// </summary>
    [Fact]
    public void TruncatedRarExitsWithErrorInsteadOfNotFoundVerdict()
    {
        string path = Truncated("Rar5Single.rar", "Broken.rar", 100);
        string actual = new FileInfo(path).Length.ToString(CultureInfo.InvariantCulture);

        var (exitCode, text) = TestProcessRunner.Run(
            $"-D \"{fx.Dict("PasswordDictionary.txt")}\" -F \"{path}\" -NoGpu -NoQuery -NoReport");

        Assert.Equal(1, exitCode);
        Assert.DoesNotContain(
            OutputText.SquashForMatch(Resources.PasswordNotFound),
            OutputText.SquashForMatch(text),
            StringComparison.Ordinal);
        Assert.Contains(actual, text.Replace(" ", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
    }
}
