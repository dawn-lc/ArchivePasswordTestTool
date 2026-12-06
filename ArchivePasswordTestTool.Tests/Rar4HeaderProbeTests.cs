using System.Text;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// RAR4 头部加密（<c>-hp</c>）的快速判错。
/// <para>
/// 这一档此前完全空白：<c>-hp</c> 时 7-Zip 连条目数都读不到（<c>FileCount == 0</c>），
/// 每个候选密码都要派生密钥、解全部头部、再解压整个数据才能靠文件尾 CRC 判错——
/// 1.2 GB 单文件下每候选以秒计。而加密头自身就有判据：<c>HEAD_CRC</c> 必须等于
/// <c>CRC32(HEAD_TYPE..头尾)</c>，<c>HEAD_TYPE</c> 必须是 0x74/0x7A/0x7B。
/// </para>
/// <para>
/// 断言分两层：单元层验证正确密码命中、错误密码不命中、结构不符不适用；
/// 端到端层验证「快筛找到的密码仍由 7-Zip 完整确认」，并反向验证合成的 <c>-hp</c> 布局
/// 与真实实现一致（关掉快筛后 7-Zip 必须能自己解开同一个包）。
/// </para>
/// </summary>
public sealed class Rar4HeaderProbeTests(ITestOutputHelper output)
{
    private const string CorrectPassword = "Correct123!";
    private const string EntryName = "Sample.mp4";

    private const string OtherArchive = "NotAnArchive.exe";

    /// <summary>正确密码命中，错误密码不命中（合成样本用固定盐种子，结果可重复）</summary>
    [Fact]
    public void ProbeMatchesCorrectPasswordAndRejectsWrongOne()
    {
        using var sample = new HeaderEncryptedRar4();

        var probe = Rar4HeaderProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.False(probe!.IsSignatureBased, "头部自校验型的判据与文件名无关，界面文案必须据此切换");
        Assert.Equal(PasswordProbeResult.Match, probe.Probe(CorrectPassword));
        Assert.Equal(PasswordProbeResult.NoMatch, probe.Probe("WrongPassword123"));
    }

    /// <summary>
    /// 判据强度：连续 200 个错误密码一个都不能命中。
    /// <para>
    /// 这条断言的意义在于「判据是否真的在起作用」。若实现退化成「只看 HEAD_SIZE 是否合理」，
    /// 会有相当比例的错误密码意外通过（16 位长度字段的合法区间太宽），这条会立刻变红。
    /// </para>
    /// </summary>
    [Fact]
    public void TwoHundredWrongPasswordsNeverMatch()
    {
        using var sample = new HeaderEncryptedRar4();

        var probe = Rar4HeaderProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);

        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(PasswordProbeResult.NoMatch, probe!.Probe($"wrong{i}"));
        }
    }

    /// <summary>
    /// 密码超过 28 个字符时记录超过 64 字节，会触发 7-Zip 的 RAR 3.5 兼容分支，
    /// 本实现不支持 → 必须明确返回 Unsupported，由调用方退回完整测密（绝不静默漏测）
    /// </summary>
    [Fact]
    public void LongPasswordIsReportedUnsupported()
    {
        using var sample = new HeaderEncryptedRar4();

        var probe = Rar4HeaderProbe.TryCreate(sample.Path, sample.Info);

        Assert.NotNull(probe);
        Assert.Equal(
            PasswordProbeResult.Unsupported,
            probe!.Probe(new string('a', Rar4KeyDerivation.MaxPasswordChars + 1)));
    }

    /// <summary>仅数据加密（头明文）的 RAR4 不属于这一档，必须由数据型探测器处理</summary>
    [Fact]
    public void DataOnlyEncryptionIsNotEligible()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar4Data{Guid.NewGuid():N}.rar");
        try
        {
            Rar4ArchiveWriter.CreateStoredEncrypted(
                path, EntryName, Rar4ArchiveWriter.CreateMp4LikePlaintext(), CorrectPassword, FixedSalt);

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormatRar,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
            };

            Assert.Null(Rar4HeaderProbe.TryCreate(path, info));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>非 RAR4 格式（如 7z）不被误判为可快速判错</summary>
    [Fact]
    public void OtherFormatsAreNotEligible()
    {
        using var sample = new HeaderEncryptedRar4();
        sample.Info.Type = SevenZipGuids.CLSID_CFormat7z;

        Assert.Null(Rar4HeaderProbe.TryCreate(sample.Path, sample.Info));
    }

    /// <summary>
    /// 端到端：快筛命中后仍由 7-Zip 完整确认；关掉快筛的同一份字典也必须能破解。
    /// <para>
    /// 后半段是反向验证：合成的 <c>-hp</c> 归档由生产代码的 KDF 加密，
    /// 7-Zip 只有按同样的规则解开头与数据才能确认密码——因此这条同时证明了
    /// 「头部布局 + KDF 实现与真实 RAR4 一致」，而不只是「我们自己能解开自己造的东西」。
    /// </para>
    /// </summary>
    [Fact]
    public void EndToEndFindsPasswordWithAndWithoutFastFilter()
    {
        using var sample = new HeaderEncryptedRar4();

        string dictPath = Path.ChangeExtension(sample.Path, ".txt");
        File.WriteAllLines(dictPath, ["wrong1", "wrong2", CorrectPassword, "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, sample.Path);
            output.WriteLine(Output);

            Assert.Equal(0, ExitCode);
            Assert.Contains(CorrectPassword, Output);

            var slow = ToolRunner.Run(dictPath, sample.Path, ("APTT_NO_FAST_FILTER", "1"));
            output.WriteLine(slow.Output);

            Assert.Equal(0, slow.ExitCode);
            Assert.Contains(CorrectPassword, slow.Output);
        }
        finally
        {
            File.Delete(dictPath);
        }
    }

    /// <summary>负例：字典里没有正确密码时必须报告未找到（不能出现假阳性）</summary>
    [Fact]
    public void EndToEndReportsNotFoundForAllWrongPasswords()
    {
        using var sample = new HeaderEncryptedRar4();

        string dictPath = Path.ChangeExtension(sample.Path, ".txt");
        File.WriteAllLines(dictPath, ["wrong1", "wrong2", "wrong3"]);

        try
        {
            var (ExitCode, Output) = ToolRunner.Run(dictPath, sample.Path);

            Assert.Equal(0, ExitCode);
            Assert.DoesNotContain(CorrectPassword, Output);
        }
        finally
        {
            File.Delete(dictPath);
        }
    }

    private static readonly byte[] FixedSalt = [0x90, 0xBB, 0xAE, 0xF8, 0xD1, 0xC9, 0x0B, 0xC2];

    /// <summary>
    /// 合成的 <c>-hp</c> 存档 + 与之匹配的 <see cref="ArchiveInfo"/>。
    /// <para>
    /// 真实 7-Zip 打开 <c>-hp</c> 归档时看到的是 <c>FileCount == 0</c> 且归档级
    /// <c>Encrypted</c> 为真——这里如实模拟这两个字段，因为探测器正是据此判断「能不能用头部判据」。
    /// </para>
    /// </summary>
    private sealed class HeaderEncryptedRar4 : IDisposable
    {
        public HeaderEncryptedRar4()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"ApttRar4Hp{Guid.NewGuid():N}.rar");

            byte[] plaintext = Enumerable.Range(0, 96).Select(v => (byte)(v * 7 + 1)).ToArray();
            Rar4ArchiveWriter.CreateHeaderEncrypted(Path, EntryName, plaintext, CorrectPassword, saltSeed: 0x3C);
        }

        public string Path { get; }

        public ArchiveInfo Info { get; } = new()
        {
            Type = SevenZipGuids.CLSID_CFormatRar,
            FileCount = 0,
            IsEncrypted = true,
            IsHeaderEncryption = true,
            SupportsQuickTest = false,
        };

        public void Dispose()
        {
            try
            {
                File.Delete(Path);
            }
            catch (IOException)
            {
                // 清理失败不影响结论
            }
        }
    }
}
