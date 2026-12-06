using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 准备层测试：交给 hashcat 的每个路径都必须是绝对路径。
/// <para>
/// 这条不是洁癖。hashcat 的工作目录被固定成它自己的安装目录（它按相对路径找
/// <c>modules/</c> 与 <c>OpenCL/</c>），所以在那里解析用户给的相对字典路径必然失败，
/// 表现为 <c>hashcat 以未预期的退出码 -2 结束</c> + <c>No such file or directory</c>。
/// 这个缺陷在开发时被端到端跑出来一次，却不会在任何「路径都写死成绝对」的测试里出现。
/// </para>
/// <para>
/// 测试不切换当前目录：那会影响并行运行的其他测试。改为把测试数据路径换算成
/// <b>相对于当前目录</b>的形式传入——这正是用户随手敲相对路径时的形状。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class HashcatPreparationTests(TestDataFixture fx)
{
    [Fact]
    public void DictionaryPathIsMadeAbsolute()
    {
        string archive = fx.Archive("Secret.7z");
        string dictionary = fx.Dict("DictOK.txt");

        // 相对当前目录（dotnet test 的 cwd 在 bin/... 下，与 TestData 同一卷）
        string relativeDictionary = Path.GetRelativePath(Directory.GetCurrentDirectory(), dictionary);
        if (Path.IsPathRooted(relativeDictionary))
        {
            // 仓库与临时目录跨卷时无法构造相对路径：此时该断言没有意义，直接跳过
            return;
        }

        string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttPrep{Guid.NewGuid():N}");

        try
        {
            HashcatExport export = HashcatPreparation.TryPrepare(
                [archive],
                CreateInfo(archive),
                relativeDictionary,
                workDirectory,
                out HashcatInputs? inputs);

            Assert.True(export.IsSupported, export.Detail);
            Assert.NotNull(inputs);

            Assert.True(Path.IsPathRooted(inputs!.DictionaryPath), $"字典路径未转为绝对路径：{inputs.DictionaryPath}");
            Assert.True(File.Exists(inputs.DictionaryPath), $"转换后的字典路径不存在：{inputs.DictionaryPath}");
            Assert.True(Path.IsPathRooted(inputs.HashFilePath));
            Assert.True(File.Exists(inputs.HashFilePath));
        }
        finally
        {
            TryDelete(workDirectory);
        }
    }

    private static ArchiveInfo CreateInfo(string archivePath)
    {
        var (format, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

        return new ArchiveInfo
        {
            Type = format,
            SignatureOffset = signatureOffset,
            IsEncrypted = true,
        };
    }

    private static void TryDelete(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (IOException)
        {
            // 清理失败不影响结论
        }
    }
}
