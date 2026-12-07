using ArchivePasswordTestTool.Properties;
using System.Globalization;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 进度条上的并行度列。
/// <para>
/// 并行度从「开跑前的信息面板」搬到这里，理由见 <see cref="ParallelismColumn"/> 的类注释：
/// 它是本次运行多宽的参数，不是压缩包的属性。这里锁两件事：
/// ① 文本用的是面板里同一个资源标签，界面不会出现两套叫法；
/// ② 数字按当前 culture 格式化（千分位等），与大字典条数一致。
/// </para>
/// </summary>
public sealed class ParallelismColumnTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(20)]
    public void FormatUsesSharedLabel(int parallelism)
    {
        string text = ParallelismColumn.Format(parallelism);

        Assert.StartsWith(Resources.InfoParallelism, text, StringComparison.Ordinal);
        Assert.EndsWith(parallelism.ToString("N0", CultureInfo.CurrentCulture), text, StringComparison.Ordinal);
    }

    /// <summary>
    /// 并行度不是一个可以「没有」的量：调用方只在确有并行度时加这一列
    /// （hashcat 后端不加）。这里只确认 0 不会被格式化成空串——
    /// 真出现 0 说明调用方判断错了，界面上必须看得出来。
    /// </summary>
    [Fact]
    public void ZeroIsStillVisible()
    {
        Assert.EndsWith("0", ParallelismColumn.Format(0), StringComparison.Ordinal);
    }
}
