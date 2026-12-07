using ArchivePasswordTestTool.Properties;
using System.Globalization;
using Spectre.Console;
using Spectre.Console.Rendering;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 进度条里的并行度列（如 <c>并行度 20</c>）。
    /// <para>
    /// 为什么放在进度条而不是信息面板：并行度是「这次跑得多宽」的**运行参数**，
    /// 与「测的是哪个包」不是同一类信息。面板在开跑前一次性印完就固定了，
    /// 而并行度正是用户盯着进度条时会问的那件事——它会因为走了不同的后端
    /// （快筛按逻辑核、全量解密按物理核、多进程按进程数）而不同，得挨着进度看。
    /// </para>
    /// <para>
    /// hashcat 后端**不加这一列**：那时并行度由显卡的 SM 数量决定，跟本进程开几个线程无关，
    /// 把它印出来只会误导。
    /// </para>
    /// <para>
    /// 非交互终端（重定向输出）下 Spectre 走 <c>FallbackProgressRenderer</c>，只打印
    /// 「描述: 百分比」，本列不参与渲染——日志不会被这类装饰文本污染。
    /// </para>
    /// </summary>
    internal sealed class ParallelismColumn(int parallelism) : ProgressColumn
    {
        /// <summary>与面板里其它次要数值一致的灰色，避免与绿色速度列抢注意力</summary>
        private static readonly Style ValueStyle = new(foreground: Color.Grey);

        /// <inheritdoc />
        public override IRenderable Render(RenderOptions options, ProgressTask task, TimeSpan deltaTime) =>
            new Text(Format(parallelism), ValueStyle);

        /// <summary>列文本，如 <c>并行度 20</c>。抽成静态方法便于直接断言，不必走渲染管线。</summary>
        internal static string Format(int parallelism) =>
            $"{Resources.InfoParallelism} {parallelism.ToString(CultureInfo.CurrentCulture)}";
    }
}
