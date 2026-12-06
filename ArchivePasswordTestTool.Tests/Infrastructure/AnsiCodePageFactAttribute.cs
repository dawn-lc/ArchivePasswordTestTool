using System.Globalization;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 只在运行机器的 ANSI 代码页等于指定值时执行。
/// <para>
/// 用于验证「非 UTF-8 字典按系统 ANSI 解码」这类与区域设置强相关的行为：
/// 同一个字节序列在不同 ANSI 代码页下解出的文本完全不同，因此断言不能跨区域设置通用。
/// 例如 GBK 中文样本只在 936 的机器上才有意义，在 1252 的机器上本就应该解成另一段文本。
/// </para>
/// <para>
/// 用 <see cref="FactAttribute.Skip"/> 而不是「直接 return」：跳过会显示为 Skipped，
/// 而提前 return 会在报告里变成 Passed——那是假绿。
/// </para>
/// </summary>
public sealed class AnsiCodePageFactAttribute : FactAttribute
{
    public AnsiCodePageFactAttribute(int codePage)
    {
        int actual = CultureInfo.CurrentCulture.TextInfo.ANSICodePage;
        if (actual != codePage)
        {
            Skip = $"需要 ANSI 代码页 {codePage}，当前为 {actual}";
        }
    }
}
