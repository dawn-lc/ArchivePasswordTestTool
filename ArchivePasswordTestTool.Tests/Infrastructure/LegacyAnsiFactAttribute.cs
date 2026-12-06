using System.Globalization;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 只在运行机器使用「传统」ANSI 代码页时执行（排除「Beta: 使用 Unicode UTF-8 提供全球语言支持」下的 65001）。
/// <para>
/// 用于验证「非 UTF-8 字典按系统 ANSI 解码」：当 ANSI 代码页本身就是 UTF-8 时，
/// 这个分支退化成与 UTF-8 相同，测试失去意义——此时应当跳过而不是伪造结果。
/// </para>
/// <para>
/// 用 <see cref="FactAttribute.Skip"/> 而不是「直接 return」：跳过会显示为 Skipped，
/// 而提前 return 会在报告里变成 Passed——那是假绿。
/// </para>
/// </summary>
public sealed class LegacyAnsiFactAttribute : FactAttribute
{
    public LegacyAnsiFactAttribute()
    {
        int codePage = CultureInfo.CurrentCulture.TextInfo.ANSICodePage;
        if (codePage <= 0)
        {
            Skip = "无法确定当前 ANSI 代码页";
        }
        else if (codePage == 65001)
        {
            Skip = "当前 ANSI 代码页就是 UTF-8（系统已启用 Unicode UTF-8 选项），该分支与 UTF-8 相同";
        }
    }
}
