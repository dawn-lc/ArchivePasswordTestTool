using System.Globalization;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>
/// 运行机器的 ANSI 代码页及其可表示文本。
/// <para>
/// 为什么需要它：字典编码探测的末级回退是「系统 ANSI 代码页」，所以「非 UTF-8 字典」的字节内容
/// 必然与运行机器的区域设置绑定。断言若写死某个代码页（例如 936），在别的机器上就会失败；
/// 用这里的方法按当前代码页生成样本，用例就与区域设置无关。
/// </para>
/// </summary>
internal static class AnsiText
{
    /// <summary>当前 ANSI 代码页</summary>
    public static int CodePage => CultureInfo.CurrentCulture.TextInfo.ANSICodePage;

    /// <summary>当前 ANSI 代码页对应的编码（已注册 CodePages 提供程序）</summary>
    public static System.Text.Encoding Ansi
    {
        get
        {
            DictionaryEncoding.EnsureCodePagesRegistered();
            return System.Text.Encoding.GetEncoding(CodePage);
        }
    }

    /// <summary>按当前 ANSI 代码页编码</summary>
    public static byte[] Bytes(string text) => Ansi.GetBytes(text);

    /// <summary>
    /// 返回一段「当前代码页能无损表示、且不是纯 ASCII」的文本。
    /// 按「中日韩 → 西欧 → 西里尔」依次尝试，取第一个可往返的候选。
    /// 全部不可表示时退回纯 ASCII（调用方应已用门控排除这种情形）。
    /// </summary>
    public static string NonAsciiSample()
    {
        System.Text.Encoding ansi = Ansi;

        foreach (string candidate in new[] { "密码", "パスワード", "비밀번호", "café", "пароль" })
        {
            if (ansi.GetString(ansi.GetBytes(candidate)) == candidate)
            {
                return candidate;
            }
        }

        return "password";
    }
}
