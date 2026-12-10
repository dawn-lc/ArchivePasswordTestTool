namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 命令行参数读取辅助。-Flag 形式的参数与其后的值成对出现。
    /// 消费方：Options（主流程参数解析）、MultiProcess（工作进程 -F/-lib）。
    /// </summary>
    internal static class Arguments
    {
        /// <summary>
        /// 剥离资源管理器拖放带上的引号并去掉首尾空白。
        /// 拖入窗口或粘贴的路径常带双引号（含空格路径的默认形式），
        /// 所有接收路径的入口（-D/-F/-lib/-Api、交互引导、工作进程参数）都走这一处。
        /// </summary>
        public static string Unquote(string value) => value.Replace("\"", "").Trim();

        /// <summary>Flag 是否存在且具有非空值</summary>
        public static bool StartupParametersCheck(string[] args, string flag) =>
            !string.IsNullOrEmpty(GetParameter(args, flag, string.Empty));

        /// <summary>
        /// 读取 Flag 的值；缺 Flag/缺值/转换失败时返回 <paramref name="defaultValue" />
        /// <para>
        /// 匹配 Flag 名时忽略大小写，与 <c>Options.HasFlag</c> 保持一致：
        /// 同一份命令行里 <c>-noquery</c> 能识别而 <c>-d dict.txt</c> 不识别，属于最难解释的那类失败。
        /// Windows 上用户手打参数混大小写是常态。
        /// </para>
        /// </summary>
        public static T GetParameter<T>(string[] args, string flag, T defaultValue)
        {
            string expected = "-" + flag;
            int index = Array.FindIndex(
                args,
                argument => argument.Equals(expected, StringComparison.OrdinalIgnoreCase));

            if (index < 0 || index + 1 >= args.Length || args[index + 1].Length == 0)
            {
                return defaultValue;
            }

            try
            {
                return (T)Convert.ChangeType(args[index + 1], typeof(T));
            }
            catch (Exception)
            {
                return defaultValue;
            }
        }
    }
}
