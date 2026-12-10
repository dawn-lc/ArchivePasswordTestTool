using ArchivePasswordTestTool.Proof;
using ArchivePasswordTestTool.Properties;
using Spectre.Console;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 在线密码共享交互：查询（id → 共享密码，置于队列优先测试）与回传（找到的密码共享给服务端）。
    /// 两个功能均为尽力而为：网络/服务端错误只给黄色提示，绝不阻断本地测试流程。
    /// <para>
    /// 索引键是<b>验证材料算出的 id</b>，不是整文件哈希——所以这里拿到的是
    /// <see cref="ProofMaterial"/> 而不是一个十六进制串。材料由调用方在测试开始时提取并缓存（§3.3）。
    /// </para>
    /// </summary>
    internal static class Sync
    {
        /// <summary>明文传输提示是否已经发过（只提醒一次；用网关而不是 bool 字段保证并发安全）</summary>
        private static int insecureWarned;

        /// <summary>
        /// 地址会把密码以明文送出网络时提醒一次。
        /// <para>
        /// 只在真正要发请求时调用：未配置服务的默认启动不会碰到这条路径。
        /// 用 <see cref="Interlocked.Exchange(ref int, int)"/> 做网关，工作进程/并行路径下也只打一行。
        /// </para>
        /// </summary>
        private static void WarnIfInsecure(string url)
        {
            if (!OnlineService.ShouldWarnInsecure(url) || Interlocked.Exchange(ref insecureWarned, 1) != 0)
            {
                return;
            }

            Ui.WriteWarning(string.Format(Resources.OnlineInsecureTransport, Ui.Escape(url)));
        }

        /// <summary>
        /// 在线服务是否已配置真实地址：默认值是占位地址（回环保留端口），
        /// 视为"未部署服务"。调用方用它决定是否值得去读材料。
        /// <para>
        /// 未配置时调用方应**静默跳过**（不提示）：该功能尚未上线，
        /// 默认配置下的每次运行都提示一遍只会变成噪声。
        /// </para>
        /// </summary>
        public static bool IsConfigured(string url)
        {
            return url != OnlineService.DefaultServiceUrl;
        }

        /// <summary>
        /// 向服务器查询 id 对应的共享密码：
        /// 无记录返回 null；网络/服务端错误打印黄色提示后返回 null，绝不阻断本地测试流程
        /// </summary>
        public static string? RequestOnlinePassword(string url, ProofMaterial material)
        {
            try
            {
                WarnIfInsecure(url);
                AnsiConsole.MarkupLine(string.Format(Resources.OnlineQueryRequesting, material.Id));

                var password = OnlineService.QueryPassword(url, material.Id);

                if (string.IsNullOrEmpty(password))
                {
                    Ui.WriteMuted(Resources.OnlineQueryEmpty);
                    return null;
                }
                AnsiConsole.MarkupLine(Resources.OnlineQueryReceived);
                return password;
            }
            catch (Exception ex)
            {
                AnsiConsole.MarkupLine($"[yellow]{string.Format(Resources.OnlineQueryFailed, Ui.Escape(ex.Message))}[/]");
                return null;
            }
        }

        /// <summary>回传找到的密码（尽力而为）：网络/服务端错误只打印黄色提示</summary>
        public static void ReportFoundPassword(string url, ProofMaterial material, string password, bool found)
        {
            if (!IsConfigured(url))
            {
                return;
            }

            try
            {
                WarnIfInsecure(url);
                AnsiConsole.MarkupLine(Resources.OnlineReportSending);
                string? serverId = OnlineService.ReportPassword(url, material, password, found);

                // 服务端重算的 id 与本地不同：两端规范化实现已经漂移，必须让用户看见——
                // 否则表现只是"查不中"，永远发现不了
                if (!string.IsNullOrEmpty(serverId) && serverId != material.Id)
                {
                    Ui.WriteWarning(string.Format(Resources.OnlineIdMismatch, Ui.Escape(serverId)));
                    return;
                }

                AnsiConsole.MarkupLine(Resources.OnlineReportDone);
            }
            catch (Exception ex)
            {
                AnsiConsole.MarkupLine($"[yellow]{string.Format(Resources.OnlineReportFailed, Ui.Escape(ex.Message))}[/]");
            }
        }
    }
}
