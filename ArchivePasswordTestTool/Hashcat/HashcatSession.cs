namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>一次 hashcat 尝试的结局</summary>
    internal enum HashcatAttempt
    {
        /// <summary>hashcat 跑出密码，且已通过 7-Zip 复核</summary>
        Cracked,

        /// <summary>hashcat 把字典跑完了，确认没有这个密码</summary>
        Exhausted,

        /// <summary>hashcat 无法就绪（下载失败、缺少模式、导出不支持等）</summary>
        Unavailable,

        /// <summary>hashcat 运行中出错或被取消</summary>
        Failed,
    }

    /// <summary>hashcat 尝试的结果</summary>
    internal sealed class HashcatSessionResult
    {
        public required HashcatAttempt Attempt { get; init; }

        /// <summary>命中且复核通过时的密码</summary>
        public string? Password { get; init; }

        /// <summary>不可用 / 失败的原因（直接展示给用户）</summary>
        public string? Error { get; init; }

        /// <summary>规范化说明（导出器做过的取舍，必须如实转告）</summary>
        public IReadOnlyList<string> Notes { get; init; } = [];

        /// <summary>参与测试的候选数（结果面板用）</summary>
        public int PasswordCount { get; init; }
    }

    /// <summary>
    /// 把「下载 hashcat → 准备输入 → 调用 → 读回结果」串成一次可复用的尝试。
    /// <para>
    /// <b>不负责复核</b>：密码是否真的正确由调用方用 7-Zip 再验一遍。
    /// hashcat 的结论只是<b>候选</b>，不是终局——这与快速判错的既有原则一致
    /// （筛选结果永远不当结论用）。
    /// </para>
    /// <para>
    /// 失败<b>不抛异常</b>：调用方要在失败后回退到本方案，异常会让这条回退路径变得难以穷尽。
    /// 每一种失败都映射成一个明确的 <see cref="HashcatAttempt"/> 与可展示的原因。
    /// </para>
    /// </summary>
    internal static class HashcatSession
    {
        /// <summary>
        /// 执行一次 hashcat 尝试。
        /// </summary>
        /// <param name="sevenZipDllPath">解压 hashcat 用的内嵌 / 已安装 <c>7z.dll</c></param>
        /// <param name="volumePaths">归档（含分卷）路径，按顺序</param>
        /// <param name="info">已探测的归档信息</param>
        /// <param name="dictionaryPath">原始字典路径（内部会做编码规范化）</param>
        /// <param name="report">进度文案回调</param>
        /// <param name="onProgress">hashcat 进度回调</param>
        /// <param name="token">取消令牌</param>
        public static HashcatSessionResult Run(
            string sevenZipDllPath,
            IReadOnlyList<string> volumePaths,
            ArchiveInfo info,
            string dictionaryPath,
            Action<string>? report = null,
            Action<HashcatProgress>? onProgress = null,
            CancellationToken token = default)
        {
            HashcatInstallResult install;
            try
            {
                install = HashcatInstaller.EnsureInstalled(sevenZipDllPath, report);
            }
            catch (Exception ex)
            {
                return Unavailable(ex.Message);
            }

            if (!install.Success)
            {
                return Unavailable(install.Error);
            }

            string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttHashcatPrep-{Guid.NewGuid():N}");

            try
            {
                Directory.CreateDirectory(workDirectory);

                HashcatExport export = HashcatPreparation.TryPrepare(
                    volumePaths, info, dictionaryPath, workDirectory, out HashcatInputs? inputs);

                if (!export.IsSupported || inputs is null)
                {
                    // 导出器拒绝时绝不降级：给 hashcat 一份字段错位的 hash，
                    // 它只会跑完字典说没找到，用户无法与「密码不在字典里」区分
                    return new HashcatSessionResult
                    {
                        Attempt = HashcatAttempt.Unavailable,
                        Error = export.Detail ?? export.Reason.ToString(),
                    };
                }

                HashcatRunResult run = HashcatRunner.Run(install.ExecutablePath!, inputs, onProgress, token);

                return run.Status switch
                {
                    HashcatRunStatus.Cracked => new HashcatSessionResult
                    {
                        Attempt = HashcatAttempt.Cracked,
                        Password = run.Password,
                        Notes = inputs.Notes,
                        PasswordCount = inputs.PasswordCount,
                    },
                    HashcatRunStatus.Exhausted => new HashcatSessionResult
                    {
                        Attempt = HashcatAttempt.Exhausted,
                        Notes = inputs.Notes,
                        PasswordCount = inputs.PasswordCount,
                    },
                    HashcatRunStatus.Aborted => new HashcatSessionResult
                    {
                        Attempt = HashcatAttempt.Failed,
                        Error = run.Error,
                    },
                    _ => new HashcatSessionResult
                    {
                        Attempt = HashcatAttempt.Failed,
                        Error = ComposeFailure(run),
                    },
                };
            }
            catch (Exception ex)
            {
                return new HashcatSessionResult
                {
                    Attempt = HashcatAttempt.Failed,
                    Error = ex.Message,
                };
            }
            finally
            {
                TryDeleteDirectory(workDirectory);
            }
        }

        private static HashcatSessionResult Unavailable(string? error) => new()
        {
            Attempt = HashcatAttempt.Unavailable,
            Error = string.IsNullOrWhiteSpace(error) ? "hashcat 无法使用。" : error,
        };

        /// <summary>
        /// 失败原因 = 我们的判断 + hashcat 自己的最后几句输出。
        /// <para>
        /// 只报「退出码 -2」对用户毫无用处：hashcat 真正的原因（缺少 OpenCL 设备、模块加载失败、
        /// hash 串不合法）都写在它的输出里。诊断队列只保留尾部若干行，不会把整篇日志塞进界面。
        /// </para>
        /// </summary>
        private static string ComposeFailure(HashcatRunResult run)
        {
            string head = run.Error ?? "hashcat 未能完成。";

            if (run.Diagnostics.Count == 0)
            {
                return head;
            }

            var tail = new System.Text.StringBuilder();
            int start = Math.Max(0, run.Diagnostics.Count - 3);
            for (int i = start; i < run.Diagnostics.Count; i++)
            {
                string line = run.Diagnostics[i].Trim();
                if (line.Length == 0)
                {
                    continue;
                }

                if (tail.Length > 0)
                {
                    _ = tail.Append(" / ");
                }

                _ = tail.Append(line);
            }

            return tail.Length == 0 ? head : $"{head} [{tail}]";
        }

        private static void TryDeleteDirectory(string path)
        {
            try
            {
                if (Directory.Exists(path))
                {
                    Directory.Delete(path, recursive: true);
                }
            }
            catch (Exception)
            {
                // 临时目录清理失败不影响结果
            }
        }
    }
}
