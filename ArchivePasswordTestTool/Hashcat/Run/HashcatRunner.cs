using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>一次 hashcat 运行的结果分类</summary>
    internal enum HashcatRunStatus
    {
        /// <summary>已破解（hashcat 退出码 0，且 outfile 里有密码）</summary>
        Cracked,

        /// <summary>字典跑完但没有命中（hashcat 退出码 1）</summary>
        Exhausted,

        /// <summary>被中止（Ctrl+C / 取消 / restore checkpoint）——不能当成「没找到」</summary>
        Aborted,

        /// <summary>hashcat 报错或进程启动失败</summary>
        Failed,
    }

    /// <summary>运行中的进度快照（来自 hashcat 的 <c>--status-json</c> 输出）</summary>
    internal sealed class HashcatProgress
    {
        /// <summary>已尝试的候选数</summary>
        public required long Done { get; init; }

        /// <summary>候选总数</summary>
        public required long Total { get; init; }

        /// <summary>完成比例（0–1）；总数未知时为 0</summary>
        public double Fraction => Total > 0 ? Math.Clamp((double)Done / Total, 0, 1) : 0;

        /// <summary>各设备报告的合计速度（候选/秒）；取不到时为 0</summary>
        public long SpeedPerSecond { get; init; }

        /// <summary>按当前速度估算的剩余时间；速度未知时为 null</summary>
        public TimeSpan? EstimatedRemaining =>
            SpeedPerSecond > 0 && Total > Done
                ? TimeSpan.FromSeconds((double)(Total - Done) / SpeedPerSecond)
                : null;
    }

    /// <summary>一次 hashcat 运行的完整结果</summary>
    internal sealed class HashcatRunResult
    {
        public required HashcatRunStatus Status { get; init; }

        /// <summary>命中时的密码（仅 <see cref="HashcatRunStatus.Cracked"/> 时非空）</summary>
        public string? Password { get; init; }

        /// <summary>hashcat 的退出码（进程未能启动时为 <see langword="null"/>）</summary>
        public int? ExitCode { get; init; }

        /// <summary>失败原因（直接展示给用户）</summary>
        public string? Error { get; init; }

        /// <summary>最后几条状态行与 stderr，用于失败时定位（不含敏感信息）</summary>
        public IReadOnlyList<string> Diagnostics { get; init; } = [];

        /// <summary>运行耗时</summary>
        public TimeSpan Duration { get; init; }

        /// <summary>是否「跑完了」（命中或穷尽）——中止与错误都不算</summary>
        public bool Completed => Status is HashcatRunStatus.Cracked or HashcatRunStatus.Exhausted;
    }

    /// <summary>
    /// 调用 hashcat 跑一次字典攻击，并把它的输出翻译成结果。
    /// <para>
    /// <b>本类只负责「调用 + 读结果」</b>：hash 与字典由 <see cref="HashcatPreparation"/> 准备，
    /// hashcat 的获取由 <see cref="HashcatInstaller"/> 负责。命中之后要不要用 7-Zip 复核是调用方的策略。
    /// </para>
    /// <para>
    /// 必须守住的细节（全部来自实测）：
    /// <list type="bullet">
    /// <item><b>工作目录必须是 hashcat 所在目录</b>：它按相对路径找 <c>modules/</c> 与 <c>OpenCL/</c>，换个 cwd 就报找不到模块。</item>
    /// <item><b>重定向 stdin 并立即关闭</b>：无控制台句柄时 hashcat 会卡死在初始化（进程存活、CPU 不增长）。</item>
    /// <item><b>stdout 与 stderr 必须并行异步读，而且分隔符不只换行</b>：两条流各自 4 KB 缓冲，串行读会双方互等而死锁；
    /// 且定时状态是用 <c>\r</c> 回行首覆写的（实测 9 秒运行有 119 个 CR、95 个 LF），按行读会把整段运行的状态块积成一坨。</item>
    /// <item><b>potfile 与 outfile 都指向临时目录</b>：默认 potfile 在用户主目录，一次污染会永久改变该用户后续所有 hashcat 行为。</item>
    /// <item><b>进度用 <c>--status-json</c> 读，不解析人类可读的状态屏</b>：状态屏是给人看的，字段顺序、列宽与字段名都在版本之间变过；
    /// JSON 是机器接口，实测给出 <c>status</c>（5 = 已穷尽、6 = 已破解）、<c>progress</c>（<c>[已试, 总数]</c>）与
    /// <c>devices[].speed</c>（每秒候选数）。该选项由 hashcat 8.1.0 起提供，本项目只支持带它的版本。</item>
    /// <item><b>退出码只有 0/1 能当「跑完了」</b>：2 中止、3 checkpoint、4 显存/运行错误、255 错误，都必须如实上报而不是当成「没找到」。</item>
    /// </list>
    /// </para>
    /// </summary>
    internal static class HashcatRunner
    {
        /// <summary>状态轮询间隔（秒）。太密会让 hashcat 自己的进度输出成为瓶颈。</summary>
        private const int StatusTimerSeconds = 2;

        /// <summary>失败时保留的最后诊断行数（只留尾部，避免大字典跑满内存）</summary>
        private const int MaxDiagnostics = 20;

        /// <summary>单行缓冲上限（字符）。状态块通常一两 KB；超长只可能是异常输入。</summary>
        private const int MaxLineLength = 64 * 1024;

        /// <summary>没有显式超时时，等待进程退出的兜底上限</summary>
        private static readonly TimeSpan HardTimeout = TimeSpan.FromHours(6);

        /// <summary>
        /// 运行一次字典攻击。
        /// </summary>
        /// <param name="executablePath"><c>hashcat.exe</c> 的绝对路径</param>
        /// <param name="inputs">已准备好的 hash 文件、字典、模式</param>
        /// <param name="onProgress">进度回调（每 <see cref="StatusTimerSeconds"/> 秒一次，可为空）</param>
        /// <param name="token">取消令牌；取消时终止整棵进程树并返回 <see cref="HashcatRunStatus.Aborted"/></param>
        public static HashcatRunResult Run(
            string executablePath,
            HashcatInputs inputs,
            Action<HashcatProgress>? onProgress = null,
            CancellationToken token = default)
        {
            DateTime started = DateTime.UtcNow;
            string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttHashcat-{Guid.NewGuid():N}");
            Directory.CreateDirectory(workDirectory);

            try
            {
                return RunCore(executablePath, inputs, workDirectory, onProgress, token, started);
            }
            finally
            {
                TryDeleteDirectory(workDirectory);
            }
        }

        private static HashcatRunResult RunCore(
            string executablePath,
            HashcatInputs inputs,
            string workDirectory,
            Action<HashcatProgress>? onProgress,
            CancellationToken token,
            DateTime started)
        {
            string outfilePath = Path.Combine(workDirectory, "cracked.txt");
            string potfilePath = Path.Combine(workDirectory, "hashcat.potfile");

            var diagnostics = new Queue<string>();
            var status = new StatusAccumulator(diagnostics, onProgress);

            var startInfo = new ProcessStartInfo
            {
                FileName = executablePath,

                // hashcat 以自身目录为根查找 modules/ 与 OpenCL/，不能用调用方的 cwd
                WorkingDirectory = Path.GetDirectoryName(executablePath) ?? Environment.CurrentDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                UseShellExecute = false,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };

            foreach (string argument in BuildArguments(inputs, outfilePath, potfilePath))
            {
                startInfo.ArgumentList.Add(argument);
            }

            using var process = new Process { StartInfo = startInfo };

            try
            {
                if (!process.Start())
                {
                    return Failed(null, "hashcat 进程未能启动。", diagnostics, DateTime.UtcNow - started);
                }
            }
            catch (Exception ex)
            {
                // 典型原因：路径不对、被杀软拦截、缺少依赖 dll
                return Failed(null, ex.Message, diagnostics, DateTime.UtcNow - started);
            }

            // 无控制台句柄时 hashcat 会卡死在初始化；给一个立即关闭的 stdin 让它拿到 EOF
            try
            {
                process.StandardInput.Close();
            }
            catch (IOException)
            {
                // 进程已退出，无所谓
            }

            // 不能用 BeginOutputReadLine：定时状态是用 \r 回到行首覆写的，按行读会把整段
            // 运行期间的状态块全积在同一个“行”里，直到进程退出才交付——进度因此永远是 0%。
            Task outputPump = PumpAsync(process.StandardOutput, status.Feed);
            Task errorPump = PumpAsync(process.StandardError, status.FeedError);

            using CancellationTokenRegistration registration = token.Register(() =>
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception)
                {
                    // 已退出 / 无权限：忽略，退出码会说明结果
                }
            });

            try
            {
                if (!process.WaitForExit((int)HardTimeout.TotalMilliseconds))
                {
                    TryKill(process);
                    return Failed(null, $"hashcat 超过 {HardTimeout.TotalHours:0} 小时未退出，已终止。", diagnostics, DateTime.UtcNow - started);
                }

                // 进程退出后再等读取任务收尾，否则可能丢掉最后一行（含错误原因）
                _ = Task.WaitAll([outputPump, errorPump], TimeSpan.FromSeconds(10));
            }
            catch (Exception ex)
            {
                return Failed(process.HasExited ? process.ExitCode : null, ex.Message, diagnostics, DateTime.UtcNow - started);
            }

            int exitCode = process.ExitCode;
            TimeSpan duration = DateTime.UtcNow - started;

            // 主动取消时进程是被我们杀掉的，退出码是平台相关值（Windows 上是 -1），
            // 不能落入「未预期退出码」分支——那是用户自己按了取消，不是故障
            if (token.IsCancellationRequested)
            {
                return Aborted("已取消本次测密。", exitCode, diagnostics, duration);
            }

            return exitCode switch
            {
                0 => Cracked(ReadPassword(outfilePath), exitCode, diagnostics, duration),
                1 => new HashcatRunResult
                {
                    Status = HashcatRunStatus.Exhausted,
                    ExitCode = exitCode,
                    Duration = duration,
                    Diagnostics = [.. diagnostics],
                },
                2 => Aborted("hashcat 被中止（Ctrl+C 或收到中断信号）。", exitCode, diagnostics, duration),
                3 => Aborted("hashcat 以 restore checkpoint 方式退出，本次没有跑完。", exitCode, diagnostics, duration),
                4 => Failed(exitCode, "hashcat 运行错误（常见原因：显存不足）。", diagnostics, duration),
                255 => Failed(exitCode, "hashcat 报告错误：" + status.LastError(), diagnostics, duration),
                _ => Failed(exitCode, $"hashcat 以未预期的退出码 {exitCode} 结束。", diagnostics, duration),
            };
        }

        /// <summary>组装命令行。顺序无关，但保持与文档 §9 一致便于人工复核。</summary>
        private static IEnumerable<string> BuildArguments(
            HashcatInputs inputs,
            string outfilePath,
            string potfilePath)
        {
            yield return "-m";
            yield return inputs.Mode.Number().ToString(CultureInfo.InvariantCulture);

            yield return "-a";
            yield return "0";

            // potfile 必须留在临时目录：默认在用户主目录，污染后会影响该用户后续所有 hashcat 使用
            yield return "--potfile-path";
            yield return potfilePath;

            yield return "--outfile";
            yield return outfilePath;

            // 2 = 纯密码（不带 hash 前缀），避免再切一次 ':'（密码本身可能含冒号）
            yield return "--outfile-format";
            yield return "2";

            yield return "--status";
            yield return "--status-timer";
            yield return StatusTimerSeconds.ToString(CultureInfo.InvariantCulture);

            // 机器可读的状态块：不解析人类可读的状态屏（字段顺序与列宽随版本变）
            yield return "--status-json";

            // 不写 restore 文件（它默认落在 cwd，也就是 hashcat 安装目录）
            yield return "--restore-disable";

            // 同理，hashcat.log 也默认写在 cwd。缓存目录是共享的、可能被用户长期保留，
            // 不该因为跑过几次就多出一份记录运行时间与设备信息的日志（实测确认会写）。
            yield return "--logfile-disable";

            if (inputs.EncodingFrom is { Length: > 0 } encodingFrom)
            {
                yield return "--encoding-from";
                yield return encodingFrom;
                yield return "--encoding-to";
                yield return "utf-8";
            }

            yield return inputs.HashFilePath;
            yield return inputs.DictionaryPath;
        }

        /// <summary>读 outfile 的第一行作为密码；空文件说明「退出码 0 但没有产出」，不能报成功</summary>
        private static string? ReadPassword(string outfilePath)
        {
            if (!File.Exists(outfilePath))
            {
                return null;
            }

            foreach (string line in File.ReadLines(outfilePath))
            {
                string password = line.TrimEnd('\r', '\n');
                if (password.Length > 0)
                {
                    return password;
                }
            }

            return null;
        }

        private static HashcatRunResult Cracked(
            string? password,
            int exitCode,
            Queue<string> diagnostics,
            TimeSpan duration)
        {
            if (password is null)
            {
                // 退出码 0 但 outfile 是空的：hashcat 自己认为命中了，我们却拿不到密码。
                // 当成失败而不是「已破解」，否则上层会拿着 null 去复核
                return new HashcatRunResult
                {
                    Status = HashcatRunStatus.Failed,
                    ExitCode = exitCode,
                    Error = "hashcat 报告已破解，但没有在输出文件里找到密码。",
                    Duration = duration,
                    Diagnostics = [.. diagnostics],
                };
            }

            return new HashcatRunResult
            {
                Status = HashcatRunStatus.Cracked,
                Password = password,
                ExitCode = exitCode,
                Duration = duration,
                Diagnostics = [.. diagnostics],
            };
        }

        private static HashcatRunResult Aborted(
            string error,
            int exitCode,
            Queue<string> diagnostics,
            TimeSpan duration) =>
            new()
            {
                Status = HashcatRunStatus.Aborted,
                ExitCode = exitCode,
                Error = error,
                Duration = duration,
                Diagnostics = [.. diagnostics],
            };

        private static HashcatRunResult Failed(
            int? exitCode,
            string error,
            Queue<string> diagnostics,
            TimeSpan duration) =>
            new()
            {
                Status = HashcatRunStatus.Failed,
                ExitCode = exitCode,
                Error = error,
                Duration = duration,
                Diagnostics = [.. diagnostics],
            };

        /// <summary>
        /// 持续读取一个文本流，按 <c>\r</c> 与 <c>\n</c> 双重分隔符切行。
        /// <para>
        /// 为什么不能直接用 <see cref="Process.BeginOutputReadLine"/>：hashcat 的定时状态是用
        /// <c>\r</c> 回到行首覆写的（实测 9 秒运行的 stdout 里有 119 个 CR、95 个 LF），
        /// 按「换行」读会把整段运行期间的状态块积在同一个逻辑行里，直到进程退出才交付。
        /// </para>
        /// <para>
        /// 单行长度设了上限：异常输入（例如把整个归档当字典）不应把内存吃光。
        /// </para>
        /// </summary>
        private static Task PumpAsync(StreamReader reader, Action<string> onLine)
        {
            return Task.Run(async () =>
            {
                char[] buffer = new char[4096];
                var current = new StringBuilder();

                while (true)
                {
                    int read;
                    try
                    {
                        read = await reader.ReadAsync(buffer).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                        // 进程被杀时读取会中断：把已读到的部分交出去就够了
                        break;
                    }

                    if (read <= 0)
                    {
                        break;
                    }

                    for (int i = 0; i < read; i++)
                    {
                        char character = buffer[i];
                        if (character is '\r' or '\n')
                        {
                            if (current.Length > 0)
                            {
                                onLine(current.ToString());
                                _ = current.Clear();
                            }

                            continue;
                        }

                        if (current.Length >= MaxLineLength)
                        {
                            // 超长行（不是状态块）：截断并立即交出去，不无限累积
                            onLine(current.ToString());
                            _ = current.Clear();
                        }

                        _ = current.Append(character);
                    }
                }

                if (current.Length > 0)
                {
                    onLine(current.ToString());
                }
            });
        }

        private static void TryKill(Process process)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // 已退出
            }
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

        /// <summary>
        /// 把 hashcat 的 stdout 翻译成结果。
        /// <para>
        /// <b>只认 <c>--status-json</c> 输出</b>：日常日志与 JSON 混在同一条流里，
        /// 因此只对以 <c>{</c> 开头的行尝试反序列化，其余行原样丢进诊断队列。
        /// 不解析人类可读的状态屏——那是给人看的，字段名、顺序与列宽都随版本变化。
        /// </para>
        /// </summary>
        private sealed class StatusAccumulator(Queue<string> diagnostics, Action<HashcatProgress>? onProgress)
        {
            /// <summary>调试用：把每个状态 JSON 原样追写到该文件（未设则不写）。</summary>
            private static readonly string? TracePath = Environment.GetEnvironmentVariable("APTT_HASHCAT_STATUS_LOG");

            private string lastError = "（无输出）";

            public void Feed(string line)
            {
                if (TryParseStatusJson(line, out HashcatStatusSnapshot snapshot))
                {
                    Trace(line);

                    // progress 是 [已尝试, 总数]；总数无效时宁可不上报进度，也不上报一个错的比例
                    if (snapshot.Progress is [long done, long total] && total > 0)
                    {
                        onProgress?.Invoke(new HashcatProgress
                        {
                            Done = done,
                            Total = total,
                            SpeedPerSecond = snapshot.Devices?.Sum(device => device.Speed) ?? 0,
                        });
                    }

                    return;
                }

                Enqueue(line);
            }

            public void FeedError(string line)
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    lastError = line.Trim();
                }

                Enqueue("stderr: " + line);
            }

            public string LastError() => lastError;

            private static void Trace(string line)
            {
                if (TracePath is null)
                {
                    return;
                }

                try
                {
                    File.AppendAllText(TracePath, line + Environment.NewLine);
                }
                catch (Exception)
                {
                    // 诊断输出失败不影响运行
                }
            }

            private void Enqueue(string line)
            {
                diagnostics.Enqueue(line);
                while (diagnostics.Count > MaxDiagnostics)
                {
                    _ = diagnostics.Dequeue();
                }
            }
        }

        /// <summary>
        /// 尝试把一行 stdout 解析成状态快照。非 JSON 行（初始化日志、设备警告）返回 <see langword="false"/>。
        /// <para>
        /// 解析失败不能影响运行：hashcat 在 JSON 之外还会打印多行诊断信息，
        /// 一次反序列化失败只意味着「这一行不是状态块」。
        /// </para>
        /// </summary>
        internal static bool TryParseStatusJson(string line, out HashcatStatusSnapshot snapshot)
        {
            snapshot = null!;

            string trimmed = line.TrimStart();
            if (trimmed.Length == 0 || trimmed[0] != '{')
            {
                return false;
            }

            try
            {
                if (JsonSerializer.Deserialize(trimmed, HashcatStatusJsonContext.Default.HashcatStatusSnapshot) is not { } parsed)
                {
                    return false;
                }

                snapshot = parsed;
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// hashcat <c>--status-json</c> 的形状（只保留用到的字段）。
    /// <para>
    /// 实测字段：<c>status</c>（5 = 已穷尽、6 = 已破解）、<c>progress</c>（<c>[已尝试, 总数]</c>）、
    /// <c>devices[].speed</c>（每设备候选/秒）。其余字段（guess、时间戳、温度）对我们无用，不声明。
    /// </para>
    /// </summary>
    internal sealed class HashcatStatusSnapshot
    {
        /// <summary>会话状态码：5 = 已穷尽，6 = 已破解</summary>
        [JsonPropertyName("status")]
        public int Status { get; set; }

        /// <summary><c>[已尝试, 总数]</c></summary>
        [JsonPropertyName("progress")]
        public long[]? Progress { get; set; }

        /// <summary>参与运算的设备</summary>
        [JsonPropertyName("devices")]
        public List<HashcatStatusDevice>? Devices { get; set; }
    }

    /// <summary>单台设备的状态</summary>
    internal sealed class HashcatStatusDevice
    {
        /// <summary>该设备的候选速度（候选/秒）</summary>
        [JsonPropertyName("speed")]
        public long Speed { get; set; }
    }

    /// <summary>
    /// 状态 JSON 的源生成上下文。
    /// <para>
    /// 必须源生成：本程序以 Native AOT 发布，裁剪后基于反射的 <c>JsonSerializer</c> 不可用。
    /// </para>
    /// </summary>
    [JsonSourceGenerationOptions(WriteIndented = false)]
    [JsonSerializable(typeof(HashcatStatusSnapshot))]
    internal partial class HashcatStatusJsonContext : JsonSerializerContext
    {
    }
}
