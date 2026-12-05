using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ArchivePasswordTestTool.Proof;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 提交（回传）流程的**实测**：真客户端进程 → 真 HTTP 服务端 → 服务端真实验 PoW。
/// <para>
/// 与 <see cref="OnlineServiceTests"/> 的分工：那边验契约（字段、UA、id 回显、开关），这边的唯一目的是**量**——
/// 客户端实际花了多少墙钟时间与峰值内存、POST 体多大、服务端验一份证明要多久。这些数字是文档 §8.5 的实测来源，
/// 所以断言只钉「必须成立的物理事实」（PoW 必须被服务端接受、客户端峰值内存必须超过保守下限 2 GiB），
/// 不钉具体秒数（那取决于机器）。
/// </para>
/// <para>
/// 服务端用**真实**的 <see cref="MemoryHardPow.Verify"/>，而不是「有 pow 字段就返回 200」。这点关键：
/// 如果只检查字段存在，那客户端把 PoW 算错、算成别的参数、或者干脆提交一份空壳，测试都会绿。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class SubmitFlowMeasurementTests(TestDataFixture fx, ITestOutputHelper output)
{
    [HeavyFact]
    public void SubmitFlowAcceptsRealProofAndReportsCost()
    {
        var server = new VerifyingServer();
        string localDictPath = Path.Combine(Path.GetTempPath(), $"ApttSubmitMeasure{Guid.NewGuid():N}.txt");

        try
        {
            // 本地字典全是错的：正确密码必须来自在线下发，这样 POST 一定发生
            File.WriteAllLines(localDictPath, ["LocalWrong1", "LocalWrong2"]);

            var watch = Stopwatch.StartNew();

            var (exitCode, clientOutput, peak) = RunClient(
                $"-D \"{localDictPath}\" -F \"{fx.Archive("Secret.7z")}\" -Api {server.Url}");

            watch.Stop();

            Assert.Equal(0, exitCode);
            Assert.Contains(TestDataFixture.CorrectPassword, clientOutput);

            // 服务端必须收到 1 次查询 + 1 次提交
            Assert.Equal(1, server.QueryCount);
            SubmitRecord? submit = server.Submit;
            Assert.NotNull(submit);

            // ---------- 真实校验结果 ----------
            // 不必单独断言「id 一致」：客户端是用自己的 material.Id 算 PoW 的，
            // 而服务端用自己重算的 id 去验——PowVerified 为真本身就意味着两边 id 逐字节相同。
            Assert.True(
                submit.PowVerified,
                $"服务端用真实 MemoryHardPow.Verify 验不过客户端提交的证明（{submit.PowChars} 字符）。"
                + $"提交的 pow 前 64 字符：{submit.PowPrefix}");

            Assert.Equal(TestDataFixture.CorrectPassword, submit.Password);
            Assert.Equal("ok", submit.Result);

            // ---------- 实测数字 ----------
            double wallSeconds = watch.Elapsed.TotalSeconds;
            double aggregateMegabytes = peak.AggregatePrivateBytes / (1024d * 1024d);
            double singleMegabytes = peak.SingleProcessPrivateBytes / (1024d * 1024d);

            output.WriteLine(
                $"client: exit={exitCode} wall={wallSeconds:F2}s processes={peak.ProcessCount} "
                + $"peakPrivate(single)={singleMegabytes:F0}MiB peakPrivate(total)={aggregateMegabytes:F0}MiB "
                + $"samplerError={(peak.Error.Length == 0 ? "none" : peak.Error)}");
            output.WriteLine(
                $"request: body={submit.BodyBytes}B pow={submit.PowChars}chars(decoded {submit.PowBytes}B) header={submit.HeaderBytes}B sample={submit.SampleBytes}B");
            output.WriteLine(
                $"server: idRecompute={submit.IdMicroseconds:F1}us "
                + $"powVerify cold={submit.VerifyColdMicroseconds / 1000:F2}ms "
                + $"second={submit.VerifySecondMicroseconds / 1000:F2}ms "
                + $"steady={submit.VerifySteadyMicroseconds / 1000:F2}ms");
            output.WriteLine(
                $"cost ratio: client {aggregateMegabytes * wallSeconds:F0} MiB·s vs server constant memory + {submit.VerifySteadyMicroseconds / 1000:F2} ms");

            // ---------- 硬化断言：客户端必须真的付出内存 ----------
            // 用**私有内存**（提交量）而非工作集：填充内存是 NativeMemory.Alloc 出来的，必然计入私有提交，
            // 而工作集会被系统在内存压力下回收一部分，断言工作集会在内存紧张的机器上假失败。
            // 阈值取 2 GiB 而不是当前的 4 GiB：它守的是「PoW 真的为内存买了单」这个性质本身，
            // 而不是某个具体参数值——将来把 BlockCount 调小时这条仍应成立，调大到 8 GiB 也不影响。
            // 若有人把 PoW 挪进某个条件分支、或让它静默失败，才是这条要拦的。
            Assert.True(
                peak.AggregatePrivateBytes > 2L * 1024 * 1024 * 1024,
                $"客户端峰值私有内存仅 {aggregateMegabytes:F0} MiB，未达到 2 GiB——PoW 的内存没有被真正付出"
                + $"（单进程 {singleMegabytes:F0} MiB，观测到 {peak.ProcessCount} 个进程，采样错误：{(peak.Error.Length == 0 ? "无" : peak.Error)}）");

            // ---------- 结构性断言：服务端代价必须与提交者不对称 ----------
            // 用稳态：冷态与第二次都还含编译成本，不能代表真正的容量
            Assert.True(
                submit.VerifySteadyMicroseconds < 200_000,
                $"服务端稳态验证耗时 {submit.VerifySteadyMicroseconds / 1000:F1} ms，超出 200 ms——非对称性被破坏");
        }
        finally
        {
            File.Delete(localDictPath);
            server.Dispose();
        }
    }

    /// <summary>
    /// 负向对照：把 pow 改一个字符，服务端必须拒绝。证明上一条的「验过」不是恒真。
    /// </summary>
    [HeavyFact]
    public void TamperedProofIsRejectedByServer()
    {
        var server = new VerifyingServer(tamperProof: true);
        string localDictPath = Path.Combine(Path.GetTempPath(), $"ApttSubmitTamper{Guid.NewGuid():N}.txt");

        try
        {
            File.WriteAllLines(localDictPath, ["LocalWrong1", "LocalWrong2"]);

            var (exitCode, clientOutput, _) = RunClient(
                $"-D \"{localDictPath}\" -F \"{fx.Archive("Secret.7z")}\" -Api {server.Url}");

            // 服务端返回 400 后，客户端降级成黄色提示，退出码仍为 0（尽力而为设计）
            Assert.Equal(0, exitCode);
            Assert.Contains(TestDataFixture.CorrectPassword, clientOutput);

            SubmitRecord? submit = server.Submit;
            Assert.NotNull(submit);
            Assert.False(submit!.PowVerified, "篡改后的证明竟然验过了——服务端校验是恒真的");

            output.WriteLine(
                $"tampered: verified={submit.PowVerified} "
                + $"powVerify cold={submit.VerifyColdMicroseconds / 1000:F2}ms steady={submit.VerifySteadyMicroseconds / 1000:F2}ms");
        }
        finally
        {
            File.Delete(localDictPath);
            server.Dispose();
        }
    }

    private sealed class SubmitRecord
    {
        public string ServerId { get; init; } = string.Empty;

        public string Password { get; init; } = string.Empty;

        public string Result { get; init; } = string.Empty;

        public string PowPrefix { get; init; } = string.Empty;

        public int PowChars { get; init; }

        public int PowBytes { get; init; }

        public int HeaderBytes { get; init; }

        public int SampleBytes { get; init; }

        public long BodyBytes { get; init; }

        public double IdMicroseconds { get; init; }

        /// <summary>首次验证：含 JIT 与静态构造成本</summary>
        public double VerifyColdMicroseconds { get; init; }

        /// <summary>第二次验证</summary>
        public double VerifySecondMicroseconds { get; init; }

        /// <summary>稳态：第 3～32 次的均值，tier-1 已生效</summary>
        public double VerifySteadyMicroseconds { get; init; }

        public bool PowVerified { get; init; }
    }

    /// <summary>
    /// 真实服务端：从材料重算 id，再用 **<see cref="MemoryHardPow.Verify"/>** 验 PoW。
    /// 校验通过返回 <c>{"id":...}</c>，失败返回 400——与文档 §5 的契约一致。
    /// </summary>
    private sealed class VerifyingServer : IDisposable
    {
        private readonly HttpListener _listener;
        private readonly Task _loop;
        private readonly bool _tamperProof;
        private int _queryCount;
        private SubmitRecord? _submit;

        public VerifyingServer(bool tamperProof = false)
        {
            _tamperProof = tamperProof;

            while (true)
            {
                var probe = new TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                int port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();

                var listener = new HttpListener();
                listener.Prefixes.Add($"http://127.0.0.1:{port}/");
                try
                {
                    listener.Start();
                    _listener = listener;
                    Url = $"http://127.0.0.1:{port}";
                    break;
                }
                catch (HttpListenerException)
                {
                    listener.Close();
                }
            }

            _loop = Task.Run(Serve);
        }

        public string Url { get; } = string.Empty;

        public int QueryCount => Volatile.Read(ref _queryCount);

        public SubmitRecord? Submit => Volatile.Read(ref _submit);

        public void Dispose()
        {
            try
            {
                _listener.Stop();
                _listener.Close();
            }
            catch
            {
            }

            try
            {
                _loop.Wait(2000);
            }
            catch
            {
            }
        }

        private void Serve()
        {
            while (_listener.IsListening)
            {
                HttpListenerContext context;
                try
                {
                    context = _listener.GetContext();
                }
                catch
                {
                    return;
                }

                try
                {
                    if (context.Request.HttpMethod == "GET")
                    {
                        Interlocked.Increment(ref _queryCount);

                        // 查询返回正确密码，让客户端用「在线下发」破出密码，从而必然走提交
                        byte[] payload = Encoding.UTF8.GetBytes(
                            "{\"password\":" + JsonSerializer.Serialize(TestDataFixture.CorrectPassword) + "}");
                        context.Response.ContentType = "application/json";
                        context.Response.ContentLength64 = payload.Length;
                        context.Response.OutputStream.Write(payload);
                    }
                    else
                    {
                        HandleSubmit(context);
                    }
                }
                catch
                {
                    try
                    {
                        context.Response.StatusCode = 500;
                        context.Response.Close();
                    }
                    catch
                    {
                    }
                }
                finally
                {
                    try
                    {
                        context.Response.Close();
                    }
                    catch
                    {
                    }
                }
            }
        }

        private void HandleSubmit(HttpListenerContext context)
        {
            using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
            string body = reader.ReadToEnd();
            long bodyBytes = context.Request.ContentLength64;

            using var document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;

            int format = root.GetProperty("format").GetInt32();
            byte[] header = Convert.FromBase64String(root.GetProperty("header").GetString() ?? string.Empty);
            byte[] sample = Convert.FromBase64String(root.GetProperty("sample").GetString() ?? string.Empty);
            string password = root.GetProperty("password").GetString() ?? string.Empty;
            string result = root.GetProperty("result").GetString() ?? string.Empty;
            string pow = root.GetProperty("pow").GetString() ?? string.Empty;

            // 服务端重算 id（与客户端必须同源，否则静默对不上）
            long beforeId = Stopwatch.GetTimestamp();
            string serverId = ProofCanonical.ComputeId((ProofFormat)format, header, sample);
            double idMicro = Stopwatch.GetElapsedTime(beforeId).TotalMicroseconds;

            string submittedPow = pow;

            if (_tamperProof && pow.Length > 0)
            {
                // 只改最后一个字符：长度不变、仍是合法 base64，但内容已不是原证明
                char last = pow[^1];
                char replacement = last == 'A' ? 'B' : 'A';
                submittedPow = string.Concat(pow.AsSpan(0, pow.Length - 1), replacement.ToString());
            }

            long beforeVerify = Stopwatch.GetTimestamp();
            bool verified = MemoryHardPow.Verify(serverId, password, submittedPow);
            double verifyMicro = Stopwatch.GetElapsedTime(beforeVerify).TotalMicroseconds;

            // 连续再验 30 次，分别记「第 2 次」与「最后 30 次的均值」。
            // 分层编译会让纯验证进程的稳态成本明显高于「同进程先算过一遍再验」（实测 16 ms vs 4 ms），
            // 容量规划必须用纯验证进程的真实数字。
            long beforeSecond = Stopwatch.GetTimestamp();
            _ = MemoryHardPow.Verify(serverId, password, submittedPow);
            double verifySecond = Stopwatch.GetElapsedTime(beforeSecond).TotalMicroseconds;

            const int steadyCount = 30;
            long beforeSteady = Stopwatch.GetTimestamp();
            for (int i = 0; i < steadyCount; i++)
            {
                _ = MemoryHardPow.Verify(serverId, password, submittedPow);
            }

            double verifySteadyMicro = Stopwatch.GetElapsedTime(beforeSteady).TotalMicroseconds / steadyCount;

            int powBytes = 0;
            try
            {
                powBytes = Convert.FromBase64String(submittedPow).Length;
            }
            catch (FormatException)
            {
            }

            Volatile.Write(ref _submit, new SubmitRecord
            {
                ServerId = serverId,
                Password = password,
                Result = result,
                PowPrefix = pow.Length > 64 ? pow[..64] : pow,
                PowChars = pow.Length,
                PowBytes = powBytes,
                HeaderBytes = header.Length,
                SampleBytes = sample.Length,
                BodyBytes = bodyBytes,
                IdMicroseconds = idMicro,
                VerifyColdMicroseconds = verifyMicro,
                VerifySecondMicroseconds = verifySecond,
                VerifySteadyMicroseconds = verifySteadyMicro,
                PowVerified = verified,
            });

            if (!verified)
            {
                context.Response.StatusCode = (int)HttpStatusCode.BadRequest;
                return;
            }

            byte[] reply = Encoding.UTF8.GetBytes("{\"id\":" + JsonSerializer.Serialize(serverId) + "}");
            context.Response.ContentType = "application/json";
            context.Response.ContentLength64 = reply.Length;
            context.Response.OutputStream.Write(reply);
        }
    }

    /// <summary>
    /// 跑真客户端进程，同时取**峰值工作集**——这是从进程外部能观测到的「真的为 PoW 买了内存」的唯一证据。
    /// <para>
    /// 必须在运行期采样：<c>PeakWorkingSet64</c> 在进程退出后读回来是 0（句柄仍在，但计数器已被系统回收）。
    /// 这条踩过一次——退出后读，得到 0 MiB，断言看起来像「PoW 没花钱」，其实是测量方式错了。
    /// </para>
    /// </summary>
    private static (int ExitCode, string Output, PeakSnapshot Peak) RunClient(string arguments)
    {
        var startInfo = new ProcessStartInfo(TestPaths.MainExePath, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        using var process = Process.Start(startInfo);
        Assert.NotNull(process);

        var stdoutTask = process!.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();

        // 运行期每 20 ms 采一次，取最大值。
        // <para>
        // 这里**不用** <c>process.PeakWorkingSet64</c>：实测它对这个子进程返回 3 MiB 工作集 / 0 私有内存，
        // 同时给出 2 TB 的 VirtualMemorySize64——三个数互相矛盾，说明读到的不是真正在干活的进程。
        // 改成枚举所有同名进程后按 PID 分别累加，既避开这个坑，也能发现「客户端其实派生了子进程」这种结构变化。
        // </para>
        var peakByProcess = new Dictionary<int, long>();
        long peakTotal = 0;
        var samplerErrors = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var sampler = Task.Run(() =>
        {
            while (!process.HasExited)
            {
                try
                {
                    long total = 0;

                    foreach (var candidate in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(TestPaths.MainExePath)))
                    {
                        using (candidate)
                        {
                            long privateBytes;
                            try
                            {
                                privateBytes = candidate.PrivateMemorySize64;
                            }
                            catch (Exception)
                            {
                                continue;
                            }

                            total += privateBytes;

                            if (!peakByProcess.TryGetValue(candidate.Id, out long recorded) || privateBytes > recorded)
                            {
                                peakByProcess[candidate.Id] = privateBytes;
                            }
                        }
                    }

                    if (total > 0)
                    {
                        peakTotal = Math.Max(peakTotal, total);
                    }
                }
                catch (Exception ex)
                {
                    samplerErrors.Enqueue(ex.GetType().Name + ": " + ex.Message);
                    return;
                }

                Thread.Sleep(20);
            }
        });

        // 4 GiB 填充 + 建树约 5 s，给足余量（慢机器 3 倍仍够）
        Assert.True(process.WaitForExit(120_000), $"主程序执行超时：{arguments}");

        sampler.Wait(2000);

        string output = stdoutTask.GetAwaiter().GetResult() + stderrTask.GetAwaiter().GetResult();

        long peakSingle = peakByProcess.Count == 0 ? 0 : peakByProcess.Values.Max();
        long peakAggregate = Math.Max(peakTotal, peakByProcess.Values.Sum());

        return (process.ExitCode, output, new PeakSnapshot(
            peakAggregate,
            peakSingle,
            peakByProcess.Count,
            string.Join(" | ", samplerErrors)));
    }

    /// <summary>
    /// 进程内存峰值快照。
    /// </summary>
    /// <param name="AggregatePrivateBytes">所有同名进程的私有内存之和的峰值（多进程布局下也成立）</param>
    /// <param name="SingleProcessPrivateBytes">单个进程的最大私有内存</param>
    /// <param name="ProcessCount">观测到的同名进程数</param>
    /// <param name="Error">采样过程中的错误（空串表示没有）</param>
    public sealed record PeakSnapshot(long AggregatePrivateBytes, long SingleProcessPrivateBytes, int ProcessCount, string Error);
}
