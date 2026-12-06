using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;

namespace ArchivePasswordTestTool.Tests.Infrastructure;

/// <summary>探测器微基准的观测结果：单候选成本 + 误命中 / 判不了的实际次数</summary>
/// <param name="MarginMilliseconds">单线程单候选平均耗时（毫秒）</param>
/// <param name="FalseMatches">被判成 <see cref="PasswordProbeResult.Match"/> 的错误密码个数</param>
/// <param name="Undecided">被判成 <see cref="PasswordProbeResult.Unsupported"/> 的错误密码个数</param>
/// <param name="Iterations">总尝试次数</param>
internal readonly record struct ProbeMeasurement(
    double MarginMilliseconds,
    int FalseMatches,
    int Undecided,
    int Iterations)
{
    /// <summary>误命中率（判据强度的现场证据）</summary>
    public double FalseMatchRate => (double)FalseMatches / Iterations;

    /// <summary>放行率：错误密码没能被快速排除、需要退回完整测密的比例</summary>
    public double PassThroughRate => (double)(FalseMatches + Undecided) / Iterations;
}

/// <summary>
/// 快速判错的性能测量骨架：样本生成、字典生成、探测器微基准、两条路径的对照测量。
/// <para>
/// 这些能力原先只长在 <c>FastFilterBenchmarkTests</c> 里。新增一批被测格式（7z 压缩编码、
/// ZIP deflate/AES、RAR4 <c>-hp</c>）后如果照抄一份，就会出现两份「怎么算加速比」的定义——
/// 而测量口径一旦分叉，两批数字就不可比。因此统一到这里，
/// 各测量类只负责「造什么样本、期望什么格式名」。
/// </para>
/// <para>
/// 全部测量用例都由环境变量门控（<c>APTT_BENCH=1</c>），CI 不承担几分钟的测量。
/// </para>
/// </summary>
internal sealed class BenchmarkHarness(ITestOutputHelper output)
{
    /// <summary>环境变量门控：没有显式开启时立即返回，不让 CI 承担几分钟的测量</summary>
    public static bool Enabled => Environment.GetEnvironmentVariable("APTT_BENCH") == "1";

    /// <summary>未开启测量时打印提示并返回 false，调用方据此提前返回</summary>
    public bool RequireBenchmark()
    {
        if (Enabled)
        {
            return true;
        }

        output.WriteLine("跳过性能测量：设置 APTT_BENCH=1 后重新运行");
        return false;
    }

    public static int SampleMegabytes(string variable, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out int mb) && mb > 0 ? mb : fallback;

    public static int ReadCount(string variable, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out int value) && value > 0 ? value : fallback;

    public static string CreateBenchDirectory(string kind)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"ApttBench-{kind}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary>全错字典：内容确定、长度一致，避免任何候选意外命中</summary>
    public static string WriteWrongDictionary(string dir, int count, string prefix = "Wrong")
    {
        string path = Path.Combine(dir, $"{prefix}.txt");
        var lines = new string[count];
        for (int i = 0; i < count; i++)
        {
            lines[i] = $"{prefix}Candidate{i:D6}";
        }

        File.WriteAllLines(path, lines);
        return path;
    }

    /// <summary>
    /// 以合法 MP4 首盒开头的大块明文（首 24 字节可被格式签名识别，其余为确定性填充，
    /// 保证产出可重复）。存储模式下它就是密文长度，决定完整解密的单候选代价。
    /// </summary>
    public static byte[] CreateMp4LikePlaintext(int length)
    {
        byte[] plaintext = new byte[length];
        BinaryPrimitives.WriteUInt32BigEndian(plaintext, 0x18);
        Encoding.ASCII.GetBytes("ftyp").CopyTo(plaintext, 4);
        Encoding.ASCII.GetBytes("isom").CopyTo(plaintext, 8);
        BinaryPrimitives.WriteUInt32BigEndian(plaintext.AsSpan(12), 0x200);
        Encoding.ASCII.GetBytes("isomiso2").CopyTo(plaintext, 16);

        for (int i = 24; i < plaintext.Length; i++)
        {
            plaintext[i] = (byte)(i * 7 + 3);
        }

        return plaintext;
    }

    public static void RunSevenZip(string sevenZipExe, string[] arguments)
    {
        var startInfo = new ProcessStartInfo(sevenZipExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo);
        Assert.NotNull(process);

        string stdout = process!.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        Assert.True(process.ExitCode == 0, $"7z 执行失败（exit {process.ExitCode}）：\n{stdout}\n{stderr}");
    }

    /// <summary>
    /// 单线程重复调用探测器，得到「每候选」的真实成本，同时统计误命中与「判不了」的比例。
    /// <para>
    /// 不能用「全部必须 NoMatch」当断言：不同判据的强度差两个数量级——
    /// deflate 结构实测只有 6.22 位（约 1.3% 的错密码会像正确密码），
    /// 而 BZip2 是约 75 位固定常量。统一断言零误命中要么是错的、要么是白测。
    /// 因此把容差交给调用方，并把实测比例打出来：这些数字本身就是判据强度的现场证据。
    /// </para>
    /// </summary>
    /// <param name="maxFalseMatches">允许的 <see cref="PasswordProbeResult.Match"/> 绝对次数</param>
    /// <param name="maxUndecided">允许的 <see cref="PasswordProbeResult.Unsupported"/> 绝对次数</param>
    public ProbeMeasurement MeasureProbe(
        IPasswordProbe probe,
        int iterations,
        int maxFalseMatches = 0,
        int maxUndecided = 0)
    {
        // 预热：JIT 与 AES / CNG 句柄初始化不计入统计
        for (int i = 0; i < Math.Min(iterations, 20); i++)
        {
            _ = probe.Probe($"Warmup{i:D6}");
        }

        int falseMatches = 0;
        int undecided = 0;

        var watch = Stopwatch.StartNew();
        for (int i = 0; i < iterations; i++)
        {
            switch (probe.Probe($"WrongCandidate{i:D6}"))
            {
                case PasswordProbeResult.Match:
                    falseMatches++;
                    break;
                case PasswordProbeResult.Unsupported:
                    undecided++;
                    break;
            }
        }

        watch.Stop();

        double marginMilliseconds = watch.Elapsed.TotalMilliseconds / iterations;
        var measurement = new ProbeMeasurement(marginMilliseconds, falseMatches, undecided, iterations);

        output.WriteLine($"探测器单候选 {marginMilliseconds:0.0000} ms · 误命中 {falseMatches}/{iterations}"
            + $" · 判不了 {undecided}/{iterations}（{probe.ContentFormat}）");

        Assert.True(
            falseMatches <= maxFalseMatches,
            $"误命中 {falseMatches}/{iterations} 超过允许的 {maxFalseMatches}（{probe.ContentFormat}）");
        Assert.True(
            undecided <= maxUndecided,
            $"「判不了」{undecided}/{iterations} 超过允许的 {maxUndecided}（{probe.ContentFormat}）");

        return measurement;
    }

    /// <summary>
    /// 同一归档跑多次并对比：快速判错启用 / 关闭（完整解密）。
    /// 每次都是独立进程，因此包含启动、打开归档等固定开销——先用 1 条字典量出该开销，
    /// 再从总时长里扣掉，得到与字典长度无关的单候选边际成本。
    /// </summary>
    /// <param name="expectedFormatName">
    /// 快筛提示里必须出现的 ASCII 格式名（<c>FastFilterActive</c> 带 <c>{0}</c>）。
    /// 用格式名而不是中文文案，断言才能跨 UI 语言成立；它同时证明快筛确实启用。
    /// </param>
    /// <param name="everyCandidateDecodesAllBytes">
    /// 完整解密路径是否「每个候选都要解全量」。为真时成本随样本线性增长，可外推；
    /// 为假（只有约 1/256 的候选进入解压）时不得线性外推，否则会严重高估。
    /// </param>
    /// <param name="note">附加到报告的说明（格式特性、为什么快/不快）</param>
    public void Measure(
        string title,
        string archivePath,
        string dictionaryPath,
        int passwordCount,
        long archiveBytes,
        double probeMarginMs,
        string expectedFormatName,
        bool everyCandidateDecodesAllBytes,
        string? note = null)
    {
        // 预热：把归档读入系统页缓存，让完整解密路径拿到最有利（最快）的条件，
        // 这样测出的加速比是保守下界而不是被冷盘 I/O 放大后的数字
        using (var warmup = File.OpenRead(archivePath))
        {
            byte[] buffer = new byte[1024 * 1024];
            while (warmup.Read(buffer, 0, buffer.Length) > 0)
            {
            }
        }

        // 基线：1 条字典，量出「启动 + 打开归档」的固定开销（两种路径都要付）
        string baselineDict = WriteWrongDictionary(Path.GetDirectoryName(dictionaryPath)!, 1, prefix: "Baseline");

        // 全部用命名参数：dictPath 与 archivePath 都是 string，写反了编译器不会管，
        // 而症状是「程序把字典当压缩包打开」——报错「无法识别该文件的格式」，与真正的失败毫无关系
        var (fastBaselineExit, fastBaselineOutput, fastBaselineSeconds) =
            ToolRunner.RunTimed(dictPath: baselineDict, archivePath: archivePath);
        var (slowBaselineExit, slowBaselineOutput, slowBaselineSeconds) =
            ToolRunner.RunTimed(dictPath: baselineDict, archivePath: archivePath, env: [("APTT_NO_FAST_FILTER", "1")]);

        var (fastExit, fastOutput, fastSeconds) =
            ToolRunner.RunTimed(dictPath: dictionaryPath, archivePath: archivePath);
        var (slowExit, slowOutput, slowSeconds) =
            ToolRunner.RunTimed(dictPath: dictionaryPath, archivePath: archivePath, env: [("APTT_NO_FAST_FILTER", "1")]);

        double fastPerSecond = passwordCount / Math.Max(fastSeconds, 0.001);
        double slowPerSecond = passwordCount / Math.Max(slowSeconds, 0.001);

        // 两条路径的<b>墙钟</b>边际成本（毫秒/候选）。这是唯一可比的口径：
        // 用户感受的是墙钟，而两条路径的并行方式不同（快筛走进程内线程池、
        // 7z 走多工作进程），拿单线程 CPU 成本去比并行墙钟成本会得出反向结论。
        double slowMarginMs = MarginMilliseconds(slowSeconds, slowBaselineSeconds, passwordCount);
        double fastMarginMs = MarginMilliseconds(fastSeconds, fastBaselineSeconds, passwordCount);
        double megabytes = archiveBytes / (1024.0 * 1024.0);

        // 探测器微基准给的是单线程 CPU 成本：它说明「这条判据本身有多贵」，
        // 与墙钟边际成本分开呈现——两者相除不是加速比，而是并行度与固定开销的混合产物。
        double parallelSpeedup = fastMarginMs > 0 ? probeMarginMs / fastMarginMs : 0;

        // 交叉点：完整解密的墙钟成本随样本线性增长，快筛的成本基本恒定。
        // 二者相等处的样本大小就是「再小下去快筛就不划算」的分界。
        // 只在快筛当前更快时才有意义（否则样本越大快筛越落后，不存在交叉点）。
        double costCrossoverMegabytes = fastMarginMs > 0 && slowMarginMs > fastMarginMs
            ? megabytes * fastMarginMs / (slowMarginMs - fastMarginMs)
            : 0;

        var report = new StringBuilder();
        report.AppendLine($"===== {title} =====");
        report.AppendLine($"样本 {megabytes:0} MB · 字典 {passwordCount} 条（全错）· 逻辑核 {Environment.ProcessorCount} / 物理核 {CpuTopology.PhysicalCoreCount}");
        report.AppendLine($"快速判错：{fastSeconds:0.00} s → {fastPerSecond:0.0} 个/秒（固定开销 {fastBaselineSeconds:0.00} s）");
        report.AppendLine($"完整解密：{slowSeconds:0.00} s → {slowPerSecond:0.0} 个/秒（固定开销 {slowBaselineSeconds:0.00} s）");
        report.AppendLine($"总时长加速比：{slowSeconds / Math.Max(fastSeconds, 0.001):0.0}×");
        report.AppendLine($"边际墙钟成本（含并行）：快速 {fastMarginMs:0.000} ms/候选 / 完整 {slowMarginMs:0.000} ms/候选"
            + $"（比值 {slowMarginMs / Math.Max(fastMarginMs, 0.000001):0.0}×）");
        report.AppendLine($"探测器单线程成本：{probeMarginMs:0.000} ms（约合并行后 {probeMarginMs / Math.Max(parallelSpeedup, 0.000001):0.000} ms）");

        if (costCrossoverMegabytes > 0)
        {
            report.AppendLine($"成本交叉点：约 {costCrossoverMegabytes:0} MB —— 更小的样本上快筛反而不划算（固定成本摊不开），"
                + "快速判错只对大包有意义。");
        }
        else if (fastMarginMs >= slowMarginMs)
        {
            // 必须明说：这类格式快筛没有收益。原因通常是完整解密路径本身就在首块快速判错，
            // 两条路径的瓶颈是同一个 KDF，快筛省下的只有解码器启动。
            report.AppendLine("本次测量：快速判错<b>不比完整解密快</b>——完整解密路径本身就在首块即判错，"
                + "两条路径的瓶颈是同一个密钥派生，快筛省下的只有解码器启动开销。");
        }

        // 成本模型不同的两类格式不能套同一个外推公式：
        // 有的格式每候选都要解全量（成本与样本大小线性）；
        // 有的只有约 1/256 的假阳性才解全量，其余仅验加密头，线性外推会严重高估。
        if (everyCandidateDecodesAllBytes)
        {
            double slowMarginThroughput = (passwordCount - 1) / Math.Max(slowSeconds - slowBaselineSeconds, 0.001);
            double fastMarginThroughput = (passwordCount - 1) / Math.Max(fastSeconds - fastBaselineSeconds, 0.001);
            double slowAtOnePointTwoGigabytes = slowMarginThroughput * megabytes / 1228.8;

            report.AppendLine($"边际吞吐（含并行）：快速 {fastMarginThroughput:0.0} 个/秒 / 完整 {slowMarginThroughput:0.0} 个/秒");
            report.AppendLine($"外推 1.2 GB：完整解密降到 {slowAtOnePointTwoGigabytes:0.0} 个/秒（内存带宽瓶颈，加线程无效），"
                + $"加速比约 {fastMarginThroughput / Math.Max(slowAtOnePointTwoGigabytes, 0.001):0.0}×（按边际吞吐）");
        }
        else
        {
            report.AppendLine("注：完整解密路径只有部分候选需要解全量，成本不随样本大小线性增长，因此不做线性外推。");
        }

        if (!string.IsNullOrEmpty(note))
        {
            report.AppendLine($"说明：{note}");
        }

        report.AppendLine();

        output.WriteLine(report.ToString());
        AppendReport(report.ToString());

        // 退出码非零必须把子进程的完整输出带出来：只说「exit 1」等于把原因藏掉，
        // 而错误信息就是被测量程序自己打印的那几行
        DumpOnFailure("快速判错（全量字典）", fastExit, fastOutput);
        DumpOnFailure("完整解密（全量字典）", slowExit, slowOutput);
        DumpOnFailure("快速判错（基线）", fastBaselineExit, fastBaselineOutput);
        DumpOnFailure("完整解密（基线）", slowBaselineExit, slowBaselineOutput);

        Assert.Equal(0, fastExit);
        Assert.Equal(0, slowExit);
        Assert.Equal(0, fastBaselineExit);
        Assert.Equal(0, slowBaselineExit);

        // 断言快筛提示已出现：用格式名（ASCII）而不是中文文案，跨 UI 语言都成立。
        // 这一条同时证明「快筛确实启用」——否则测出的加速比来自别的路径，数字没有意义。
        Assert.Contains(expectedFormatName, fastOutput);
    }

    /// <summary>
    /// 退出码非零时把子进程的完整输出写进测试日志。
    /// <para>
    /// 不带这一段的话，失败信息只有「Expected 0 / Actual 1」——而真正的原因（被测量程序自己打印的
    /// 那几行错误）就在手里却被丢掉了。按「禁止过滤输出」的约定，这里原样输出全部内容。
    /// </para>
    /// </summary>
    private void DumpOnFailure(string label, int exitCode, string processOutput)
    {
        if (exitCode == 0)
        {
            return;
        }

        output.WriteLine($"---- {label} 退出码 {exitCode}，完整输出 ----");
        output.WriteLine(processOutput);
        output.WriteLine($"---- {label} 输出结束 ----");
    }

    /// <summary>扣除「1 条字典」基线后，每个候选密码的平均耗时（毫秒）</summary>
    private static double MarginMilliseconds(double totalSeconds, double baselineSeconds, int passwordCount) =>
        passwordCount > 1
            ? (totalSeconds - baselineSeconds) / (passwordCount - 1) * 1000
            : 0;

    private static void AppendReport(string text)
    {
        try
        {
            // 写临时目录而不是 TestData：测量产物不该出现在仓库里
            File.AppendAllText(Path.Combine(Path.GetTempPath(), "ApttBenchResult.txt"), text, Encoding.UTF8);
        }
        catch (IOException)
        {
            // 报告文件只是本地产物，写不进去不影响测量结果（日志里已有完整内容）
        }
    }

    public static void TryDeleteDirectory(string dir)
    {
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
            // 临时样本清理失败不影响结果
        }
    }
}
