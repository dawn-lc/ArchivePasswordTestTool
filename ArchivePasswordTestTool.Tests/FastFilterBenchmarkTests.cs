namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 第一代快速判错的性能测量（默认跳过，设 <c>APTT_BENCH=1</c> 才执行）。
/// <para>
/// 测量对象是三类「密文没有任何可自校验结构」的压缩包——错误密码只能靠解完数据才能判错，
/// 因此完整测密的每个候选代价与文件大小成正比：
/// <list type="bullet">
/// <item>RAR4 存储模式：每候选都要解完整个文件，靠文件尾 CRC 判错</item>
/// <item>7z Copy（不压缩）+ AES：同上，且加线程/加进程都无效（瓶颈是内存带宽）</item>
/// <item>ZipCrypto 存储模式：12 字节加密头只有 1 字节校验（1/256 假阳性），
/// 命中的候选仍要完整解压</item>
/// </list>
/// 对照方式是同一份大样本、同一份「全错误密码」字典，分别跑
/// ① 默认（快速判错启用）② <c>APTT_NO_FAST_FILTER=1</c>（完整解密）。
/// </para>
/// <para>
/// 结果同时输出到测试日志与 <c>%TEMP%\ApttBenchResult.txt</c>。
/// 用法（需显式开启，否则用例即时返回）：
/// <code>
/// dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~FastFilterBenchmarkTests" --logger "console;verbosity=detailed" --environment APTT_BENCH=1
/// </code>
/// 可调参数：<c>APTT_BENCH_MB</c>（样本大小，默认 200）、<c>APTT_BENCH_RAR4_COUNT</c>（默认 500）、
/// <c>APTT_BENCH_ZIP_COUNT</c>（默认 5000）、<c>APTT_BENCH_7Z_COUNT</c>（默认 500）。
/// </para>
/// <para>
/// 压缩编码与头部加密这些「上一版几乎处理不了」的形态见 <see cref="NewFormatBenchmarkTests"/>。
/// </para>
/// </summary>
public sealed class FastFilterBenchmarkTests(ITestOutputHelper output)
{
    private const string CorrectPassword = "Correct123!";

    private static readonly byte[] FixedSalt = [0x90, 0xBB, 0xAE, 0xF8, 0xD1, 0xC9, 0x0B, 0xC2];

    private readonly BenchmarkHarness _bench = new(output);

    private static int SampleMegabytes => BenchmarkHarness.SampleMegabytes("APTT_BENCH_MB", fallback: 200);

    [Fact]
    public void Rar4StoreSpeedup()
    {
        if (!_bench.RequireBenchmark())
        {
            return;
        }

        int passwordCount = BenchmarkHarness.ReadCount("APTT_BENCH_RAR4_COUNT", fallback: 500);
        int sizeBytes = SampleMegabytes * 1024 * 1024;
        string dir = BenchmarkHarness.CreateBenchDirectory("rar4");

        try
        {
            string archivePath = Path.Combine(dir, "Bench.mp4.rar");
            byte[] plaintext = BenchmarkHarness.CreateMp4LikePlaintext(sizeBytes);

            output.WriteLine($"生成 RAR4 存储模式样本：{sizeBytes / (1024 * 1024)} MB …");
            var generateWatch = System.Diagnostics.Stopwatch.StartNew();
            Rar4ArchiveWriter.CreateStoredEncrypted(archivePath, "Bench.mp4", plaintext, CorrectPassword, FixedSalt);
            generateWatch.Stop();

            long archiveBytes = new FileInfo(archivePath).Length;
            output.WriteLine($"样本大小：{archiveBytes / (1024 * 1024)} MB（生成耗时 {generateWatch.Elapsed.TotalSeconds:0.0} s）");

            string dictPath = BenchmarkHarness.WriteWrongDictionary(dir, passwordCount);

            // 探测器本身的单候选成本用进程内微基准测：KDF 是纯 CPU，
            // 单线程重复调用即可量出（进程级差分会被几百毫秒的固定开销淹没）
            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormatRar,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };
            Rar4StoreProbe probe = Assert.IsType<Rar4StoreProbe>(Rar4StoreProbe.TryCreate(archivePath, info));
            double probeMarginMs = _bench.MeasureProbe(probe, iterations: 100).MarginMilliseconds;

            _bench.Measure(
                title: "RAR4 存储模式（全错字典）",
                archivePath: archivePath,
                dictionaryPath: dictPath,
                passwordCount: passwordCount,
                archiveBytes: archiveBytes,
                probeMarginMs: probeMarginMs,
                expectedFormatName: "MP4",
                everyCandidateDecodesAllBytes: true,
                note: "每个候选都要解全量，成本随样本线性增长。");
        }
        finally
        {
            BenchmarkHarness.TryDeleteDirectory(dir);
        }
    }

    /// <summary>
    /// 7z Copy（不压缩）+ AES：完整解密必须把整个文件解完才能靠 CRC 判错，
    /// 且加线程/加进程都无效（瓶颈是内存带宽）。快速判错只派生密钥、解首块。
    /// </summary>
    [Fact]
    public void SevenZipCopySpeedup()
    {
        if (!_bench.RequireBenchmark())
        {
            return;
        }

        int passwordCount = BenchmarkHarness.ReadCount("APTT_BENCH_7Z_COUNT", fallback: 500);
        int sizeBytes = SampleMegabytes * 1024 * 1024;
        string dir = BenchmarkHarness.CreateBenchDirectory("7z");

        try
        {
            string payloadPath = Path.Combine(dir, "Bench.mp4");
            File.WriteAllBytes(payloadPath, BenchmarkHarness.CreateMp4LikePlaintext(sizeBytes));

            string archivePath = Path.Combine(dir, "Bench.7z");
            output.WriteLine("生成 7z Copy+AES 样本（7z -mx=0）…");
            BenchmarkHarness.RunSevenZip(Fixture.Value.SevenZipExe, [
                "a", "-t7z", "-mx=0", "-p" + CorrectPassword, "-y", archivePath, payloadPath,
            ]);
            File.Delete(payloadPath);

            long archiveBytes = new FileInfo(archivePath).Length;
            output.WriteLine($"样本大小：{archiveBytes / (1024 * 1024)} MB");

            string dictPath = BenchmarkHarness.WriteWrongDictionary(dir, passwordCount);

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormat7z,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };
            SevenZipStoreProbe probe = Assert.IsType<SevenZipStoreProbe>(SevenZipStoreProbe.TryCreate(archivePath, info));
            double probeMarginMs = _bench.MeasureProbe(probe, iterations: 100).MarginMilliseconds;

            // 7z Copy 与 RAR4 存储模式同构：每个候选都要解全量，成本随样本线性增长
            _bench.Measure(
                title: "7z Copy+AES（全错字典）",
                archivePath: archivePath,
                dictionaryPath: dictPath,
                passwordCount: passwordCount,
                archiveBytes: archiveBytes,
                probeMarginMs: probeMarginMs,
                expectedFormatName: "MP4",
                everyCandidateDecodesAllBytes: true,
                note: "每个候选都要解全量；这是唯一一个加并行度也无效的形态（瓶颈在内存带宽）。");
        }
        finally
        {
            BenchmarkHarness.TryDeleteDirectory(dir);
        }
    }

    [Fact]
    public void ZipCryptoStoreSpeedup()
    {
        if (!_bench.RequireBenchmark())
        {
            return;
        }

        int passwordCount = BenchmarkHarness.ReadCount("APTT_BENCH_ZIP_COUNT", fallback: 5000);
        int sizeBytes = SampleMegabytes * 1024 * 1024;
        string dir = BenchmarkHarness.CreateBenchDirectory("zip");

        try
        {
            string payloadPath = Path.Combine(dir, "Bench.mp4");
            File.WriteAllBytes(payloadPath, BenchmarkHarness.CreateMp4LikePlaintext(sizeBytes));

            string archivePath = Path.Combine(dir, "Bench.zip");
            output.WriteLine("生成 ZipCrypto 存储模式样本（7z -mem=ZipCrypto -mx=0）…");
            BenchmarkHarness.RunSevenZip(Fixture.Value.SevenZipExe, [
                "a", "-tzip", "-mx=0", "-mem=ZipCrypto",
                "-p" + CorrectPassword, "-y", archivePath, payloadPath,
            ]);
            File.Delete(payloadPath);

            long archiveBytes = new FileInfo(archivePath).Length;
            output.WriteLine($"样本大小：{archiveBytes / (1024 * 1024)} MB");

            string dictPath = BenchmarkHarness.WriteWrongDictionary(dir, passwordCount);

            var info = new ArchiveInfo
            {
                Type = SevenZipGuids.CLSID_CFormatZip,
                FileCount = 1,
                IsEncrypted = true,
                IsHeaderEncryption = false,
                SupportsQuickTest = false,
            };
            ZipCryptoProbe probe = Assert.IsType<ZipCryptoProbe>(ZipCryptoProbe.TryCreate(archivePath, info));
            double probeMarginMs = _bench.MeasureProbe(probe, iterations: 20000).MarginMilliseconds;

            _bench.Measure(
                title: "ZipCrypto 存储模式（全错字典）",
                archivePath: archivePath,
                dictionaryPath: dictPath,
                passwordCount: passwordCount,
                archiveBytes: archiveBytes,
                probeMarginMs: probeMarginMs,
                expectedFormatName: "MP4",
                everyCandidateDecodesAllBytes: false,
                note: "只有约 1/256 的候选通过 1 字节校验进入解压，其余在加密头即被否决。");
        }
        finally
        {
            BenchmarkHarness.TryDeleteDirectory(dir);
        }
    }

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());
}
