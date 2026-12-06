using System.Buffers.Binary;
using System.Diagnostics;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 实测 LZMA2 作为密码判据的强度，直接度量 <see cref="SevenZipCompressedProbe.ValidateLzma2"/> 本身，
/// 不在测试里另写一份判据——两份判据必然漂移，测出来的数字就不再代表生产行为。
/// <para>
/// 结论分两个指标，混在一起会得出错误判断：
/// </para>
/// <list type="bullet">
/// <item><b>误命中率（Match）</b>：错误密码被判成「像正确密码」。本地快筛即使误命中也会被 7-Zip
/// 完整确认兜住，但在线共享场景 Match 就是最终结论，所以这个数必须极小。</item>
/// <item><b>放行率（Match + Unsupported）</b>：错误密码没能被快速排除、要退回完整测密的比例。
/// 它决定快筛的实际收益，跨到 10% 以上就基本白做。</item>
/// </list>
/// <para>
/// 第一版判据只看块头，两个指标都不合格：误命中 44.6%（约 1.17 位）。原因很具体——
/// 「尺寸声明的数据超出输入」只能当截断处理（正确密码的流被截断时就是这样），
/// 于是每个块都能「合法地」跳到输入末尾。真正提供约束的是<b>块内 LZMA1 语法</b>。
/// </para>
/// </summary>
public sealed class Lzma2StructuralGateTests(ITestOutputHelper output)
{
    private const int InputBytes = 1012;

    /// <summary>
    /// 随机字节被判 Match 的比例。这是唯一的正确性指标：错误密码绝不能通过。
    /// </summary>
    [Fact]
    public void RandomBytesRarelyMatchLzma2()
    {
        const int trials = 200_000;
        var random = new Random(20261207);
        byte[] buffer = new byte[InputBytes];
        int matched = 0;

        var stopwatch = Stopwatch.StartNew();
        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            if (SevenZipCompressedProbe.ValidateLzma2(buffer) == PasswordProbeResult.Match)
            {
                matched++;
            }
        }

        stopwatch.Stop();

        double rate = (double)matched / trials;
        double bits = rate <= 0 ? double.PositiveInfinity : -Math.Log2(rate);
        output.WriteLine($"lzma2 false-match: {matched}/{trials} rate={rate:E3} bits={bits:F2} elapsed={stopwatch.ElapsedMilliseconds} ms");

        Assert.True(rate < 0.001, $"随机字节误命中率 {rate:E3} 过高，错误密码会被当成正确密码");
    }

    /// <summary>
    /// 放行率：错误密码里仍有比例要退回完整测密。这个数衡量快筛的收益，不衡量正确性。
    /// <para>
    /// 放行的来源只剩一类——首个块是<b>未压缩块</b>（control 0x01/0x02，2/256 ≈ 0.78%）。
    /// 这类块没有任何压缩语法，而真实归档在内容不可压缩时确实会这样，只能退回。
    /// </para>
    /// </summary>
    [Fact]
    public void PassThroughRateStaysLow()
    {
        const int trials = 200_000;
        var random = new Random(20261209);
        byte[] buffer = new byte[InputBytes];
        int passed = 0;

        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            if (SevenZipCompressedProbe.ValidateLzma2(buffer) != PasswordProbeResult.NoMatch)
            {
                passed++;
            }
        }

        double rate = (double)passed / trials;
        output.WriteLine($"lzma2 pass-through: {passed}/{trials} rate={rate:E3} rejected={(1 - rate):P2}");

        // 上界按「未压缩块 2/256」留一倍余量；一旦有别的分支开始放行就会红
        Assert.True(rate < 0.02, $"放行率 {rate:E3} 过高，快筛对 LZMA2 基本没有收益");
    }

    /// <summary>
    /// 真实 LZMA2 流在任意截断位置都必须不被判错——这是判据可用的前提，
    /// 否则正确密码会被丢掉（最危险的失效方向）。
    /// </summary>
    [Fact]
    public void TruncatedRealLzma2StreamIsAccepted()
    {
        byte[] plaintext = CreateCompressibleText(8000);
        byte[] compressed = CompressLzma2(plaintext);

        Assert.True(Lzma2HeaderReader.TryReadFirstBlock(compressed, out Lzma2FirstBlock first, out _), "首块必须能解析");
        Assert.True(first.IsCompressed && first.HasProperties, "7-Zip 的流首块必须带属性，否则无法独立解码");

        Assert.Equal(PasswordProbeResult.Match, SevenZipCompressedProbe.ValidateLzma2(compressed));

        for (int length = 1; length < compressed.Length; length += 13)
        {
            PasswordProbeResult result = SevenZipCompressedProbe.ValidateLzma2(compressed.AsSpan(0, length));

            Assert.True(
                result != PasswordProbeResult.NoMatch,
                $"在 {length}/{compressed.Length} 处截断的合法 LZMA2 流被判错（{result}），正确密码会被丢掉");
        }
    }

    /// <summary>
    /// 流首块不带属性（resetMode 0/1）必须判错：这种块依赖此前已建立的状态，
    /// 在流起点不可能出现，7-Zip 的解码器同样直接报错。
    /// </summary>
    [Theory]
    [InlineData(0x80)]
    [InlineData(0xA0)]
    [InlineData(0xBF)]
    public void FirstBlockWithoutPropertiesIsRejected(int control)
    {
        byte[] buffer = new byte[64];
        buffer[0] = (byte)control;
        buffer[1] = 0x00;
        buffer[2] = 0x0F;
        buffer[3] = 0x00;
        buffer[4] = 0x0F;

        Assert.Equal(PasswordProbeResult.NoMatch, SevenZipCompressedProbe.ValidateLzma2(buffer));
    }

    /// <summary>
    /// 首个块是未压缩块时必须报「判不了」：内容不可压缩的真实归档就是这样，
    /// 判成错误密码会直接把正确答案丢掉。
    /// </summary>
    [Theory]
    [InlineData(0x01)]
    [InlineData(0x02)]
    public void UncompressedFirstBlockIsUndecidable(int control)
    {
        byte[] buffer = new byte[64];
        buffer[0] = (byte)control;
        buffer[1] = 0x00;
        buffer[2] = 0x0F;

        Assert.Equal(PasswordProbeResult.Unsupported, SevenZipCompressedProbe.ValidateLzma2(buffer));
    }

    /// <summary>保留的 control 取值（0x03–0x7F）必须立刻被判非法</summary>
    [Theory]
    [InlineData(0x03)]
    [InlineData(0x20)]
    [InlineData(0x7F)]
    public void ReservedControlByteIsRejected(int control)
    {
        byte[] buffer = new byte[64];
        buffer[0] = (byte)control;

        Assert.Equal(PasswordProbeResult.NoMatch, SevenZipCompressedProbe.ValidateLzma2(buffer));
    }

    /// <summary>LZMA2 块的属性字节必须小于 9×5×5 = 225</summary>
    [Fact]
    public void InvalidPropertiesByteIsRejected()
    {
        byte[] buffer = new byte[64];

        buffer[0] = 0xE0;    // LZMA 块 + resetMode 3（重置状态、新属性、重置字典）
        buffer[1] = 0x00;    // 解压尺寸低 16 位
        buffer[2] = 0x0F;
        buffer[3] = 0x00;    // 压缩尺寸低 16 位
        buffer[4] = 0x0F;
        buffer[5] = 225;     // 非法属性

        Assert.Equal(PasswordProbeResult.NoMatch, SevenZipCompressedProbe.ValidateLzma2(buffer));
    }

    private static byte[] CreateCompressibleText(int lines)
    {
        var builder = new System.Text.StringBuilder(lines * 48);
        for (int i = 0; i < lines; i++)
        {
            _ = builder.Append("2026-12-07 INFO  worker-").Append(i % 8).Append(" processed batch ").Append(i).Append('\n');
        }

        return System.Text.Encoding.ASCII.GetBytes(builder.ToString());
    }

    /// <summary>取出 7z 归档里 LZMA2 的打包流（未加密时它位于签名头之后）</summary>
    private static byte[] CompressLzma2(byte[] plaintext)
    {
        string directory = Path.Combine(Path.GetTempPath(), $"ApttLzma2{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);

        try
        {
            string payload = Path.Combine(directory, "Payload.bin");
            File.WriteAllBytes(payload, plaintext);

            string archive = Path.Combine(directory, "Data.7z");
            var startInfo = new ProcessStartInfo(Fixture.Value.SevenZipExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string arg in new[] { "a", "-t7z", "-m0=LZMA2", "-mx=5", "-y", archive, payload })
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            _ = process!.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"7z 创建 LZMA2 归档失败：{stderr}");

            byte[] bytes = File.ReadAllBytes(archive);
            ulong nextHeaderOffset = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(12));
            return bytes.AsSpan(32, (int)nextHeaderOffset).ToArray();
        }
        finally
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (IOException)
            {
                // 清理失败不影响断言
            }
        }
    }

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());
}
