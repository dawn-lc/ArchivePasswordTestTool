using System.Diagnostics;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 实测 LZMA1 结构语法作为密码判据的强度。
/// <para>
/// 背景：7z 数据加密 + LZMA1 的首块只有一个前导 <c>0x00</c>（8 位），
/// 因此在线共享把它列为「不接受」。一个自然的猜想是「LZMA 语法本身约束很强，
/// 把解码器当成语法校验器就能补足位数」。这一条用随机字节实测，而不是估算。
/// </para>
/// <para>
/// <b>这个判据只服务于在线共享的论证，不用于本地快筛</b>。本地快筛曾经用过它，
/// 实测性能是 1.1×（错误密码在首个压缩块就违反语法，7-Zip 自己也会立即退出），
/// 属于纯粹的开销，因此已从快筛中移除。docs/DEVELOPMENT.md 的「快速判错的适用边界」记录了这条决策；
/// 保留下面的实测是为了让在线文档里的位数主张可复现。
/// </para>
/// <para>
/// 判据强度的含义是「随便一个错密码能通过的概率」，唯一可靠的得到方式就是拿随机数据去撞。
/// </para>
/// </summary>
public sealed class LzmaStructuralGateTests(ITestOutputHelper output)
{
    private static string SevenZipExe => Fixture.Value.SevenZipExe;

    private static readonly Lazy<TestDataFixture> Fixture = new(() => new TestDataFixture());
    /// <summary>7z 默认的 LZMA1 属性：<c>0x5D</c> = lc3 lp0 pb2，后 4 字节是字典大小</summary>
    private static readonly byte[] DefaultLzma1Properties = [0x5D, 0x00, 0x00, 0x80, 0x00];

    /// <summary>
    /// 随机 1012 字节通过 LZMA1 结构校验的比例。
    /// <para>
    /// 1012 = 1024 − 12，与实际探测时能拿到的密文量同量级（7z 的首块还需扣掉 AES 块边界）。
    /// </para>
    /// </summary>
    [Theory]
    [InlineData(4096)]
    [InlineData(256)]
    public void RandomBytesRarelyLookLikeLzma1(int outputBytes)
    {
        const int trials = 200_000;
        const int inputBytes = 1012;

        var random = new Random(20261207);
        byte[] buffer = new byte[inputBytes];
        int accepted = 0;

        var stopwatch = Stopwatch.StartNew();
        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            if (LzmaDecoder.TryValidatePrefix(DefaultLzma1Properties, buffer, outputBytes))
            {
                accepted++;
            }
        }

        stopwatch.Stop();

        double rate = (double)accepted / trials;
        double bits = rate <= 0 ? double.PositiveInfinity : -Math.Log2(rate);

        output.WriteLine($"lzma1 out={outputBytes}: accepted={accepted}/{trials} rate={rate:E3} bits={bits:F2} elapsed={stopwatch.ElapsedMilliseconds} ms");
        output.WriteLine($"false positives per 2.5M dictionary: {rate * 2_500_000:N0}");

        // 注意：这里的比例是拿随机字节直接喂进去得到的，已经包含了「首字节必须为 0」这一条
        // （只有 1/256 的随机数据能过），不要再额外加 8 位——那是重复计算。

        // 这条不断言「一定多少位」——它的用途是把数字打印出来供决策；
        // 只钉住一个弱上界，防止实现退化成「总是 true」
        Assert.True(rate < 0.05, $"随机字节通过率 {rate:E3} 过高，判据基本失效");
    }

    /// <summary>同样口径下「带头零」的比例，用来分离首字节检查本身的贡献</summary>
    [Fact]
    public void LeadZeroByteAloneGivesEightBits()
    {
        const int trials = 200_000;
        var random = new Random(20261208);
        byte[] buffer = new byte[1012];
        int accepted = 0;

        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            buffer[0] = 0;

            // 仅当首字节为 0 时解码器才会进入主循环，这里直接统计它的额外否决率
            if (LzmaDecoder.TryValidatePrefix(DefaultLzma1Properties, buffer, 4096))
            {
                accepted++;
            }
        }

        double rate = (double)accepted / trials;
        double bits = rate <= 0 ? double.PositiveInfinity : -Math.Log2(rate);
        output.WriteLine($"lead-zero-forced: accepted={accepted}/{trials} rate={rate:E3} extra bits={bits:F2}");

        Assert.True(rate < 0.5, $"强制首字节为零后仍有 {rate:E3} 通过，语法约束几乎不存在");
    }

    /// <summary>
    /// 真实 LZMA1 流在任意截断位置都必须被接受——这是判据可用的前提。
    /// <para>
    /// 若不成立，正确密码会被判成错误（最危险的失效方向）。用真实压缩流逐点截断验证。
    /// </para>
    /// </summary>
    [Fact]
    public void TruncatedRealLzma1StreamIsAccepted()
    {
        byte[] plaintext = CreateCompressibleText(4000);
        byte[] compressed = CompressLzma1(plaintext);

        // 完整流
        Assert.True(LzmaDecoder.TryValidatePrefix(DefaultLzma1Properties, compressed, 4096), "完整 LZMA1 流必须通过");

        // 从各种长度截断（跳过极小的、不足以初始化的长度）
        for (int length = 6; length < compressed.Length; length += 37)
        {
            Assert.True(
                LzmaDecoder.TryValidatePrefix(DefaultLzma1Properties, compressed.AsSpan(0, length), 4096),
                $"在 {length}/{compressed.Length} 处截断的合法 LZMA1 流必须被接受，否则正确密码会被丢掉");
        }
    }

    /// <summary>首字节非零必须立刻被拒（LZMA 流要求第一个字节是 0）</summary>
    [Fact]
    public void NonZeroLeadByteIsRejected()
    {
        byte[] buffer = new byte[64];
        buffer[0] = 1;

        Assert.False(LzmaDecoder.TryValidatePrefix(DefaultLzma1Properties, buffer, 4096));
    }

    /// <summary>
    /// 真实 7z 归档的首块解密后必须通过校验——用真实样本闭合这条环路。
    /// <para>
    /// 这里走完整的「派生密钥 → 解密首块 → 结构校验」链路，与快筛在实际运行时的调用方式一致。
    /// 属性取自归档头里声明的 <c>ContentProperties</c>，不写死默认值：不同 <c>-mx</c> 档的
    /// 字典大小不同，写死会掩盖真实链路里的取值错误。
    /// </para>
    /// <para>
    /// 样本必须是 <c>-m0=lzma</c> 生成的 <c>SecretLzma1.7z</c>；<c>Secret.7z</c> 的内容编码是
    /// LZMA2，用 LZMA1 属性去校验它的打包流当然通不过——那测的是错误的东西。
    /// </para>
    /// </summary>
    [Fact]
    public void RealEncryptedArchiveFirstBlockIsAccepted()
    {
        string archive = Path.Combine(TestPaths.TestDataDir, "SecretLzma1.7z");
        Assert.True(File.Exists(archive), $"缺少样本 {archive}");

        var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archive);
        SevenZipStoreLayout? layout = SevenZipHeaderReader.TryRead(archive, signatureOffset);

        Assert.NotNull(layout);
        Assert.Equal("03 01 01", string.Join(' ', layout!.ContentMethod.Select(b => b.ToString("X2"))));
        Assert.NotNull(layout.ContentProperties);

        Assert.True(
            TryDecryptFirstBlock(archive, "Correct123!", layout, out byte[] plain),
            "正确密码必须能解出首块");

        Assert.True(
            LzmaDecoder.TryValidatePrefix(layout.ContentProperties, plain, 4096),
            "真实归档的首块必须通过结构校验");
    }

    /// <summary>派生 7zAES 密钥并解密打包流首块（与在线共享验证器同一套 API）</summary>
    private static bool TryDecryptFirstBlock(string archivePath, string password, SevenZipStoreLayout layout, out byte[] plain)
    {
        plain = [];

        if (!SevenZipAesKeyDerivation.TryParseProperties(
                layout.AesProperties, out int numCyclesPower, out byte[] salt, out byte[] iv))
        {
            return false;
        }

        using var stream = File.OpenRead(archivePath);
        byte[] cipher = new byte[SevenZipAesKeyDerivation.BlockSize];
        stream.Position = layout.PackedOffset;
        if (stream.ReadAtLeast(cipher, cipher.Length, throwOnEndOfStream: false) != cipher.Length)
        {
            return false;
        }

        byte[] key = new byte[SevenZipAesKeyDerivation.KeySize];
        SevenZipAesKeyDerivation.DeriveKey(salt, System.Text.Encoding.Unicode.GetBytes(password), numCyclesPower, key);

        plain = new byte[cipher.Length];
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key;
        _ = aes.DecryptCbc(cipher, iv, plain, System.Security.Cryptography.PaddingMode.None);
        return true;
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

    /// <summary>
    /// 用 <c>7z.exe</c> 生成一个 LZMA1 裸流：<c>7z a -t7z -m0=LZMA -mx=5</c> 的打包流就是 LZMA1。
    /// 这里改用更直接的办法——直接用 7z 创建一个无加密归档并读出它的打包流。
    /// </summary>
    private static byte[] CompressLzma1(byte[] plaintext)
    {
        string directory = Path.Combine(Path.GetTempPath(), $"ApttLzma1{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);

        try
        {
            string payload = Path.Combine(directory, "payload.bin");
            File.WriteAllBytes(payload, plaintext);

            string archive = Path.Combine(directory, "data.7z");
            var startInfo = new System.Diagnostics.ProcessStartInfo(SevenZipExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string arg in new[] { "a", "-t7z", "-m0=LZMA", "-mx=5", "-y", archive, payload })
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = System.Diagnostics.Process.Start(startInfo);
            Assert.NotNull(process);
            _ = process!.StandardOutput.ReadToEnd();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, $"7z 创建 LZMA1 归档失败：{stderr}");

            // 从归档里取出打包流（未加密时它紧跟签名头，长度 = 签名里的 NextHeaderOffset）
            byte[] bytes = File.ReadAllBytes(archive);
            ulong nextHeaderOffset = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(12));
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
}
