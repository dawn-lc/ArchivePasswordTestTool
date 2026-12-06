using System.Diagnostics;
using System.Text;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 实测 `deflate 流结构` 作为密码判据的强度。
/// <para>
/// 问题背景：ZIP 里 <c>.txt</c> / <c>.csv</c> 这类条目没有任何已知魔数，此前既不能做本地快筛，
/// 也不能进在线共享。一个自然的猜想是「deflate 流本身结构很强，能替代文件魔数」。
/// </para>
/// <para>
/// <b>实测结论：这个猜想只对了一半。</b>随机字节约有 <b>1.3%</b> 能作为 deflate 流解出字节（约 6.2 位），
/// 叠加 1 字节校验后约 14 位。对<b>本地快筛</b>（命中后还要 7-Zip 完整确认）这完全够用：
/// 250 万字典约 150 次假阳性，相比 250 万次完整解压仍是万倍级改善。但对<b>在线共享</b>不够——
/// 那里的门槛是 32 个受约束位，所以不能拿它把「ZIP 纯文本」抬进 `verified`。
/// </para>
/// <para>
/// 用<b>真实随机字节</b>测，不用估算：判据强度的含义是「随便一个错密码能通过的概率」，
/// 唯一可靠的得到方式就是拿随机数据去撞。
/// </para>
/// </summary>
public sealed class ZipCryptoInflateGateTests(ITestOutputHelper output)
{
    /// <summary>
    /// 随机 1012 字节通过 deflate 结构判据的比例。
    /// <para>
    /// 1012 = 1024 − 12（加密头），正是探测时交给 inflate 的明文字节数，与实际运行完全一致。
    /// 抽样 5 万次足够把发生率定到 10⁻⁵ 量级；判据若退化成「总是 true」，这条会立刻爆掉。
    /// </para>
    /// </summary>
    [Fact]
    public void RandomBytesRarelyLookLikeDeflate()
    {
        const int trials = 50_000;
        const int payloadBytes = 1012;

        var random = new Random(20261207);
        byte[] buffer = new byte[payloadBytes];
        int accepted = 0;

        var stopwatch = Stopwatch.StartNew();
        for (int i = 0; i < trials; i++)
        {
            random.NextBytes(buffer);
            if (ZipCryptoProbe.InflateIsStructurallySound(buffer))
            {
                accepted++;
            }
        }

        stopwatch.Stop();

        double rate = (double)accepted / trials;
        double bits = rate <= 0 ? double.PositiveInfinity : -Math.Log2(rate);

        output.WriteLine($"accepted={accepted}/{trials} rate={rate:E3} bits={bits:F2} elapsed={stopwatch.ElapsedMilliseconds} ms");
        output.WriteLine($"total with 8-bit check: {(8 + bits):F2} bits");
        output.WriteLine($"false positives per 2.5M dictionary: {rate * 2_500_000 / 256:N0}");

        // 实测约 1.3%（≈6.2 位）。上限留一个数量级余量：若实现退化成「总是 true」（rate ≈ 1）
        // 或 BCL 的 inflate 容忍度大幅放宽，这条会先于功能测试变红
        Assert.True(rate < 0.05, $"随机字节通过率 {rate:E3} 过高，判据形同失效");

        // 它够做本地快筛（假阳性只是多一次完整解压），但明确达不到在线共享的 32 位门槛
        Assert.True(8 + bits < 32, $"若实测真的超过 32 位，应重新评估能否用于在线共享（本次实测 {8 + bits:F2} 位）");
    }

    /// <summary>
    /// 正确密码解出的 deflate 流必须被判为合法——这是判据可用的<b>前提</b>。
    /// <para>
    /// 特别覆盖「密文被截断」的情形：探测只取 1 KiB 密文，大条目的流必然在中途断开。
    /// 若实现把截断当成非法，正确密码就会被丢掉（这是本判据最危险的失效方向）。
    /// </para>
    /// </summary>
    [Fact]
    public void TruncatedValidDeflateIsStillAccepted()
    {
        byte[] plaintext = CreateCompressibleText(200_000);

        byte[] full = Deflate(plaintext);

        // 完整流
        Assert.True(ZipCryptoProbe.InflateIsStructurallySound(full), "完整的合法 deflate 流必须被接受");

        // 截断到 1012 字节（模拟「只取了 1 KiB 密文」）
        byte[] truncated = full.AsSpan(0, Math.Min(1012, full.Length)).ToArray();
        Assert.True(ZipCryptoProbe.InflateIsStructurallySound(truncated), "被截断的合法 deflate 流必须被接受，否则正确密码会被丢掉");

        // 只给前 8 字节：连块头都不完整，仍应保守接受（输入耗尽 → 不判非法）
        Assert.True(ZipCryptoProbe.InflateIsStructurallySound(full.AsSpan(0, 8).ToArray()), "输入过短时必须保守接受");
    }

    /// <summary>明显非法的输入（deflate 保留块类型 BTYPE=3）必须被拒绝</summary>
    [Fact]
    public void ReservedBlockTypeIsRejected()
    {
        // 首字节 0b00000111：BFINAL=1、BTYPE=11（保留值，规范里是错误）
        byte[] invalid = new byte[256];
        invalid[0] = 0b0000_0111;

        Assert.False(ZipCryptoProbe.InflateIsStructurallySound(invalid));
    }

    private static byte[] Deflate(byte[] data)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new System.IO.Compression.DeflateStream(
                   buffer, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(data);
        }

        return buffer.ToArray();
    }

    private static byte[] CreateCompressibleText(int lines)
    {
        var builder = new StringBuilder(lines * 48);
        for (int i = 0; i < lines; i++)
        {
            _ = builder.Append("2026-12-07 INFO  worker-").Append(i % 8).Append(" processed batch ").Append(i).Append('\n');
        }

        return Encoding.ASCII.GetBytes(builder.ToString());
    }
}
