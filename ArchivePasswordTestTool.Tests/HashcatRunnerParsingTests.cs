using ArchivePasswordTestTool.Hashcat;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 调用层的纯逻辑测试：<c>--status-json</c> 输出解析。
/// <para>
/// 样本取自真实 hashcat 8.1.0 输出（已去掉与本类无关的字段）。为什么必须用真实形状：
/// 字段名一旦写错，解析只会静默返回 false，进度条永远停在 0%，而运行本身看起来一切正常。
/// </para>
/// </summary>
public sealed class HashcatRunnerParsingTests
{
    /// <summary>破解完成时的真实快照（status = 6）</summary>
    private const string CrackedSnapshot =
        """
        { "session": "hashcat", "guess": { "guess_base": "dict.txt", "guess_base_count": 1, "guess_mode": 15 }, "status": 6, "target": "5d41402abc4b2a76b9719d911017c592", "progress": [20001, 20001], "restore_point": 0, "recovered_hashes": [1, 1], "recovered_salts": [1, 1], "rejected": 0, "devices": [ { "device_id": 1, "device_name": "GPU", "device_type": "GPU", "speed": 43208036, "temp": 42, "util": 4 } ], "time_start": 1796580450, "time_running": 0, "estimated_stop": 1796580450 }
        """;

    /// <summary>穷尽时的真实快照（status = 5）</summary>
    private const string ExhaustedSnapshot =
        """
        { "session": "hashcat", "guess": { "guess_base": "dict.txt", "guess_base_count": 1 }, "status": 5, "target": "5d41402abc4b2a76b9719d911017c592", "progress": [500, 500], "restore_point": 500, "recovered_hashes": [0, 1], "recovered_salts": [0, 1], "rejected": 0, "devices": [ { "device_id": 1, "device_name": "GPU", "device_type": "GPU", "speed": 1605651 } ], "time_start": 1796580465, "time_running": 0, "estimated_stop": 1796580465 }
        """;

    [Fact]
    public void CrackedSnapshotIsParsed()
    {
        Assert.True(HashcatRunner.TryParseStatusJson(CrackedSnapshot, out HashcatStatusSnapshot snapshot));

        Assert.Equal(6, snapshot.Status);
        Assert.NotNull(snapshot.Progress);
        Assert.Equal([20001L, 20001L], snapshot.Progress);
        Assert.Equal(43208036, snapshot.Devices![0].Speed);
    }

    [Fact]
    public void ExhaustedSnapshotIsParsed()
    {
        Assert.True(HashcatRunner.TryParseStatusJson(ExhaustedSnapshot, out HashcatStatusSnapshot snapshot));

        Assert.Equal(5, snapshot.Status);
        Assert.NotNull(snapshot.Progress);
        Assert.Equal([500L, 500L], snapshot.Progress);
    }

    /// <summary>
    /// 多设备时速度要能逐个读出——只认一个设备就会在多卡机器上丢掉一半算力，
    /// 让 ETA 显示成两倍长。
    /// </summary>
    [Fact]
    public void MultiDeviceSpeedsAreParsed()
    {
        const string TwoDevices =
            """{ "status": 3, "progress": [100, 1000], "devices": [ { "speed": 100 }, { "speed": 250 } ] }""";

        Assert.True(HashcatRunner.TryParseStatusJson(TwoDevices, out HashcatStatusSnapshot snapshot));
        Assert.Equal(2, snapshot.Devices!.Count);
        Assert.Equal(350, snapshot.Devices.Sum(device => device.Speed));
    }

    /// <summary>进度字段缺失或格式不对时不能抛异常，只是不提供进度</summary>
    [Theory]
    [InlineData("""{ "status": 3, "devices": [] }""")]
    [InlineData("""{ "status": 3, "progress": [], "devices": [] }""")]
    [InlineData("""{ "status": 3, "progress": [1], "devices": [] }""")]
    [InlineData("""{ "status": 3, "progress": null, "devices": null }""")]
    public void SnapshotsWithoutUsableProgressAreParsed(string line)
    {
        Assert.True(HashcatRunner.TryParseStatusJson(line, out HashcatStatusSnapshot snapshot));
        Assert.True(snapshot.Progress is not { Length: 2 } || snapshot.Progress[1] == 0);
    }

    /// <summary>
    /// 非 JSON 行（hashcat 的初始化日志、CUDA 警告）必须被安静地忽略：
    /// 把它们当成解析失败会让整次运行变成错误。
    /// </summary>
    [Theory]
    [InlineData("Successfully initialized the NVIDIA main driver CUDA runtime library.")]
    [InlineData("* Device #1: CUDA SDK Toolkit not installed or incorrectly installed.")]
    [InlineData("Failed to initialize NVIDIA RTC library.")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{ not valid json")]
    [InlineData("[1,2,3]")]
    public void NonJsonLinesAreIgnored(string line) =>
        Assert.False(HashcatRunner.TryParseStatusJson(line, out _));

    /// <summary>缩进过的 JSON 也必须能认（只看首个非空白字符）</summary>
    [Fact]
    public void LeadingWhitespaceIsTolerated()
    {
        Assert.True(HashcatRunner.TryParseStatusJson("    " + ExhaustedSnapshot, out HashcatStatusSnapshot snapshot));
        Assert.Equal(5, snapshot.Status);
    }
}
