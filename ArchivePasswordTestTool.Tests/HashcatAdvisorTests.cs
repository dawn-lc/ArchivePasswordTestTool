using ArchivePasswordTestTool.Hashcat;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// hashcat 的「是否值得提供」判定与显卡探测的纯逻辑测试。
/// <para>
/// 这两个类决定「要不要向用户提这件事」，判错的代价不对称：
/// 提错了要多下载上百 MB，漏提了用户只能干等几十小时。所以边界条件必须钉住。
/// </para>
/// </summary>
public sealed class HashcatAdvisorTests
{
    private static HashcatDeviceInfo Gpu(string name = "GPU") =>
        new() { HasHardwareAdapter = true, Name = name };

    private static HashcatDeviceInfo NoGpu() => HashcatDeviceInfo.None;

    // ---------- 显卡名单分类 ----------

    [Theory]
    [InlineData("NVIDIA GeForce RTX 3070 Ti")]
    [InlineData("AMD Radeon RX 6800 XT")]
    [InlineData("Intel(R) UHD Graphics 770")]
    public void HardwareAdaptersAreDetected(string name)
    {
        HashcatDeviceInfo info = HashcatDeviceProbe.Classify([name]);

        Assert.True(info.HasHardwareAdapter);
        Assert.Equal(name, info.Name);
    }

    [Theory]
    [InlineData("Microsoft Basic Display Adapter")]
    [InlineData("Microsoft Basic Render Driver")]
    [InlineData("Microsoft Remote Display Adapter")]
    [InlineData("Citrix Indirect Display Adapter")]
    [InlineData("VirtualBox Graphics Adapter")]
    [InlineData("VMware SVGA 3D")]
    [InlineData("Parsec Virtual Display Adapter")]
    [InlineData("DameWare Display Driver")]
    [InlineData("DisplayLink USB Device")]
    public void SoftwareAndVirtualAdaptersAreIgnored(string name)
    {
        Assert.True(HashcatDeviceProbe.IsSoftwareAdapter(name), $"应识别为软件适配器：{name}");
        Assert.False(HashcatDeviceProbe.Classify([name]).HasHardwareAdapter);
    }

    /// <summary>
    /// 远程桌面场景（只有 Basic Display / Remote Display）：必须判成「没有硬件显卡」，
    /// 否则会在远程会话里劝用户下 100 MB 却跑在 CPU 上。
    /// </summary>
    [Fact]
    public void RemoteDesktopAdapterListYieldsNoHardwareGpu()
    {
        HashcatDeviceInfo info = HashcatDeviceProbe.Classify(
        [
            "Microsoft Basic Display Adapter",
            "Microsoft Remote Display Adapter",
        ]);

        Assert.False(info.HasHardwareAdapter);
        Assert.Null(info.Name);
    }

    /// <summary>软件适配器排在前面时，仍要找到后面那块真显卡</summary>
    [Fact]
    public void FirstHardwareAdapterWinsOverLeadingSoftwareAdapters()
    {
        HashcatDeviceInfo info = HashcatDeviceProbe.Classify(
        [
            "Microsoft Basic Render Driver",
            "",
            "  ",
            "NVIDIA GeForce GTX 1660",
            "Intel(R) UHD Graphics 630",
        ]);

        Assert.True(info.HasHardwareAdapter);
        Assert.Equal("NVIDIA GeForce GTX 1660", info.Name);
    }

    [Fact]
    public void EmptyOrNullAdapterListMeansNoGpu()
    {
        Assert.False(HashcatDeviceProbe.Classify([]).HasHardwareAdapter);
        Assert.False(HashcatDeviceProbe.Classify(null).HasHardwareAdapter);
        Assert.False(HashcatDeviceInfo.None.HasHardwareAdapter);
        Assert.Null(HashcatDeviceInfo.None.Name);
    }

    // ---------- 是否提供 hashcat ----------

    [Fact]
    public void ExportableWithGpuIsOffered()
    {
        Assert.Equal(HashcatAdvice.Offer, HashcatAdvisor.Advise(exportable: true, Gpu()));
    }

    /// <summary>
    /// 判定只看「可导出」与「有显卡」——快不快不是判定依据，估算只用于告知。
    /// </summary>
    [Fact]
    public void OnlyExportabilityAndGpuMatter()
    {
        Assert.Equal(HashcatAdvice.Offer, HashcatAdvisor.Advise(true, Gpu()));
        Assert.Equal(HashcatAdvice.NoHwGpu, HashcatAdvisor.Advise(true, NoGpu()));
        Assert.Equal(HashcatAdvice.NotExportable, HashcatAdvisor.Advise(false, Gpu()));
        Assert.Equal(HashcatAdvice.NotExportable, HashcatAdvisor.Advise(false, NoGpu()));
    }

    [Fact]
    public void NoGpuIsNeverOffered()
    {
        Assert.Equal(HashcatAdvice.NoHwGpu, HashcatAdvisor.Advise(true, NoGpu()));
    }

    /// <summary>导不出来时不论有没有显卡都不提：hashcat 根本用不上</summary>
    [Fact]
    public void NotExportableIsNeverOffered()
    {
        Assert.Equal(HashcatAdvice.NotExportable, HashcatAdvisor.Advise(false, Gpu()));
    }
}
