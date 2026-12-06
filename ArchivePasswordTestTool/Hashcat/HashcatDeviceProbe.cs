namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>显卡探测结果</summary>
    internal sealed record HashcatDeviceInfo
    {
        /// <summary>是否存在非软件渲染的显示适配器</summary>
        public required bool HasHardwareAdapter { get; init; }

        /// <summary>探测到的适配器名称（仅 <see cref="HasHardwareAdapter"/> 为 true 时有值）</summary>
        public string? Name { get; init; }

        public static HashcatDeviceInfo None { get; } = new() { HasHardwareAdapter = false };
    }

    /// <summary>
    /// 判断本机是否有可用的显示适配器——这是「要不要建议用 hashcat」的前提之一。
    /// <para>
    /// <b>为什么必须先确认有显卡</b>：hashcat 把密钥派生放到显卡上才有意义；没有显卡时它会走
    /// OpenCL 的 CPU 运行时，实测反而比本项目的快速判错更慢。所以在询问用户之前必须先排除这种情况，
    /// 否则「帮你加速」会变成「帮你变慢」外加一次上百 MB 的下载。
    /// </para>
    /// <para>
    /// <b>它只回答「有没有」</b>，不区分集显/独显：驱动名称里没有可靠的判据，
    /// 靠猜测只会给出错误的建议。真正的取舍交给用户——我们提供检测到的显卡名与下载体积，
    /// 由用户决定要不要试。
    /// </para>
    /// <para>
    /// 枚举本身是原生调用，放在 <see cref="DisplayAdapters"/>（<c>Interop/Native</c>）；
    /// 本类只做「这些名字算不算硬件显卡」的判定。
    /// </para>
    /// </summary>
    internal static class HashcatDeviceProbe
    {
        /// <summary>
        /// 软件渲染 / 远程会话适配器的特征名（小写匹配）。
        /// 它们出现在设备列表里但没有任何算力，必须排除，否则远程桌面与虚拟机里会误报「有显卡」。
        /// </summary>
        private static readonly string[] SoftwareAdapterMarkers =
        [
            "microsoft basic display adapter",
            "microsoft basic render driver",
            "microsoft remote display adapter",
            "remote display adapter",
            "rdpdd",
            "rdp encoder",
            "parsec",
            "virtualbox",
            "vmware",
            "hyper-v",
            "citrix",
            "dameware",
            "mirage driver",
            "displaylink",
        ];

        /// <summary>枚举本机的显示适配器并判定是否有硬件适配器</summary>
        public static HashcatDeviceInfo Detect() => Classify(DisplayAdapters.EnumerateNames());

        /// <summary>
        /// 从适配器名单判定是否有硬件适配器（纯函数，便于单测）。
        /// 返回第一个非软件适配器的名称——它只用于展示，不参与判定。
        /// </summary>
        internal static HashcatDeviceInfo Classify(IEnumerable<string>? adapterNames)
        {
            if (adapterNames is null)
            {
                return HashcatDeviceInfo.None;
            }

            foreach (string name in adapterNames)
            {
                if (string.IsNullOrWhiteSpace(name) || IsSoftwareAdapter(name))
                {
                    continue;
                }

                return new HashcatDeviceInfo { HasHardwareAdapter = true, Name = name.Trim() };
            }

            return HashcatDeviceInfo.None;
        }

        /// <summary>该名称是否属于软件渲染 / 远程会话适配器</summary>
        internal static bool IsSoftwareAdapter(string name)
        {
            foreach (string marker in SoftwareAdapterMarkers)
            {
                if (name.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
    }
}
