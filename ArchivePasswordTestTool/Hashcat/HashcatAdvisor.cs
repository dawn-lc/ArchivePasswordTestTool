namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>「要不要向用户提供 hashcat」的判定结果</summary>
    internal enum HashcatAdvice
    {
        /// <summary>值得提供：归档可导出，且本机有硬件显卡</summary>
        Offer,

        /// <summary>导出器不支持这个归档，hashcat 根本用不上</summary>
        NotExportable,

        /// <summary>没有硬件适配器：hashcat 会退回 CPU，通常更慢</summary>
        NoHwGpu,
    }

    /// <summary>
    /// hashcat 的「是否值得」判定。
    /// <para>
    /// 两个条件<b>同时</b>成立就向用户提供（依据见 <c>docs/HASHCAT-BACKEND.md</c> §7）：
    /// <list type="number">
    /// <item>导出器能产出可用的 hash 串（否则无从调用）</item>
    /// <item>本机有硬件显示适配器（否则 hashcat 走 CPU，通常更慢）</item>
    /// </list>
    /// </para>
    /// <para>
    /// <b>为什么不看本方案要跑多久</b>：这两条成立时，同一份 hash 在 GPU 上必然快过本方案的
    /// 每候选解密/派生，快只是「快多少」的差别，不是「值不值得」的差别。用耗时阈值再挡一道，
    /// 反而会在「本方案要跑 8 分钟」这种场景里替用户否决一个明显更好的选择。
    /// 本方案耗时也不估算、不展示：估算依赖假设量，给用户的数字容易被当成承诺。
    /// </para>
    /// <para>
    /// <b>这不是「hashcat 会快多少」的证明</b>，快多少取决于显卡型号，我们无从预知；
    /// 把决定权与已知代价交给用户，比替他猜一个数字更诚实。
    /// </para>
    /// </summary>
    internal static class HashcatAdvisor
    {
        /// <summary>判定是否值得向用户提供 hashcat（纯函数，便于单测）</summary>
        public static HashcatAdvice Advise(bool exportable, HashcatDeviceInfo device)
        {
            if (!exportable)
            {
                return HashcatAdvice.NotExportable;
            }

            return device.HasHardwareAdapter ? HashcatAdvice.Offer : HashcatAdvice.NoHwGpu;
        }

        /// <summary>
        /// 首次安装的量级提示（下载 / 解压后）。这是「最近一次实测」的近似值，
        /// 只用于让用户在下载前有数量级概念，不作为承诺——真实大小取决于当时的发行版。
        /// </summary>
        public const string ApproximateDownloadSize = "25 MB";

        /// <summary>解压后的磁盘占用（近似值，见 <see cref="ApproximateDownloadSize"/>）</summary>
        public const string ApproximateInstallSize = "110 MB";
    }
}
