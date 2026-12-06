namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 快速判错器工厂：按归档格式选择可用的实现。
    /// <para>
    /// 三者的共同点是一个很具体的经济条件：<b>完整解密的代价与文件大小成正比</b>，
    /// 因为错误密码必须解到文件尾才能被 CRC 否决：
    /// <list type="bullet">
    /// <item>7z：加密头里没有校验值，Copy 编码的密文也没有任何结构</item>
    /// <item>RAR4：没有任何校验字段</item>
    /// <item>ZipCrypto：只有 1 字节校验（误判率 1/256），剩下的假阳性都要完整解压</item>
    /// </list>
    /// 三者都能靠「自己派生密钥、只解首块比对文件格式签名」把误判率压到约 2⁻³²，
    /// 实测在 512 MB 样本上带来 19–96 倍加速。
    /// </para>
    /// <para>
    /// <b>为什么只有这三类</b>：压缩编码（LZMA2 / BZip2 / deflate）与头部加密（<c>-hp</c> / <c>-mhe</c>）
    /// 都<b>不</b>满足上面那个条件——垃圾数据在首个压缩块或首个加密头就违反结构，7-Zip 打开即退出，
    /// 两条路径的瓶颈都是同一份密钥派生。实测这些形态的快筛加速比只有 0.5–1.1 倍
    /// （<c>-hp</c> 更是<b>慢一倍</b>），属于纯粹的开销，因此已移除。数字见
    /// docs/DEVELOPMENT.md 的「快速判错的适用边界」。
    /// </para>
    /// <para>
    /// 不适用时返回 null，调用方退回完整测密——快速路径永远是可选加速，不是必需依赖。
    /// </para>
    /// </summary>
    internal static class PasswordProbeFactory
    {
        public static IPasswordProbe? TryCreate(string archivePath, ArchiveInfo info)
        {
            // 探测都只读文件头部（最多几 KB）；顺序尝试，先匹配的返回。
            // 格式不匹配的实现会在第一次 Guid 比较时就返回，开销可忽略。
            // 三者的适用格式互斥，顺序不影响正确性。
            return (IPasswordProbe?)SevenZipStoreProbe.TryCreate(archivePath, info)
                ?? (IPasswordProbe?)Rar4StoreProbe.TryCreate(archivePath, info)
                ?? ZipCryptoProbe.TryCreate(archivePath, info);
        }
    }
}
