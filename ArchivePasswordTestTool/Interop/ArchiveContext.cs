using ArchivePasswordTestTool.Properties;
using System.Runtime.InteropServices;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 压缩包上下文：持有一个已打开的 7-Zip 归档对象，负责它的生命周期与密码测试。
    /// <para>
    /// 职责边界：本类只管 COM 对象的打开/关闭/加锁复用；归档内部属性怎么读、
    /// 读出什么结论由 <see cref="ArchiveInspector"/> 负责，数据载体是 <see cref="ArchiveInfo"/>；
    /// 分卷的命名与收集规则见 <see cref="VolumeSet"/>，归档范围见 <see cref="ArchiveExtentDetector"/>。
    /// </para>
    /// </summary>
    public class ArchiveContext : IDisposable
    {
        public readonly Guid Type;
        public readonly ArchiveInfo Info;

        private bool _disposed;
        private readonly IInArchive archive;
        private readonly IArchiveSourceStream? fileStream;
        private readonly Lock actionLock = new();

        /// <summary>
        /// 打开压缩包的结果：S_OK(0) 表示成功。header 加密包依赖此值判断密码是否正确。
        /// </summary>
        private readonly int _openResult;

        /// <summary>
        /// 打开压缩包。info 为共享的只读归档信息（多密码重开同一包时复用，
        /// 避免重复枚举条目）；为空时本实例负责检测格式并填充 Info。
        /// </summary>
        /// <param name="dllPath">7z.dll路径</param>
        /// <param name="archivePath">压缩包路径</param>
        /// <param name="password">打开压缩包时使用的密码（可选）</param>
        /// <param name="info">可选的共享归档信息（调用方已探测过时传入）</param>
        public ArchiveContext(string dllPath, string archivePath, string? password, ArchiveInfo? info = null)
        {
            if (!File.Exists(archivePath))
            {
                // 消息走资源本地化：这里原本硬编码英文，与项目其余错误提示不一致
                throw new FileNotFoundException(Resources.ArchiveFileNotFound);
            }

            // 分卷断档只靠文件名就能判，因此放在打开归档之前：缺中间卷时 7-Zip 对每个候选都报数据错误，
            // 程序会一路跑完并输出「未找到正确的解压密码」（退出码 0）——把「包不完整」说成「字典里没这个词」。
            // 只在无密码探测时判定：带候选密码重开时，这是每密码一次的无谓开销
            if (info is null && password is null)
            {
                string missing = VolumeSet.FindMissing(archivePath);
                if (missing.Length > 0)
                {
                    throw new ArchiveIncompleteException(
                        string.Format(Resources.ArchiveVolumeMissing, Path.GetFileName(missing)));
                }
            }

            // 共享 Info 只带格式；签名偏移仍需按文件解析（命中检测缓存，开销极小）。
            // 偏移只在这一处用一次（传给 Open 的 maxCheckStartPosition），不需存字段
            var (format, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

            if (info is null)
            {
                Type = format;
                if (Type == Guid.Empty)
                {
                    // 面向用户的错误消息必须走资源：定死中文会让 en/ja/fr/ru 用户看到中文
                    throw new InvalidOperationException(Resources.UnsupportedArchiveFormat);
                }

                Info = new ArchiveInfo { Type = Type };
            }
            else
            {
                Info = info;
                Type = info.Type;
            }

            // 进程级共享库：同一路径只加载一次（详见 SevenZipLibrary）
            var library = SevenZipLibrary.GetShared(dllPath);

            // 分卷压缩包（secret.7z.001 等）：7-Zip 的分卷链接逻辑因格式而异——
            // 7z / zip 在 UI 层（7z.exe 的 OpenArchive.cpp 拼出 CMultiStream 再递归打开，7z.dll 的 handler
            // 收到流后不会去找下一卷），必须由调用方拼成可 Seek 的连续虚拟流；
            // RAR 在 handler 内部（它 QI IArchiveOpenVolumeCallback 并按 .partN / .rNN 自己推导）。
            // 但后者的标准命名不命中下面的「纯数字后缀」规则，天然不会被拼流，所以不必按格式分叉。
            // 唯一重叠的情形是「RAR 分卷被改名成 .001」：实测拼流与不拼流对密码判定的结果相同
            // （handler 都会按自己的规则去请求 X.r00 并失败，只读到首卷的条目，见 NumericSuffixRarVolumesAreAnUnsupportedNaming），
            // 而拼流能给出准确的分卷数与磁盘占用，所以这里统一拼流。
            bool multiVolume = VolumeSet.TryCollect(archivePath, out var volumePaths);
            IArchiveSourceStream stream = multiVolume
                ? new MultiVolumeInStream(volumePaths)
                : new FileInStream(archivePath);
            fileStream = stream;

            archive = OpenArchive(library, Type, SevenZipGuids.IID_IInArchive, stream, archivePath, password, signatureOffset, out int openResult);
            _openResult = openResult;

            // 注意：info 非空时绝不重新 Populate —— 共享 Info 是多线程只读对象，
            // 写共享对象会覆写 IsHeaderEncryption 导致后续迭代错误地走 Extract 分支并崩溃
            if (info is null)
            {
                // 真实可读字节数与卷数必须按整个分卷序列算：只用首卷长度会把每个正常的多卷 RAR
                // 都判成截断（handler 报的包装大小是整份文件的），而提示里的容量也会是小一号的假数
                IReadOnlyList<string> volumes = VolumeSet.Resolve(archivePath, multiVolume, volumePaths);
                bool splitSet = volumes.Count > 1;

                Info.SignatureOffset = signatureOffset;
                Info.VolumeCount = volumes.Count;
                Info.DiskSize = volumes.Sum(path => new FileInfo(path).Length);

                // 非归档数据的范围只用于展示与分离：分卷时多个文件拼成一条流，「某文件末尾」没有意义；
                // 终点未知（头部加密的 RAR5 等）时只保留起始偏移，尾随量留空而不是猜一个数。
                // 探测结果同时用于下面的 0 条目分类与截断判定，不重复解析一遍
                long scanRequiredEnd = 0;
                ArchiveExtent? extent = Probe(splitSet, Type, signatureOffset, archivePath, volumes, out scanRequiredEnd, out bool moreVolumes);

                if (!splitSet)
                {
                    Info.TrailingBytes = extent?.TrailingBytes(Info.DiskSize);
                }

                ArchiveInspector.Populate(archive, Info);

                // 分卷不全有两种证据：文件名层面的断档已在构造函数开头拦下，这里是结构层面的——
                // 最后一卷的结束头写着「后面还有卷」，而目录里已经没有下一卷了
                if (password is null && moreVolumes)
                {
                    string next = VolumeSet.NextName(archivePath, volumes);
                    throw new ArchiveIncompleteException(next.Length > 0
                        ? string.Format(Resources.ArchiveVolumeMissing, next)
                        : Resources.ArchiveIncomplete);
                }

                // 条目数据越界：条目表声明的数据末尾超过了实际可读字节数，说明文件被截断或尾卷缺失。
                // RAR 的文件头在数据之前，截断后条目仍能完整枚举，只看条目数永远发现不了；
                // 而 7-Zip 读越界只报「数据错误」，于是每个密码都被判错，最后说「未找到密码」。
                // 两路证据取最大值：条目表能覆盖 RAR，结构走查能覆盖「头在本就看不到的尾部」的 7z / ZIP
                long requiredEnd = Math.Max(Info.EntryDataEnd, scanRequiredEnd);
                if (password is null && requiredEnd > Info.DiskSize)
                {
                    throw new ArchiveIncompleteException(
                        string.Format(Resources.ArchiveTruncated, requiredEnd, Info.DiskSize));
                }

                // 拿不到条目不等于「header 加密」：分卷不全、文件截断同样得到 0 条目。
                // 必须在建上下文时就分清，否则后续每个密码都会被判错。
                // 只在无密码探测时判定：带候选密码重开时 0 条目本来就是「密码错」的表现，
                // 在那条路径上抛异常会把正常的错密码变成致命错误
                if (Info.FileCount == 0 && password is null)
                {
                    ReclassifyZeroItems(multiVolume, extent);
                }
            }
        }

        /// <summary>
        /// 结构走查：单卷直接看文件；7z / ZIP 的分卷是「首卷起始头 + 后续卷纯续写」，
        /// 拼成一条逻辑流才是完整的归档，只看首卷永远算不出终点。
        /// <para>
        /// RAR 分卷不走拼接：它的每一卷都自带签名与结束头，拼起来后块链会在卷边界处断掉。
        /// 这里改为只走最后一卷——「后面还有卷吗」只有它的结束头能回答。
        /// </para>
        /// </summary>
        /// <param name="moreVolumes">最后一卷的结束头声称后面还有卷（仅 RAR5 能给出）</param>
        private static ArchiveExtent? Probe(bool splitSet, Guid format, long signatureOffset, string archivePath, IReadOnlyList<string> volumes, out long requiredEnd, out bool moreVolumes)
        {
            if (!splitSet)
            {
                return ArchiveExtentDetector.Detect(archivePath, format, signatureOffset, out requiredEnd, out moreVolumes);
            }

            requiredEnd = 0;
            moreVolumes = false;

            // 只有「分卷 + 可拼接」才需要用逻辑流
            bool concatenable = format == SevenZipGuids.CLSID_CFormat7z || format == SevenZipGuids.CLSID_CFormatZip;

            if (!concatenable)
            {
                // 最后一卷的签名固定在偏移 0（SFX 前缀只属于首卷），因此这里不沿用首卷的签名偏移
                return ArchiveExtentDetector.Detect(volumes[^1], format, signatureOffset: 0, out _, out moreVolumes);
            }

            try
            {
                using var logical = new LogicalFileStream(volumes);
                return ArchiveExtentDetector.Detect(logical, format, signatureOffset, out requiredEnd, out _);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// 0 条目的三种真实原因只能靠证据区分：格式自证 header 加密 / 结构残缺 / 本来就没有条目。
        /// <para>
        /// <see cref="ArchiveInspector.Populate"/> 只能看到「没有条目」，看不到原因，于是它只能
        /// 按最常见的一种（header 加密）填结论。这个默认在残缺文件上会变成一条假结论：
        /// <see cref="TestPassword"/> 的 header 加密分支只回读 Open 的结果，于是每个密码都是 false，
        /// 最后报「未找到正确的解压密码」——把「文件不全」说成「密码不对」。
        /// </para>
        /// <para>
        /// 判据优先级从硬到软：格式自证加密（结构层面确凿）→
        /// 结构走不通（说明文件不全）→ 无密码即可打开（说明真的没有条目）→ 剩下的只能承认是 header 加密。
        /// 缺卷不在此处判定：它只靠文件名就能判，已在构造函数里提前拦下（见 <see cref="VolumeSet.FindMissing"/>）。
        /// </para>
        /// </summary>
        private void ReclassifyZeroItems(bool multiVolume, ArchiveExtent? extent)
        {
            // 格式自己写明后面是密文（RAR4 主头的 MHD_PASSWORD / RAR5 的归档加密头）：这是 header 加密
            if (extent?.HeaderEncrypted == true)
            {
                return;
            }

            // 结构走不通：只给了一个分卷（7z 起始头指向分卷之外）、文件被截断、下载未完成
            if (!multiVolume && extent is null)
            {
                throw new ArchiveIncompleteException(Resources.ArchiveIncomplete);
            }

            // 结构完整却没条目：不带密码都能打开，说明归档里确实没有可测内容，而不是被加密藏起来了
            if (_openResult == 0)
            {
                throw new ArchiveIncompleteException(Resources.ArchiveHasNoEntries);
            }
        }

        /// <summary>
        /// 测试密码是否正确
        /// </summary>
        /// <param name="password">要测试的密码</param>
        /// <param name="fileIndices">要测试的文件索引数组；为空则用 Info 上缓存的快速测试目标</param>
        /// <returns>true 表示密码正确，false 表示密码错误或发生错误</returns>
        public bool TestPassword(string password, uint[]? fileIndices = null)
        {
            lock (actionLock)
            {
                if (Info.IsHeaderEncryption)
                {
                    // header 加密压缩包：Open 阶段即验密码。
                    // 但 <b>只看 Open 的返回值不够</b>：7-Zip 对错误密码有时也返回 S_OK，
                    // 只是把解不出的加密头当成「归档到此结束」——实测（7z.exe 交叉验证）会打印
                    // 「Unexpected end of archive / There are data after the end of archive」，
                    // 且 Blocks / 条目数为 0。若只信 S_OK，这个错误密码就被报成「找到密码」，
                    // 而这是最危险的失效方向（用户拿到一个错的结论）。
                    //
                    // 因此要求「Open 成功」<b>且</b>「真有可读条目」：
                    // 正确密码能解出条目表，错误密码得到 0 条。
                    // 不能用共享 Info.FileCount —— 它由无密码探测填充，带密码重开时不会更新；
                    // 必须现场查这次打开的结果。
                    if (_openResult != 0)
                    {
                        return false;
                    }

                    return archive.GetNumberOfItems(out uint items) >= 0 && items > 0;
                }

                // 未显式指定时复用 Info 上预计算的索引（每次密码测试都新建数组纯属浪费）
                uint[]? indices = fileIndices is { Length: > 0 } ? fileIndices : Info.QuickTestFileIndices;

                uint numItems = indices is null ? 0xFFFFFFFF : (uint)indices.Length;

                var callback = new TestExtractCallback(password);
                try
                {
                    int hr = archive.Extract(indices, numItems, 1, callback); // 1 = test mode

                    if (hr != 0)
                    {
                        return false;
                    }

                    // 必须「每个条目都成功」：7-Zip 在测试模式下对部分条目失败仍返回 S_OK，
                    // 而 Extract 的返回码同样不反映逐条目结果。只取最后一个条目的结果时，
                    // 「第一个条目损坏、最后一个正常」的归档会被判成密码正确——
                    // 那是把「你的文件坏了」说成「密码找到了」，属于最不该出现的错误方向。
                    if (!callback.AllEntriesSucceeded)
                    {
                        ComTrace.Write($"TestPassword 判定失败：条目结果={callback.FirstFailure}");
                        return false;
                    }

                    return true;
                }
                finally
                {
                    callback.Cleanup();
                }
            }
        }

        /// <summary>
        /// 清理资源
        /// </summary>
        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                try
                {
                    _ = archive.Close();
                }
                catch
                {
                    // 忽略关闭异常
                }

                // 源生成 COM 下没有 Marshal.ReleaseComObject 等价物：
                // RCW 的引用计数由 ComWrappers 管理，最终由 GC 回收。
                // Close() 已释放 7z 内部的原生资源，这里无需（也无法）手动减计数。
                fileStream?.Dispose();
            }
            catch
            {
                // 忽略清理异常
            }
            finally
            {
                _disposed = true;
            }
        }

        /// <summary>
        /// 创建并打开 7-Zip 归档对象。单独成方法是因为构造函数里要先把「开测前的三道检查」跑完，
        /// 这一段是纯粹的 COM 交互，混进去会看不清楚失败时到底谁在抛什么。
        /// </summary>
        /// <param name="openResult">Open 的返回值；header 加密包靠它判断密码是否正确</param>
        private static IInArchive OpenArchive(SevenZipLibrary library, Guid formatGuid, Guid iidInArchive, IArchiveSourceStream stream, string archivePath, string? password, long streamOffset, out int openResult)
        {
            int hr = library.CreateObject(ref formatGuid, ref iidInArchive, out IInArchive? archive);

            if (hr < 0 || archive is null)
            {
                Marshal.ThrowExceptionForHR(hr);
                throw new InvalidOperationException(Resources.CreateArchiveInterfaceFailed);
            }

            // 传入真实签名位置：普通包为 0；SFX（exe stub 封装）为扫描得到的偏移
            ulong maxCheckStartPosition = unchecked((ulong)streamOffset);

            IArchiveOpenCallback openCallback = new PasswordOpenCallback(password, archivePath);

            hr = archive.Open((IInStream)stream, ref maxCheckStartPosition, openCallback);

            if (hr < 0)
            {
                // 源生成 COM 无 Marshal.ReleaseComObject 等价物：RCW 由 GC 回收。
                // 这里主动 Close 以尽快释放 7z 内部句柄（这才是真正占资源的部分）
                try
                {
                    _ = archive.Close();
                }
                catch
                {
                    // 打开失败时 Close 可能也报错，忽略
                }

                stream.Dispose();
                throw new ArchivePasswordException(hr);
            }

            openResult = hr;
            return archive;
        }
    }
}
