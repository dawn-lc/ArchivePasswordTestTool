using System.Reflection;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 内嵌 7z.dll 的落地与定位。
    /// <para>
    /// 构建期把官方 7z.dll 作为程序集资源嵌入（见 csproj 的 EnsureSevenZipDllAsset），
    /// 运行期解压到用户缓存目录再交给 <see cref="SevenZipLibrary"/> 按普通文件加载。
    /// 这样「下载单个 exe 即可用」，不再要求用户预装 7-Zip。
    /// </para>
    /// <para>
    /// 为什么不直接把 dll 展开成内存模块加载：7z.dll 有大量内部 DLL 导入与 TLS，
    /// 内存加载需要自实现 PE 映射与导入修复，风险远高于收益。落地成文件还能让用户
    /// 用自己的 7z.dll 覆盖（满足 7-Zip 的 LGPL 可替换要求，也可用 -lib 显式指定）。
    /// </para>
    /// <para>
    /// 落地位置选 %LOCALAPPDATA% 而非程序目录：程序可能装在 Program Files（只读），
    /// 也避免在便携场景往 U 盘/共享盘反复写文件。
    /// </para>
    /// </summary>
    internal static class EmbeddedSevenZip
    {
        internal const string DllResourceName = "ArchivePasswordTestTool.Native.7z.dll";
        internal const string LicenseResourceName = "ArchivePasswordTestTool.Native.7z-License.txt";

        private const string CacheFolderName = "ArchivePasswordTestTool";
        private const string CacheSubFolder = "native";
        private const string DllFileName = "7z.dll";
        private const string LicenseFileName = "7z-License.txt";

        /// <summary>缓存目录：%LOCALAPPDATA%\ArchivePasswordTestTool\native</summary>
        internal static string CacheDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            CacheFolderName,
            CacheSubFolder);

        /// <summary>程序集里是否真的带上了内嵌 7z.dll</summary>
        internal static bool IsAvailable => FindResource(DllResourceName) is not null;

        /// <summary>
        /// 把内嵌的 7z.dll 解压到缓存目录并返回路径；未内嵌、解压失败或缓存不可写时返回
        /// <see langword="null"/>（调用方回退到"要求用户安装 7-Zip"的原行为）。
        /// <para>
        /// 并发安全：多进程模式下一次启动会拉起 N 个工作进程，它们几乎同时走到这里。
        /// 先写唯一临时名再原子改名，并接受"别人已经写好"的结果，避免互相踩踏或读到半截文件。
        /// </para>
        /// </summary>
        internal static string? TryExtractDll()
        {
            try
            {
                if (!ExtractResource(DllResourceName, DllFileName))
                {
                    return null;
                }
            }
            catch (Exception)
            {
                // 缓存目录只读、磁盘满、杀软拦截等：退回"需自行安装 7-Zip"
                return null;
            }

            // 许可证失败不阻断：LGPL 要求二进制再分发附带许可证，但缺失时的降级
            // 优于整个内嵌引擎不可用
            try
            {
                _ = ExtractResource(LicenseResourceName, LicenseFileName);
            }
            catch (Exception)
            {
                // 同上，忽略
            }

            return Path.Combine(CacheDirectory, DllFileName);
        }

        /// <summary>
        /// 把一个内嵌资源落地到缓存目录。已存在且大小一致时直接复用；
        /// 否则先写唯一临时名再原子改名，并接受并发写入时"别人已经写好"的结果。
        /// </summary>
        /// <returns>目标文件是否已就位且大小正确</returns>
        private static bool ExtractResource(string resourceName, string fileName)
        {
            using var resource = FindResource(resourceName);
            if (resource is null)
            {
                return false;
            }

            long expectedLength = resource.Length;
            string target = Path.Combine(CacheDirectory, fileName);
            var existing = new FileInfo(target);
            if (existing.Exists && existing.Length == expectedLength)
            {
                return true;
            }

            _ = Directory.CreateDirectory(CacheDirectory);

            // 临时名带随机后缀：多进程/多线程同时落地时各自写自己的文件，
            // 不会因 FileShare.None 互相撞车（撞车会表现为随机返回 null）
            string temporary = $"{target}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp";

            // 整段包在 try/finally 里：写文件本身也会失败（磁盘满、杀软拦截、
            // 目录被占用），而那条路径在 using 块内抛出时根本走不到后面的清理，
            // 于是 1.9 MB 的半截 .tmp 就留在用户缓存目录里，且下次启动也不会自动清掉。
            try
            {
                using (var output = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    resource.CopyTo(output);
                }

                try
                {
                    File.Move(temporary, target, overwrite: true);
                    return true;
                }
                catch (IOException)
                {
                    // 另一进程刚写完并占住了目标文件：只要落地结果正确就视为成功
                }
                catch (UnauthorizedAccessException)
                {
                    // 索引器/杀软可能短暂占住目标文件，同上
                }

                var settled = new FileInfo(target);
                return settled.Exists && settled.Length == expectedLength;
            }
            finally
            {
                // 成功改名后临时文件已不存在，TryDelete 是空操作
                TryDelete(temporary);
            }
        }

        private static Stream? FindResource(string name)
        {
            try
            {
                var assembly = typeof(EmbeddedSevenZip).Assembly;
                return assembly.GetManifestResourceStream(name);
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
                // 残留临时文件由下次解压覆盖
            }
        }
    }
}
