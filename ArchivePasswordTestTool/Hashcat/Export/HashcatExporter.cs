using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>
    /// 归档 → hashcat hash 串的总入口：按格式分派到具体导出器。
    /// <para>
    /// 硬性约定：<b>读不通就不导出</b>。绝不「尽力猜一个」——
    /// hashcat 拿到一份字段错位的 hash 不会报错，只会跑完字典说没找到，
    /// 而用户完全无法把它和「密码确实不在字典里」区分开。
    /// </para>
    /// <para>
    /// 分卷按逻辑流打开（<see cref="LogicalFileStream"/>）：7z 的打包流偏移是相对整个归档的，
    /// 只读第一卷会读到错误的字节。
    /// </para>
    /// </summary>
    internal static class HashcatExporter
    {
        /// <summary>导出一个归档的 hash。不支持的格式返回 <see cref="HashcatExportStatus.Unsupported"/> 并给出原因。</summary>
        public static HashcatExport TryExport(IReadOnlyList<string> volumePaths, ArchiveInfo info)
        {
            if (info.IsEncrypted is false)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.NotEncrypted,
                    "归档没有加密，不存在需要查找的密码。");
            }

            if (volumePaths.Count == 0)
            {
                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.StructureUnreadable,
                    "没有可读取的归档文件。");
            }

            try
            {
                using Stream stream = volumePaths.Count == 1
                    ? new FileStream(volumePaths[0], FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096)
                    : new LogicalFileStream(volumePaths);

                if (info.SignatureOffset < 0 || stream.Length <= info.SignatureOffset)
                {
                    return HashcatExport.Unsupported(
                        HashcatUnsupportedReason.StructureUnreadable,
                        "归档起始偏移无效。");
                }

                if (info.Type == SevenZipGuids.CLSID_CFormatRar5)
                {
                    return Rar5HashExporter.TryExport(stream, info.SignatureOffset);
                }

                if (info.Type == SevenZipGuids.CLSID_CFormatRar)
                {
                    return Rar4HashExporter.TryExport(stream, info.SignatureOffset);
                }

                if (info.Type == SevenZipGuids.CLSID_CFormat7z)
                {
                    return SevenZipHashExporter.TryExport(stream, info.SignatureOffset);
                }

                if (info.Type == SevenZipGuids.CLSID_CFormatZip)
                {
                    return ZipHashExporter.TryExport(stream, info.SignatureOffset);
                }

                return HashcatExport.Unsupported(
                    HashcatUnsupportedReason.FormatNotImplemented,
                    $"格式「{info.Format}」还没有 hash 导出器（当前支持 7z、RAR4、RAR5、ZIP）。");
            }
            catch (Exception ex)
            {
                return HashcatExport.Unsupported(HashcatUnsupportedReason.StructureUnreadable, ex.Message);
            }
        }
    }
}
