using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace ArchivePasswordTestTool.Hashcat
{
    /// <summary>把文件写到磁盘的 <c>ISequentialOutStream</c>。7z.dll 按块回调，这里逐块落盘。</summary>
    [GeneratedComClass]
    internal sealed unsafe partial class FileOutStream : ISequentialOutStream, IDisposable
    {
        private readonly FileStream _stream;

        public FileOutStream(string path)
        {
            _stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 64 * 1024);
        }

        public int Write(byte* data, uint size, uint* processedSize)
        {
            if (processedSize is not null)
            {
                *processedSize = 0;
            }

            if (data is null || size == 0)
            {
                return 0;
            }

            try
            {
                int request = size > int.MaxValue ? int.MaxValue : (int)size;
                _stream.Write(new ReadOnlySpan<byte>(data, request));

                if (processedSize is not null)
                {
                    *processedSize = (uint)request;
                }

                return 0;
            }
            catch (Exception)
            {
                // 磁盘满 / 被杀软占用：必须回失败，否则 7z 会以为写成功而继续，
                // 最终得到一个大小对不上、直到运行时才炸的目录
                return unchecked((int)0x80004005);
            }
        }

        public void Dispose() => _stream.Dispose();
    }

    /// <summary>
    /// 把归档的全部条目解到目录。
    /// <para>
    /// 为什么不用 <c>7z.exe x</c>：hashcat 的发行包是 7z，而本项目已经内嵌了 7z.dll 且具备完整的
    /// <see cref="IInArchive"/> / <see cref="IArchiveExtractCallback"/> 封装——为了解一个包去要求用户
    /// 装 7-Zip CLI，等于把「下载单个 exe 即可用」这个承诺丢掉。
    /// </para>
    /// <para>
    /// <b>路径穿越必须挡住</b>：这是解一个从网络下载的第三方包，条目名完全由对方决定。
    /// 任何 <c>..</c> 或绝对路径都必须让整次解压失败，而不是「跳过那一条」——
    /// 后者会留下一个看似成功、实则残缺的安装目录。
    /// </para>
    /// </summary>
    internal static partial class ArchiveExtractor
    {
        /// <summary>
        /// 解压到 <paramref name="targetDirectory"/>（会创建）。返回解出的文件数。
        /// 任一环节失败抛异常，由调用方清理目标目录。
        /// </summary>
        public static int ExtractAll(string dllPath, string archivePath, string targetDirectory, Action<int>? onFile = null)
        {
            _ = Directory.CreateDirectory(targetDirectory);

            var library = SevenZipLibrary.GetShared(dllPath);
            Guid format = ArchiveFormatDetector.DetectArchiveFormat(archivePath).Format;

            if (format == Guid.Empty)
            {
                throw new InvalidOperationException($"无法识别的归档格式：{Path.GetFileName(archivePath)}");
            }

            Guid classId = format;
            Guid interfaceId = SevenZipGuids.IID_IInArchive;

            using var source = new FileInStream(archivePath);
            int hr = library.CreateObject(ref classId, ref interfaceId, out IInArchive? archive);

            if (hr < 0 || archive is null)
            {
                Marshal.ThrowExceptionForHR(hr);
                throw new InvalidOperationException("7z 无法创建归档接口。");
            }

            try
            {
                ulong maxCheckStartPosition = 0;
                hr = archive.Open((IInStream)source, ref maxCheckStartPosition, openCallback: null);
                if (hr < 0)
                {
                    Marshal.ThrowExceptionForHR(hr);
                }

                var callback = new ExtractToDirectoryCallback(archive, targetDirectory, onFile);
                try
                {
                    // numItems = 0xFFFFFFFF 是 7-Zip 的「全部条目」约定
                    hr = archive.Extract(indices: null, numItems: uint.MaxValue, testMode: 0, callback);
                    if (hr < 0)
                    {
                        Marshal.ThrowExceptionForHR(hr);
                    }

                    if (callback.Error is { } error)
                    {
                        throw error;
                    }

                    return callback.ExtractedFiles;
                }
                finally
                {
                    callback.Cleanup();
                }
            }
            finally
            {
                try
                {
                    _ = archive.Close();
                }
                catch (Exception)
                {
                    // 关闭失败不影响已解出的内容
                }
            }
        }

        [GeneratedComClass]
        private sealed unsafe partial class ExtractToDirectoryCallback : IArchiveExtractCallback
        {
            private readonly IInArchive _archive;
            private readonly string _root;
            private readonly Action<int>? _onFile;
            private FileOutStream? _current;
            private string? _currentPath;

            public ExtractToDirectoryCallback(IInArchive archive, string root, Action<int>? onFile)
            {
                _archive = archive;
                _root = Path.GetFullPath(root);
                _onFile = onFile;
            }

            /// <summary>解出的文件数</summary>
            public int ExtractedFiles { get; private set; }

            /// <summary>第一个致命错误（路径穿越等）。7z 回调只能返回 HRESULT，原因必须另存</summary>
            public Exception? Error { get; private set; }

            public int SetTotal(ulong total) => 0;

            public int SetCompleted(ulong* completeValue) => 0;

            public int GetStream(uint index, out ISequentialOutStream? outStream, AskMode askExtractMode)
            {
                outStream = null;

                if (askExtractMode != AskMode.Extract)
                {
                    return 0;
                }

                string? relative = ReadString(index, ItemPropId.Path);
                if (string.IsNullOrEmpty(relative))
                {
                    Error = new InvalidDataException($"第 {index} 个条目没有路径属性。");
                    return unchecked((int)0x80004005);
                }

                string? full = SafeCombine(_root, relative);
                if (full is null)
                {
                    Error = new InvalidDataException($"条目路径越出目标目录，已中止：{relative}");
                    return unchecked((int)0x80004005);
                }

                try
                {
                    if (ReadBool(index, ItemPropId.IsFolder))
                    {
                        _ = Directory.CreateDirectory(full);
                        return 0;
                    }

                    string? parent = Path.GetDirectoryName(full);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        _ = Directory.CreateDirectory(parent);
                    }

                    _current = new FileOutStream(full);
                    _currentPath = full;
                    outStream = _current;
                    return 0;
                }
                catch (Exception ex)
                {
                    Error = ex;
                    return unchecked((int)0x80004005);
                }
            }

            public int PrepareOperation(AskMode askExtractMode) => 0;

            public int SetOperationResult(OperationResult resultEOperationResult)
            {
                DisposeCurrent();

                if (resultEOperationResult != OperationResult.OK)
                {
                    Error = new InvalidDataException($"解压失败：{resultEOperationResult}（{_currentPath}）");
                    return unchecked((int)0x80004005);
                }

                if (_currentPath is not null)
                {
                    ExtractedFiles++;
                    _onFile?.Invoke(ExtractedFiles);
                    _currentPath = null;
                }

                return 0;
            }

            public void Cleanup() => DisposeCurrent();

            private void DisposeCurrent()
            {
                _current?.Dispose();
                _current = null;
            }

            private string? ReadString(uint index, ItemPropId property)
            {
                var value = default(PropVariant);
                try
                {
                    return _archive.GetProperty(index, property, ref value) == 0 ? value.Bstr : null;
                }
                catch (Exception)
                {
                    return null;
                }
                finally
                {
                    value.Clear();
                }
            }

            private bool ReadBool(uint index, ItemPropId property)
            {
                var value = default(PropVariant);
                try
                {
                    return _archive.GetProperty(index, property, ref value) == 0 && value.Bool;
                }
                catch (Exception)
                {
                    return false;
                }
                finally
                {
                    value.Clear();
                }
            }
        }

        /// <summary>
        /// 把归档内的相对路径拼到根目录下；越界（<c>..</c>、绝对路径、盘符）返回 <see langword="null"/>。
        /// 判断用<b>解析后的完整路径</b>做前缀比较，而不是检查字符串里有没有 <c>..</c>——
        /// 后者会被 <c>a/../b</c> 这类合法写法误伤，也挡不住符号链接式的绕行。
        /// </summary>
        internal static string? SafeCombine(string root, string relative)
        {
            string normalizedRoot = Path.GetFullPath(root);

            // 绝对路径 / 盘符直接拒绝：Path.Combine 遇到绝对路径会丢掉 root
            if (Path.IsPathRooted(relative))
            {
                return null;
            }

            string combined = Path.GetFullPath(Path.Combine(normalizedRoot, relative));

            char separator = Path.DirectorySeparatorChar;
            string prefix = normalizedRoot.EndsWith(separator) ? normalizedRoot : normalizedRoot + separator;

            return combined.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? combined : null;
        }
    }
}
