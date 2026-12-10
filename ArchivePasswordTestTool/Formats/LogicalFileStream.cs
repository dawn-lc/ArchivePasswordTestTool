namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 把多个分卷文件拼成<b>一条逻辑流</b>的只读视图：按逻辑流顺序读取，不按物理卷分别算。
    /// <para>
    /// 为什么必须拼：分卷把一个归档的头部与数据流切在卷边界上，
    /// 单独读第一卷会让样本被截断、头不完整，算出的 id 与完整归档不同，
    /// 7z / ZIP 的起始头声明的总长也只在拼起来的流上才有意义。
    /// 「同一份归档无论怎么切卷都得到同一个结果」是这条流的基本性质。
    /// </para>
    /// <para>
    /// 只实现随机读（<c>Seek</c> + <c>Read</c>），不做写、不做异步。
    /// 放在 <c>Formats/</c> 而不是 <c>Proof/</c>：归档打开、hash 导出、材料提取三处都要用它，
    /// 它不属于在线共享这一个业务。
    /// </para>
    /// </summary>
    internal sealed class LogicalFileStream : Stream
    {
        private readonly FileStream[] _parts;
        private readonly long[] _starts;
        private readonly long _length;
        private long _position;
        private bool _disposed;

        public LogicalFileStream(IReadOnlyList<string> paths)
        {
            if (paths.Count == 0)
            {
                throw new ArgumentException("至少需要一个分卷路径", nameof(paths));
            }

            _parts = new FileStream[paths.Count];
            _starts = new long[paths.Count];

            long offset = 0;
            for (int i = 0; i < paths.Count; i++)
            {
                _starts[i] = offset;
                _parts[i] = new FileStream(
                    paths[i], FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096);
                offset += _parts[i].Length;
            }

            _length = offset;
        }

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => _length;

        public override long Position
        {
            get => _position;
            set => _position = Math.Clamp(value, 0, _length);
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            int total = 0;

            while (total < buffer.Length && _position < _length)
            {
                int part = FindPart(_position);
                if (part < 0)
                {
                    break;
                }

                long within = _position - _starts[part];
                long available = _parts[part].Length - within;
                if (available <= 0)
                {
                    _position = _starts[part] + _parts[part].Length;
                    continue;
                }

                int chunk = (int)Math.Min(available, buffer.Length - total);
                _parts[part].Position = within;

                int read = _parts[part].Read(buffer.Slice(total, chunk));
                if (read <= 0)
                {
                    break;
                }

                _position += read;
                total += read;
            }

            return total;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long target = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin), origin, "未知的 SeekOrigin"),
            };

            _position = Math.Clamp(target, 0, _length);
            return _position;
        }

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (!_disposed && disposing)
            {
                foreach (FileStream part in _parts)
                {
                    part.Dispose();
                }
            }

            _disposed = true;
            base.Dispose(disposing);
        }

        /// <summary>找到包含 <paramref name="position"/> 的分卷下标；空分卷会被跳过</summary>
        private int FindPart(long position)
        {
            for (int i = _parts.Length - 1; i >= 0; i--)
            {
                if (position >= _starts[i] && position < _starts[i] + _parts[i].Length)
                {
                    return i;
                }
            }

            // 位置正好落在空分卷边界上时退回线性查找
            for (int i = 0; i < _parts.Length; i++)
            {
                if (position < _starts[i] + _parts[i].Length)
                {
                    return i;
                }
            }

            return -1;
        }
    }
}
