namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// MultiVolumeInStream 的读取边界：分卷拼流必须像单个文件一样在末尾返回 0，
/// 不能因为「位置正好等于总长度」而原地打转。
/// </summary>
public sealed class MultiVolumeStreamTests : IDisposable
{
    private static readonly byte[] First = [1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] Second = [11, 12, 13, 14, 15, 16, 17, 18];

    private readonly string _dir;

    public MultiVolumeStreamTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"ApttMvs{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch
        {
            // 清理失败不影响结论
        }
    }

    private MultiVolumeInStream Open()
    {
        string first = Path.Combine(_dir, "packed.7z.001");
        string second = Path.Combine(_dir, "packed.7z.002");
        File.WriteAllBytes(first, First);
        File.WriteAllBytes(second, Second);

        return new MultiVolumeInStream([first, second]);
    }

    /// <summary>把文件和体积都准备好后再对同一位置读取，返回实际读到的字节数</summary>
    private static uint ReadAt(MultiVolumeInStream stream, long position, int size)
    {
        unsafe
        {
            Assert.Equal(0, stream.Seek(position, 0, null));

            byte* buffer = stackalloc byte[size];
            uint processed = 0;
            Assert.Equal(0, stream.Read(buffer, (uint)size, &processed));
            return processed;
        }
    }

    [Fact]
    public async Task ReadingExactlyAtTheEndReturnsZeroImmediately()
    {
        using MultiVolumeInStream stream = Open();

        // 死循环的触发条件是「位置 == 总长度」：那时 FindVolume 仍返回最后一卷，
        // 它的可用字节为 0，只把位置设回总长度，循环就再也不推进
        Task<uint> read = Task.Run(() => ReadAt(stream, First.Length + Second.Length, 16));
        Task finished = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(5)));

        Assert.Same(read, finished);
        Assert.Equal(0u, await read);
    }

    [Fact]
    public async Task ReadingPastTheEndReturnsOnlyWhatIsLeft()
    {
        using MultiVolumeInStream stream = Open();

        // 从第二卷中间开始要 16 字节，只剩 4 字节
        Task<uint> read = Task.Run(() => ReadAt(stream, First.Length + 4, 16));
        Task finished = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(5)));

        Assert.Same(read, finished);
        Assert.Equal(4u, await read);
    }

    [Fact]
    public void ReadingAcrossTheBoundaryConcatenatesVolumes()
    {
        using MultiVolumeInStream stream = Open();

        unsafe
        {
            byte* buffer = stackalloc byte[First.Length + Second.Length];
            uint processed = 0;
            Assert.Equal(0, stream.Read(buffer, (uint)(First.Length + Second.Length), &processed));

            Assert.Equal(First.Length + Second.Length, (int)processed);

            byte[] expected = [.. First, .. Second];
            Assert.Equal(expected, new Span<byte>(buffer, First.Length + Second.Length).ToArray());
        }
    }

    [Fact]
    public void SeekingBeyondTheEndClampsToTheTotalLength()
    {
        using MultiVolumeInStream stream = Open();

        unsafe
        {
            ulong position = 0;
            Assert.Equal(0, stream.Seek(10_000, 0, &position));
            Assert.Equal((ulong)(First.Length + Second.Length), position);
        }

        Assert.Equal(0u, ReadAt(stream, First.Length + Second.Length, 8));
    }
}
