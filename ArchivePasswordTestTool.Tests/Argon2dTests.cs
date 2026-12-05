using System.Buffers.Binary;
using System.Runtime.InteropServices;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// BLAKE2b 与 Argon2d 的正确性验证：先把底座钉在 RFC 的真值向量上，再看上层的 PoW。
/// <para>
/// 这里刻意先测 BLAKE2b 再测 Argon2d：Argon2d 的向量其实同时覆盖了两层，但如果 Argon2d 失败，光看标签差一位是分不清「压缩函数错」还是「索引规则错」的。
/// </para>
/// </summary>
public sealed class Argon2dTests(ITestOutputHelper output)
{
    [Fact]
    public void Blake2bMatchesRfc7693Vectors()
    {
        // RFC 7693 附录 A
        Assert.Equal(
            "BA80A53F981C4D0D6A2797B69F12F6E94C212F14685AC4B74B12BB6FDBFFA2D17D87C5392AAB792DC252D5DE4533CC9518D38AA8DBF1925AB92386EDD4009923",
            Hash("abc"));

        Assert.Equal(
            "786A02F742015903C6C6FD852552D272912F4740E15847618A86E217F71F5419D25E1031AFEE585313896444934EB04B903A685B1448B755D56F701AFE9BE2CE",
            Hash(""));

        // 摘要长度必须真的改变参数块，而不是截断 64 字节输出
        Assert.Equal(32, Convert.FromHexString(HashShort("abc")).Length);
    }

    [Fact]
    public void Blake2bDigestLengthActuallyChangesTheParameterBlock()
    {
        // 若实现只是在 64 字节输出上截断，32 字节版会等于 64 字节版的前缀；BLAKE2 的规格不是这样
        string full = Hash("abc");
        Assert.NotEqual(full[..64], HashShort("abc"));
    }

    /// <summary>
    /// RFC 9106 §5.1 的 Argon2d 向量：m = 32 KiB、t = 3、p = 4、tag 32 字节。这一条通过，说明 <c>H₀</c>、<c>H'</c>、索引规则、压缩函数、遍间 XOR 全部与参考实现一致。
    /// </summary>
    [Fact]
    public unsafe void Argon2dMatchesRfc9106TestVector()
    {
        byte[] password = Repeat(0x01, 32);
        byte[] salt = Repeat(0x02, 16);
        byte[] secret = Repeat(0x03, 8);
        byte[] associatedData = Repeat(0x04, 12);

        const int blockCount = 32;
        const uint laneCount = 4;

        byte[] initialHash = Argon2d.ComputeInitialHash(password, salt, secret, associatedData, laneCount, tagLength: 32, memoryKiB: blockCount, passes: 3);

        ulong* memory = (ulong*)NativeMemory.Alloc((nuint)(blockCount * Argon2d.BlockBytes));
        try
        {
            Argon2d.Fill(memory, initialHash, laneCount, blockCount, passes: 3);
            byte[] tag = Argon2d.Finalize(memory, laneCount, blockCount, tagLength: 32);

            output.WriteLine($"tag={Convert.ToHexStringLower(tag)}");
            Assert.Equal("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb", Convert.ToHexStringLower(tag));
        }
        finally
        {
            NativeMemory.Free(memory);
        }
    }

    /// <summary>
    /// 填充过程本身也要能复现：同一输入两次填出来的内存必须逐字节相同，否则 Merkle 根不可重现。
    /// </summary>
    [Fact]
    public unsafe void FillIsDeterministic()
    {
        byte[] initialHash = Argon2d.ComputeInitialHash(Repeat(0x11, 8), Repeat(0x22, 16), [], [], 1, 32, 4096, 2);

        const int blockCount = 4096;
        ulong* first = (ulong*)NativeMemory.Alloc((nuint)(blockCount * Argon2d.BlockBytes));
        ulong* second = (ulong*)NativeMemory.Alloc((nuint)(blockCount * Argon2d.BlockBytes));
        try
        {
            Argon2d.Fill(first, initialHash, 1, blockCount, 2);
            Argon2d.Fill(second, initialHash, 1, blockCount, 2);

            Assert.True(new ReadOnlySpan<ulong>(first, blockCount * Argon2d.QwordsPerBlock)
                .SequenceEqual(new ReadOnlySpan<ulong>(second, blockCount * Argon2d.QwordsPerBlock)));
        }
        finally
        {
            NativeMemory.Free(first);
            NativeMemory.Free(second);
        }
    }

    /// <summary>
    /// 参考下标必须严格小于自身下标——这是 Argon2 填充的方向性，PoW 的验证方会依赖它。
    /// </summary>
    [Fact]
    public void ReferenceIndexAlwaysLooksBackwards()
    {
        const uint segmentLength = 256;
        const uint laneLength = segmentLength * Argon2d.SyncPoints;

        for (uint index = 2; index < laneLength; index++)
        {
            uint slice = index / segmentLength;
            uint indexInSegment = index % segmentLength;

            for (uint pseudo = 0; pseudo < 64; pseudo++)
            {
                uint reference = Argon2d.ReferenceIndex(0, slice, indexInSegment, sameLane: true, pseudo * 0x9E3779B1, segmentLength, laneLength);
                Assert.True(reference < index, $"index={index} ref={reference}");
            }
        }
    }

    private static byte[] Repeat(byte value, int count)
    {
        byte[] result = new byte[count];
        result.AsSpan().Fill(value);
        return result;
    }

    private static unsafe string Hash(string text)
    {
        byte[] data = System.Text.Encoding.UTF8.GetBytes(text);
        byte[] digest = new byte[64];
        Blake2b.Hash(data, digest);
        return Convert.ToHexString(digest);
    }

    private static unsafe string HashShort(string text)
    {
        byte[] data = System.Text.Encoding.UTF8.GetBytes(text);
        byte[] digest = new byte[32];
        Blake2b.Hash(data, digest);
        return Convert.ToHexString(digest);
    }
}
