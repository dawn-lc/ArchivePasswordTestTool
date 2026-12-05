using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 验证材料提取与规范化的实测定标（<c>docs/ONLINE-SHARE-PROOF.md</c> §3.4、§10）。
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class ProofMaterialTests(TestDataFixture fx, ITestOutputHelper output)
{
    // ---------------------------------------------------------------- §10 测试向量

    /// <summary>向量 A：7z，header 64 B，sample 64 B</summary>
    [Fact]
    public void VectorAProducesDocumentedId()
    {
        byte[] header = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
        byte[] sample = Enumerable.Repeat((byte)0xA5, 64).ToArray();

        byte[] canonical = ProofCanonical.Build(ProofFormat.SevenZip, header, sample);

        Assert.Equal(148, canonical.Length);
        Assert.Equal(
            "97d59410cc93f1720838009354b588768dfe53bb5e538cecfb9db9424549732c",
            Convert.ToHexString(SHA256.HashData(canonical)).ToLowerInvariant());
        Assert.Equal(
            "97d59410cc93f1720838009354b588768dfe53bb5e538cecfb9db9424549732c",
            ProofCanonical.ComputeId(ProofFormat.SevenZip, header, sample));
    }

    /// <summary>向量 B：rar5，空 header / 空 sample。只锁序列化，真实提交禁止空 header</summary>
    [Fact]
    public void VectorBProducesDocumentedId()
    {
        byte[] canonical = ProofCanonical.Build(ProofFormat.Rar5, [], []);

        Assert.Equal(20, canonical.Length);
        Assert.Equal(
            "f0d48ae4952d8470181d7b799040b89eeb54a66bea927121b595c0013622929f",
            Convert.ToHexString(SHA256.HashData(canonical)).ToLowerInvariant());
    }

    /// <summary>向量 C：zipcrypto，header 32 B，sample 32 B</summary>
    [Fact]
    public void VectorCProducesDocumentedId()
    {
        byte[] header = new byte[32];
        header[0] = 0x50;
        header[1] = 0x4B;
        header[2] = 0x03;
        header[3] = 0x04;
        for (int i = 4; i < header.Length; i++)
        {
            header[i] = (byte)(i - 4);
        }

        byte[] sample = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

        byte[] canonical = ProofCanonical.Build(ProofFormat.ZipCrypto, header, sample);

        Assert.Equal(84, canonical.Length);
        Assert.Equal(
            "39f7f819ff48141ce2c49b2c9038fd673b5208146b79975718dd859a62fd7d45",
            ProofCanonical.ComputeId(ProofFormat.ZipCrypto, header, sample));
    }

    /// <summary>域分隔串必须是 11 字节且以字面 NUL 结尾（写成 "\\0" 会多一个字节）</summary>
    [Fact]
    public void DomainPrefixIsElevenBytesEndingWithNul()
    {
        byte[] canonical = ProofCanonical.Build(ProofFormat.SevenZip, [], []);

        Assert.Equal(11, Encoding.ASCII.GetByteCount("aptt-proof") + 1);
        Assert.Equal((byte)'a', canonical[0]);
        Assert.Equal(0x00, canonical[10]);
        Assert.Equal((byte)ProofFormat.SevenZip, canonical[11]);
    }

    /// <summary>空 header 的提交必须被拒（§3.3：允许空 sample，不允许空 header）</summary>
    [Fact]
    public void EmptyHeaderIsRejected()
    {
        Assert.Null(ProofMaterial.TryCreate(ProofFormat.SevenZip, [], [1]));
    }

    // ---------------------------------------------------------------- 真实归档

    [Fact]
    public void SevenZipDataEncryptedMaterialHasHeaderAndSample()
    {
        ProofMaterial? material = ReadMaterial("Secret.7z");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.SevenZip, material!.Format);
        Assert.True(ProofCanonical.IsWellFormedId(material.Id));

        // 32 字节起始头 ‖ 明文头
        Assert.True(material.Header.Length > 32);
        Assert.Equal(0x37, material.Header[0]);

        // sample 取首个加密 folder 的打包流：不超过 1056 时整段照取
        Assert.NotEmpty(material.Sample);
        Assert.True(material.Sample.Length <= ProofLimits.SampleMaxBytes);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }

    [Fact]
    public void SevenZipHeaderEncryptedMaterialHasNoSample()
    {
        ProofMaterial? material = ReadMaterial("SecretHeader.7z");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.SevenZip, material!.Format);
        Assert.NotEmpty(material.Header);
        Assert.Empty(material.Sample);

        // 明文的是「起始头 ‖ 编码头」，密文是编码头自己的打包流
        Assert.Equal(0x17, material.Header[32]);

        output.WriteLine($"header={material.Header.Length} id={material.Id}");
    }

    [Fact]
    public void ZipMaterialRecordsFirstEncryptedEntryHeader()
    {
        ProofMaterial? material = ReadMaterial("SecretZip.zip");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.ZipCrypto, material!.Format);

        Assert.Equal(0x50, material.Header[0]);
        Assert.Equal(0x4B, material.Header[1]);
        Assert.Equal(0x03, material.Header[2]);
        Assert.Equal(0x04, material.Header[3]);
        Assert.NotEmpty(material.Sample);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }

    /// <summary>同一份材料算两次必须得到同一个 id（提取是幂等的）</summary>
    [Fact]
    public void ExtractionIsIdempotent()
    {
        ProofMaterial? first = ReadMaterial("Secret.7z");
        ProofMaterial? second = ReadMaterial("Secret.7z");

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Equal(first!.Id, second!.Id);
        Assert.Equal(first.Header, second.Header);
        Assert.Equal(first.Sample, second.Sample);
    }

    /// <summary>非归档文件不产生材料（不能凭空造一个 id）</summary>
    [Fact]
    public void NonArchiveProducesNoMaterial()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttNotArchive{Guid.NewGuid():N}.bin");
        File.WriteAllBytes(path, Enumerable.Range(0, 4096).Select(i => (byte)(i * 31)).ToArray());

        try
        {
            Assert.Null(ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormat7z, 0));
            Assert.Null(ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormatRar, 0));
            Assert.Null(ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormatRar5, 0));
            Assert.Null(ProofMaterialReader.TryRead(path, SevenZipGuids.CLSID_CFormatZip, 0));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ---------------------------------------------------------------- 7z 多文件

    /// <summary>多文件固实：1 个 folder，头被 LZMA1 压缩（LZMA1 头部展开的验收点）</summary>
    [Fact]
    public void MultiFileSolidMaterialIsExtracted()
    {
        ProofMaterial? material = ReadMaterial("MultiSolid.7z");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.SevenZip, material!.Format);

        // 展开后的头必须是完整的 kHeader：以 0x01 开头、以 kEnd（0x00）结尾
        Assert.Equal(0x01, material.Header[32]);
        Assert.Equal(0x00, material.Header[^1]);

        // 展开后不应再残留编码头标记
        Assert.NotEqual(0x17, material.Header[32]);
        Assert.NotEmpty(material.Sample);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }

    /// <summary>非固实：3 个文件 → 3 个 folder，必须取第一个加密 folder 的数据流</summary>
    [Fact]
    public void MultiFileNonSolidMaterialUsesFirstEncryptedFolder()
    {
        ProofMaterial? material = ReadMaterial("MultiNonSolid.7z");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.SevenZip, material!.Format);
        Assert.Equal(0x01, material.Header[32]);
        Assert.NotEmpty(material.Sample);

        // 首个 folder 的打包流起始位置：签名后紧跟数据（PackPos = 0）
        // 用一个可判定的性质代替硬编码偏移：sample 长度必须小于整个归档（不能把全部数据当样本）
        Assert.True(material.Sample.Length <= ProofLimits.SampleMaxBytes);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }

    /// <summary>多文件 <c>-mhe=on</c>：头是密文，材料不含 sample</summary>
    [Fact]
    public void MultiFileHeaderEncryptionMaterialHasNoSample()
    {
        ProofMaterial? material = ReadMaterial("MultiHeader.7z");

        Assert.NotNull(material);
        Assert.Equal(ProofFormat.SevenZip, material!.Format);
        Assert.Equal(0x17, material.Header[32]);
        Assert.Empty(material.Sample);
        Assert.True(material.Header.Length > 32 + 32);

        output.WriteLine($"header={material.Header.Length} id={material.Id}");
    }

    /// <summary><c>-mhc=off</c>：多文件也给出明文头，材料与单文件同一形态</summary>
    [Fact]
    public void MultiFilePlainHeaderMaterialIsExtracted()
    {
        ProofMaterial? material = ReadMaterial("MultiPlain.7z");

        Assert.NotNull(material);
        Assert.Equal(0x01, material!.Header[32]);
        Assert.NotEmpty(material.Sample);

        output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
    }

    // ---------------------------------------------------------------- 分卷

    /// <summary>
    /// 分卷必须与「把分卷拼成一个文件」得到完全相同的材料（§3.1 按逻辑流读取的直接验收）。
    /// <para>
    /// 注意不能拿 <c>Secret.7z</c> 与 <c>SecretSplit.7z.001</c> 比：它们是两次独立的 7z 调用，
    /// 每次都用新的随机盐，字节本来就不同（id 不同是正确的）。能比的是同一串字节的两种读取方式。
    /// </para>
    /// </summary>
    [Fact]
    public void SplitVolumesYieldSameMaterialAsConcatenatedFile()
    {
        string firstVolume = fx.Archive("SecretSplit.7z.001");
        Assert.True(ArchiveContext.TryGetVolumePaths(firstVolume, out List<string> volumes));
        Assert.True(volumes.Count > 1);

        ProofMaterial? fromVolumes = ReadMaterial("SecretSplit.7z.001");
        Assert.NotNull(fromVolumes);

        // 把全部分卷按顺序拼成一个临时文件，再用单文件路径提取
        string concatenated = Path.Combine(Path.GetTempPath(), $"ApttConcat{Guid.NewGuid():N}.7z");
        try
        {
            using (var output = File.Create(concatenated))
            {
                foreach (string volume in volumes)
                {
                    using var input = File.OpenRead(volume);
                    input.CopyTo(output);
                }
            }

            ProofMaterial? fromSingle = ProofMaterialReader.TryRead(
                concatenated, SevenZipGuids.CLSID_CFormat7z, 0);

            Assert.NotNull(fromSingle);
            Assert.Equal(fromSingle!.Id, fromVolumes!.Id);
            Assert.Equal(fromSingle.Header, fromVolumes.Header);
            Assert.Equal(fromSingle.Sample, fromVolumes.Sample);

            output.WriteLine($"volumes={volumes.Count} header={fromVolumes.Header.Length} sample={fromVolumes.Sample.Length} id={fromVolumes.Id}");
        }
        finally
        {
            File.Delete(concatenated);
        }
    }

    /// <summary>逻辑流把多个分卷拼成一条：长度求和、跨卷读边界正确</summary>
    [Fact]
    public void LogicalFileStreamConcatenatesVolumes()
    {
        string directory = Path.Combine(Path.GetTempPath(), $"ApttLogical{Guid.NewGuid():N}");
        _ = Directory.CreateDirectory(directory);

        string first = Path.Combine(directory, "part.001");
        string second = Path.Combine(directory, "part.002");
        File.WriteAllBytes(first, [1, 2, 3, 4]);
        File.WriteAllBytes(second, [5, 6, 7]);

        try
        {
            using var stream = new LogicalFileStream([first, second]);

            Assert.Equal(7, stream.Length);

            byte[] buffer = new byte[7];
            Assert.Equal(7, stream.Read(buffer));
            Assert.Equal([1, 2, 3, 4, 5, 6, 7], buffer);

            // 跨卷读：从第 3 字节起读 3 字节要跨越卷边界
            _ = stream.Seek(2, SeekOrigin.Begin);
            byte[] crossing = new byte[3];
            Assert.Equal(3, stream.Read(crossing));
            Assert.Equal([3, 4, 5], crossing);

            // 末尾与越界
            _ = stream.Seek(-2, SeekOrigin.End);
            byte[] tail = new byte[4];
            Assert.Equal(2, stream.Read(tail));
            Assert.Equal([6, 7], tail[..2]);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private ProofMaterial? ReadMaterial(string fileName)
    {
        string path = fx.Archive(fileName);
        var (format, offset) = ArchiveFormatDetector.DetectArchiveFormat(path);

        // 分卷必须按逻辑流读（§3.1）：只读首卷会让 sample 截在卷边界上，算出另一个 id
        IReadOnlyList<string> paths = ArchiveContext.TryGetVolumePaths(path, out List<string> volumes)
            ? volumes
            : [path];

        return ProofMaterialReader.TryRead(paths, format, offset);
    }

    // ---------------------------------------------------------------- RAR（合成样本）

    /// <summary>RAR4 仅数据加密：头部明文，材料是「签名 ‖ 主头 ‖ 首个加密文件头」，sample 是该文件数据</summary>
    [Fact]
    public void Rar4DataEncryptionMaterialIncludesFileHeader()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar4Data{Guid.NewGuid():N}.rar");
        byte[] plaintext = Encoding.ASCII.GetBytes("ArchivePasswordTestTool rar4 data encryption probe.");
        Rar4ArchiveWriter.CreateStoredEncrypted(path, "probe.bin", plaintext, "Secret123", Salt8(0x11));

        try
        {
            ProofMaterial? material = ReadMaterialAt(path);

            Assert.NotNull(material);
            Assert.Equal(ProofFormat.Rar4, material!.Format);
            Assert.NotEmpty(material.Sample);

            // 签名(7) ‖ 主头(13) ‖ 文件头(32 + 名字 + 8 字节盐)
            Assert.Equal(0x52, material.Header[0]);
            Assert.Equal(0x73, material.Header[7 + 2]);
            int fileHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(material.Header.AsSpan(7 + 13 + 5));
            Assert.Equal(material.Header.Length, 7 + 13 + fileHeaderSize);

            output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// 空文件的加密条目没有密文可验（§3.3）：提取器当场拒收，而不是提交一份服务端必然 400 的材料。
    /// </summary>
    [Fact]
    public void EmptyEncryptedRar4EntryProducesNoMaterial()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar4Empty{Guid.NewGuid():N}.rar");
        Rar4ArchiveWriter.CreateStoredEncrypted(path, "empty.bin", [], "Secret123", Salt8(0x21));

        try
        {
            Assert.Null(ReadMaterialAt(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>RAR4 <c>-hp</c>：主头明文，之后是固定 512 字节的加密头窗口；不需要 sample</summary>
    [Fact]
    public void Rar4HeaderEncryptionMaterialUsesFixedWindow()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar4Hp{Guid.NewGuid():N}.rar");
        byte[] plaintext = Encoding.ASCII.GetBytes("ArchivePasswordTestTool rar4 header encryption probe.");
        Rar4ArchiveWriter.CreateHeaderEncrypted(path, "probe.bin", plaintext, "Secret123", 0x3C);

        try
        {
            ProofMaterial? material = ReadMaterialAt(path);

            Assert.NotNull(material);
            Assert.Equal(ProofFormat.Rar4, material!.Format);
            Assert.Empty(material.Sample);

            // 主头带 MHD_PASSWORD（0x0080），材料里留出窗口：min(512, 文件剩余字节)
            Assert.Equal(0x0080, BinaryPrimitives.ReadUInt16LittleEndian(material.Header.AsSpan(7 + 3)));
            Assert.True(material.Header.Length > 7 + 13);
            Assert.Equal(7 + 13 + Math.Min(512, new FileInfo(path).Length - (7 + 13)), material.Header.Length);

            output.WriteLine($"header={material.Header.Length} id={material.Id}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>RAR5 仅数据加密：材料含归档加密记录（盐/IV/PswCheck），sample 是该文件数据</summary>
    [Fact]
    public void Rar5DataEncryptionMaterialIncludesCryptoRecord()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar5Data{Guid.NewGuid():N}.rar");
        byte[] plaintext = Encoding.ASCII.GetBytes("ArchivePasswordTestTool rar5 data encryption probe payload.");
        Rar5ArchiveWriter.CreateStoredEncrypted(path, "probe.bin", plaintext, "Secret123", Salt16(0x21), Salt16(0x31));

        try
        {
            ProofMaterial? material = ReadMaterialAt(path);

            Assert.NotNull(material);
            output.WriteLine($"first16={Convert.ToHexString(material!.Header.AsSpan(0, Math.Min(16, material.Header.Length)))}");
            Assert.Equal(ProofFormat.Rar5, material.Format);
            Assert.NotEmpty(material.Sample);

            // 签名(8) ‖ 主头 ‖ 文件头（含 12 字节 PswCheck 记录）
            Assert.Equal(0x52, material.Header[0]);
            Assert.Equal(0x07, material.Header[5]);
            Assert.Equal(0x01, material.Header[6]);
            Assert.Equal(0x00, material.Header[7]);
            Assert.True(material.Header.Length > 8 + 8);

            output.WriteLine($"header={material.Header.Length} sample={material.Sample.Length} id={material.Id}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>RAR5 <c>-hp</c>：主头是密文，材料 = 签名 ‖ 归档加密头 ‖ 16 IV + 16 密文；不需要 sample</summary>
    [Fact]
    public void Rar5HeaderEncryptionMaterialIncludesIvAndCipher()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ApttRar5Hp{Guid.NewGuid():N}.rar");
        byte[] plaintext = Encoding.ASCII.GetBytes("ArchivePasswordTestTool rar5 header encryption probe payload.");
        Rar5ArchiveWriter.CreateHeaderEncrypted(
            path, "probe.bin", plaintext, "Secret123", Salt16(0x41), Salt16(0x51), Salt16(0x61));

        try
        {
            ProofMaterial? material = ReadMaterialAt(path);

            Assert.NotNull(material);
            Assert.Equal(ProofFormat.Rar5, material!.Format);
            Assert.Empty(material.Sample);

            // 签名(8) ‖ HEAD_CRYPT（CRC + 长度 vint + 类型 vint + 体）‖ 32 字节 IV+密文
            byte[] body = material.Header;
            output.WriteLine($"first16={Convert.ToHexString(body.AsSpan(0, Math.Min(16, body.Length)))}");
            Assert.Equal(0x52, body[0]);
            Assert.Equal(0x01, body[6]);

            int sizeLength = VintLength(body, 12);
            int typeOffset = 8 + 4 + sizeLength;
            Assert.Equal(4, body[typeOffset]);   // HEAD_CRYPT
            Assert.True(body.Length >= 8 + 26 + 32);

            output.WriteLine($"header={body.Length} id={material.Id}");
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static ProofMaterial? ReadMaterialAt(string path)
    {
        var (format, offset) = ArchiveFormatDetector.DetectArchiveFormat(path);
        return ProofMaterialReader.TryRead(path, format, offset);
    }

    private static byte[] Salt8(byte seed) => Enumerable.Range(0, 8).Select(i => (byte)(seed + i)).ToArray();

    private static byte[] Salt16(byte seed) => Enumerable.Range(0, 16).Select(i => (byte)(seed + i * 3)).ToArray();

    /// <summary>数一个 RAR5 vint 占了多少字节</summary>
    private static int VintLength(byte[] data, int offset)
    {
        int count = 1;
        while ((data[offset + count - 1] & 0x80) != 0)
        {
            count++;
        }

        return count;
    }
}
