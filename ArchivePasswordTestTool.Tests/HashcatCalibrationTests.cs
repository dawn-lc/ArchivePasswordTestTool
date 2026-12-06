using System.Diagnostics;
using System.Text;
using ArchivePasswordTestTool.Hashcat;
using ArchivePasswordTestTool.Tests.Infrastructure;

namespace ArchivePasswordTestTool.Tests;

/// <summary>
/// 用<b>真实 hashcat</b> 标定导出串：导出的 hash 必须能被 hashcat 跑出原密码。
/// <para>
/// 为什么这条测试是整套方案的地基：hash 串字段错一位，hashcat 不会报错，
/// 它会正常跑完全部字典然后说「已耗尽」——用户看到的东西与「密码确实不在字典里」完全无法区分。
/// 所以「字段对不对」不能靠人工比对文档，只能让 hashcat 自己判。
/// </para>
/// <para>
/// CI 里没有 hashcat，因此默认跳过；设 <c>APTT_HASHCAT</c> 指向 <c>hashcat.exe</c> 才会执行。
/// 这不是「可选测试」，而是发布前必须手动跑一次的标定。
/// </para>
/// </summary>
[Collection(TestDataCollection.Name)]
public sealed class HashcatCalibrationTests(TestDataFixture fx, ITestOutputHelper output)
{
    public const string HashcatEnvironmentVariable = "APTT_HASHCAT";

    private static string? HashcatPath => Environment.GetEnvironmentVariable(HashcatEnvironmentVariable);

    /// <summary>7z：导出 → hashcat 跑字典 → 必须命中</summary>
    [Fact]
    public void SevenZipHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = fx.Archive("Secret.7z");
        string dictionaryPath = fx.Dict("DictOK.txt");

        RunCalibration(
            hashcat,
            archivePath,
            SevenZipGuids.CLSID_CFormat7z,
            dictionaryPath,
            expectedPassword: "Correct123!",
            label: "7z");
    }

    /// <summary>RAR5：用合成归档（真密码 + 真 PswCheck）验证 <c>$rar5$</c> 串</summary>
    [Fact]
    public void Rar5HashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibRar5{Guid.NewGuid():N}.rar");

        Rar5ArchiveWriter.Create(archivePath, new Rar5WriterOptions
        {
            EntryName = "probe.bin",
            Plaintext = Encoding.ASCII.GetBytes("hashcat calibration payload for rar5"),
            Password = "Correct123!",
            DataSalt = Enumerable.Range(0x11, 16).Select(v => (byte)v).ToArray(),
            DataIv = Enumerable.Range(0x22, 16).Select(v => (byte)v).ToArray(),
            IncludePswCheck = true,
            KdfCount = 12,
        });

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatRar5,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "rar5");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>RAR4 仅数据加密 + 存储模式（<c>-m 23700</c>）</summary>
    [Fact]
    public void Rar4StoredHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibRar4Stored{Guid.NewGuid():N}.rar");
        byte[] salt = Enumerable.Range(0x31, 8).Select(v => (byte)v).ToArray();

        Rar4ArchiveWriter.CreateStoredEncrypted(
            archivePath,
            "probe.bin",
            Enumerable.Range(0, 96).Select(v => (byte)(v * 3)).ToArray(),
            "Correct123!",
            salt);

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatRar,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "rar4-stored");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>ZIP + ZipCrypto + store（<c>-m 17210</c>）</summary>
    [Fact]
    public void ZipStoredCryptoHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        RunCalibration(
            hashcat,
            fx.Archive("SecretZip.zip"),
            SevenZipGuids.CLSID_CFormatZip,
            fx.Dict("DictOK.txt"),
            expectedPassword: "Correct123!",
            label: "zip-stored");
    }

    /// <summary>ZIP + ZipCrypto + Deflate（<c>-m 17200</c>）</summary>
    [Fact]
    public void ZipDeflateCryptoHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibZipDeflate{Guid.NewGuid():N}.zip");
        byte[] plaintext = Enumerable.Range(0, 2048).Select(v => (byte)('a' + v % 6)).ToArray();

        ZipCryptoArchiveWriter.CreateDeflateCrypto(
            archivePath, "probe.bin", plaintext, Encoding.ASCII.GetBytes("Correct123!"));

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatZip,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "zip-deflate");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>ZIP + WinZip AES-256 / AE-2（<c>-m 13600</c>）</summary>
    [Fact]
    public void ZipAesHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibZipAes{Guid.NewGuid():N}.zip");
        byte[] salt = Enumerable.Range(0x51, 16).Select(v => (byte)v).ToArray();
        byte[] plaintext = Enumerable.Range(0, 2048).Select(v => (byte)('A' + v % 7)).ToArray();

        ZipAesArchiveWriter.CreateDeflateAes(archivePath, "probe.bin", plaintext, "Correct123!", salt);

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatZip,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "zip-aes");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>RAR4 头加密（<c>-hp</c>，<c>-m 12500</c>）</summary>
    [Fact]
    public void Rar4HeaderHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibRar4Header{Guid.NewGuid():N}.rar");

        Rar4ArchiveWriter.CreateHeaderEncrypted(
            archivePath,
            "probe.bin",
            Enumerable.Range(0, 96).Select(v => (byte)(v * 5)).ToArray(),
            "Correct123!",
            saltSeed: 0x5A);

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatRar,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "rar4-header");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>
    /// ZIP + data descriptor（<c>-m 17210</c>）：本地头没有大小与 CRC，
    /// 导出器必须靠中央目录拿到真值。校验字节取 DOS 时间高字节，取错这里就过不了。
    /// </summary>
    [Fact]
    public void ZipDataDescriptorCryptoHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibZipDescriptor{Guid.NewGuid():N}.zip");
        byte[] plaintext = Enumerable.Range(0, 2048).Select(v => (byte)(v * 11 + 5)).ToArray();

        ZipCryptoArchiveWriter.CreateStoredCryptoWithDescriptor(
            archivePath, "probe.bin", plaintext, Encoding.ASCII.GetBytes("Correct123!"));

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatZip,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "zip-descriptor");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>ZIP + ZIP64（<c>-m 17210</c>）：大小真值在 <c>0x0001</c> extra 里</summary>
    [Fact]
    public void Zip64CryptoHashIsCrackedByRealHashcat()
    {
        if (HashcatPath is not { } hashcat || !File.Exists(hashcat))
        {
            return;
        }

        string archivePath = Path.Combine(Path.GetTempPath(), $"ApttCalibZip64{Guid.NewGuid():N}.zip");
        byte[] plaintext = Enumerable.Range(0, 2048).Select(v => (byte)(v * 13 + 7)).ToArray();

        Zip64ArchiveWriter.CreateZip64StoredCrypto(
            archivePath, "probe.bin", plaintext, Encoding.ASCII.GetBytes("Correct123!"));

        try
        {
            RunCalibration(
                hashcat,
                archivePath,
                SevenZipGuids.CLSID_CFormatZip,
                fx.Dict("DictOK.txt"),
                expectedPassword: "Correct123!",
                label: "zip-zip64");
        }
        finally
        {
            File.Delete(archivePath);
        }
    }

    /// <summary>
    /// 把字典中最先命中以外的东西都排除：只放密码本身，让「hashcat 没报错但也没找到」这种
    /// 静默失败变成明确的断言失败。
    /// </summary>
    private void RunCalibration(
        string hashcat,
        string archivePath,
        Guid format,
        string dictionaryPath,
        string expectedPassword,
        string label)
    {
        var (_, signatureOffset) = ArchiveFormatDetector.DetectArchiveFormat(archivePath);

        var info = new ArchiveInfo
        {
            Type = format,
            SignatureOffset = signatureOffset,
            IsEncrypted = true,
        };

        string workDirectory = Path.Combine(Path.GetTempPath(), $"ApttCalib-{label}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDirectory);

        try
        {
            HashcatExport export = HashcatPreparation.TryPrepare(
                [archivePath], info, dictionaryPath, workDirectory, out HashcatInputs? inputs);

            Assert.True(export.IsSupported, export.Detail);
            Assert.NotNull(inputs);

            output.WriteLine($"mode={inputs!.Mode.Number()} hash={File.ReadAllText(inputs.HashFilePath).Trim()}");
            output.WriteLine($"dict={inputs.DictionaryPath} count={inputs.PasswordCount}");

            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = hashcat,
                    WorkingDirectory = Path.GetDirectoryName(hashcat)!,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    RedirectStandardInput = true,
                    UseShellExecute = false,
                },
            };

            var stdout = new StringBuilder();
            var stderr = new StringBuilder();
            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    _ = stdout.AppendLine(e.Data);
                }
            };
            process.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    _ = stderr.AppendLine(e.Data);
                }
            };

            foreach (string argument in new[]
                     {
                         "-m", inputs.Mode.Number().ToString(),
                         "-a", "0",
                         "--potfile-path", Path.Combine(workDirectory, "hashcat.potfile"),
                         "--outfile", Path.Combine(workDirectory, "cracked.txt"),
                         "--outfile-format", "2",
                         "--restore-disable",
                         "--quiet",
                         "--encoding-from", inputs.EncodingFrom ?? "utf-8",
                         "--encoding-to", "utf-8",
                         inputs.HashFilePath,
                         inputs.DictionaryPath,
                     })
            {
                process.StartInfo.ArgumentList.Add(argument);
            }

            process.Start();

            // hashcat 在 Windows 上没有可用控制台句柄时会在初始化阶段卡死（实测：子进程 CPU 不再增长、
            // 十几万个线程睡眠，而用同样的参数在控制台里手跑只花 5 秒）。显式给一个立刻关闭的 stdin
            // 让它拿到 EOF，而不是继承测试宿主的管道。
            process.StandardInput.Close();

            // 必须异步读：stdout 与 stderr 各自 4 KB 缓冲，先 ReadToEnd 其中一边、
            // 另一边写满就会双方互等（这个死锁实际踩过一次——表现为测试“挂住”，
            // 而手动跑同一串 hashcat 只花 5 秒）。
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            if (!process.WaitForExit((int)TimeSpan.FromMinutes(10).TotalMilliseconds))
            {
                process.Kill(entireProcessTree: true);
                Assert.Fail($"hashcat 超过 10 分钟未退出，已终止。stdout={stdout}\nstderr={stderr}");
            }

            process.WaitForExit();

            output.WriteLine($"exit={process.ExitCode}");
            output.WriteLine($"stdout={stdout}");
            output.WriteLine($"stderr={stderr}");

            // 0 = 已穷尽且找到；1 = 已穷尽未找到。其余都是错误，不能当成「没找到」。
            Assert.True(
                process.ExitCode is 0 or 1,
                $"hashcat 以 {process.ExitCode} 退出，这不是「跑完了」的退出码。stderr={stderr}");

            string crackedPath = Path.Combine(workDirectory, "cracked.txt");
            string cracked = File.Exists(crackedPath) ? File.ReadAllText(crackedPath) : string.Empty;

            Assert.Equal(0, process.ExitCode);
            Assert.Contains(expectedPassword, cracked, StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                Directory.Delete(workDirectory, recursive: true);
            }
            catch (Exception)
            {
                // 清理失败不影响结论
            }
        }
    }
}
