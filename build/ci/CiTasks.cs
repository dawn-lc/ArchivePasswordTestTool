// CI 任务的唯一入口。GitHub Actions 里**所有带逻辑的步骤**都调用这里的子命令，YAML 只保留 dotnet 调用本身。
//
// 为什么是 C# 而不是内联 pwsh：
//   ① YAML 里的 shell 脚本没有语法高亮、补全和编译期检查，改错只能等流水线跑到那一步才发现；
//   ② pwsh 的字符串 / 数组 / 引号语义是持续的踩坑来源（数组 + 数组会拼成新数组、正则捕获组要用 $Matches、
//      stdout 重定向默认是 UTF-16LE、Throw 与 exit code 的传播各不相同），而这些都是编译期能消灭的问题；
//   ③ 同一段判断（例如「产物目录必须只有一个文件」）写在 shell 里只能靠人眼 review，写在 C# 里至少能被编译器与 IDE 检查。
//
// 为什么只有一个文件：.NET 10 的文件级应用之间不能共享代码，而「跑子进程 / 断言 / 报错格式化」这三件事每个子命令都要用。
// 复制成五份正是本项目最忌讳的「改一处漏一处」；单文件里共用同一份辅助方法，与 build/BuildTasks.cs 的取舍一致。
//
// 一个文件级应用就是「一个 .cs 文件 + 一个 Main」，所以这里用子命令分派：
//   dotnet run build/ci/CiTasks.cs -- test
//   dotnet run build/ci/CiTasks.cs -- tool-versions dist/tool-versions.txt
//   dotnet run build/ci/CiTasks.cs -- smoke <x.y.z>
//   dotnet run build/ci/CiTasks.cs -- resolve-tag
//   dotnet run build/ci/CiTasks.cs -- publish-release
//
// 注意 `--` 不能省：它后面才是脚本自己的参数，否则会被 `dotnet run` 当成自己的选项。
// resolve-tag / publish-release 的值全部来自环境变量而不是位置参数，因为 GitHub 的输入可能是空字符串，
// 而空字符串作为命令行参数经 shell 传递时会被直接丢掉（本机 pwsh 5.1 实测），得到的是「参数个数不对」这种看不懂的错。
// 本文件不在任何项目的编译范围内（两个项目各自在自己的目录下，build/ 只在仓库根），因此不会被编进产物。

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

return CiTasks.Run(args);

internal static class CiTasks
{
    /// <summary>子进程的兜底超时。CI 卡死比失败更糟：失败有日志，卡死只能等 runner 的 45 分钟上限。</summary>
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromMinutes(10);

    private const string Usage =
        "用法：dotnet run build/ci/CiTasks.cs -- <命令> [参数]\n"
        + "  test                              检查 7-Zip CLI 后运行全部测试\n"
        + "  tool-versions <清单路径>          解析并校验构建工具版本清单\n"
        + "  smoke <注入的版本号>              对两种发布形态做真实解密冒烟测试\n"
        + "  resolve-tag                       解析发布 tag 并写进 GITHUB_ENV\n"
        + "  publish-release                   创建或更新 GitHub Release";

    private static readonly string[] ToolKeys = { "sevenZip", "upx", "resvg" };

    internal static int Run(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                throw new ArgumentException(Usage);
            }

            string command = args[0];
            string[] rest = args[1..];

            switch (command)
            {
                case "test":
                    NoArguments(rest, command);
                    RunTests();
                    return 0;

                case "tool-versions":
                    ReportToolVersions(SingleArgument(rest, command));
                    return 0;

                case "smoke":
                    Smoke(SingleArgument(rest, command));
                    return 0;

                case "resolve-tag":
                    NoArguments(rest, command);
                    ResolveTag();
                    return 0;

                case "publish-release":
                    NoArguments(rest, command);
                    PublishRelease();
                    return 0;

                default:
                    throw new ArgumentException("未知命令：" + command + "\n" + Usage);
            }
        }
        catch (Exception ex)
        {
            Report(ex);
            return 1;
        }
    }

    /// <summary>工作目录就是仓库根（GitHub Actions 与本地手动运行都一样），不做向上搜索。</summary>
    private static string RepoRoot => Directory.GetCurrentDirectory();

    // ---------------------------------------------------------------- test

    /// <summary>
    /// 运行全部测试。测试样本由 TestDataFixture 现场生成（TestData 不入库），唯一的外部依赖是 7-Zip CLI；
    /// RAR 系样本由纯托管写入器合成，不需要 WinRAR——托管 runner 镜像里本来就没有它，而它也是闭源付费软件。
    /// </summary>
    private static void RunTests()
    {
        // 与 TestDataFixture 用同一组探测路径：提前给出「装 7-Zip」这一条可执行的结论，
        // 否则几十个用例会各自抛一次「生成测试样本需要 7z.exe」，真正的原因淹没在噪声里。
        string[] candidates =
        {
            @"C:\Program Files\7-Zip\7z.exe",
            @"C:\Program Files (x86)\7-Zip\7z.exe",
        };

        if (!candidates.Any(File.Exists))
        {
            throw new InvalidOperationException(
                "未找到 7-Zip CLI，测试样本无法生成（已查找：" + string.Join("、", candidates) + "）。");
        }

        int exitCode = ExecStreaming(
            "dotnet",
            "test", @"ArchivePasswordTestTool.Tests\ArchivePasswordTestTool.Tests.csproj",
            "-c", "Release",
            "--no-build",
            "--logger", "trx;LogFileName=test-results.trx");

        Require(exitCode == 0, "dotnet test 失败（exit " + exitCode + "）。");
    }

    // ------------------------------------------------------- tool-versions

    private static void ReportToolVersions(string path)
    {
        Dictionary<string, string> versions = ReadToolVersions(path);

        Console.WriteLine("本次构建使用的外部工具：");
        foreach (string key in ToolKeys)
        {
            Console.WriteLine($"  {Label(key)} = {versions[key]}");
        }
    }

    // --------------------------------------------------------------- smoke

    /// <summary>
    /// 对两种发布形态各做一次真实解密。覆盖矩阵 {单文件, AOT} × {默认路径, 强制内嵌 dll}：
    /// 默认路径覆盖绝大多数用户（装了 7-Zip）；强制内嵌才是回归门禁——runner 上装了 7-Zip，
    /// 默认路径永远走「已安装」分支，内嵌资源在不在产物里根本测不到。
    /// </summary>
    private static void Smoke(string appVersion)
    {
        var products = new (string Form, string Exe)[]
        {
            ("单文件", Path.Combine(RepoRoot, @"ArchivePasswordTestTool\bin\Release\net10.0\win-x64\publish\ArchivePasswordTestTool.exe")),
            ("AOT", Path.Combine(RepoRoot, @"dist\aot\ArchivePasswordTestTool.exe")),
        };

        foreach ((string form, string exe) in products)
        {
            Require(File.Exists(exe), "[" + form + "] 发布产物不存在：" + exe);

            // 两种形态都必须是单文件：语言资源已内嵌进主程序集，AOT 也不能额外留下 ILCompiler 的 pdb。
            string[] files = Directory.GetFiles(Path.GetDirectoryName(exe)!);
            Require(
                files.Length == 1,
                "[" + form + "] 产物目录应为单文件，实际 " + files.Length + " 个：" + string.Join("、", files.Select(Path.GetFileName)));
        }

        AssertUpxPacked(products[1].Exe);

        foreach ((string form, string exe) in products)
        {
            TestProduct(exe, form, forceEmbedded: false, appVersion);
            TestProduct(exe, form, forceEmbedded: true, appVersion);
        }

        Console.WriteLine("两种发布形态全部通过：单文件、内嵌 7z.dll 可用、版本号等于注入值、AOT 已被 UPX 压缩。");
    }

    /// <summary>
    /// 只有 AOT 能 UPX（单文件 host 按烧录偏移读自身，改写布局即失败）。
    /// 直接问 UPX 本身是唯一确定的判据：体积阈值会随 .NET 版本漂移，而未压缩的产物照样能运行，
    /// 只看「跑得通」测不出压缩器根本没跑。
    /// </summary>
    private static void AssertUpxPacked(string aotExe)
    {
        string upx = Path.Combine(RepoRoot, @"tools\upx\upx.exe");
        long size = new FileInfo(aotExe).Length;

        Require(File.Exists(upx), "未找到 " + upx + " —— UPX 未获取到，AOT 产物是未压缩的（" + size + " 字节）。");

        ExecResult result = Exec(upx, "-l", aotExe);
        Require(
            result.ExitCode == 0,
            "AOT 产物未经 UPX 压缩（" + size + " 字节）：UPX 未识别该文件。\n" + Brief(result.Output));
    }

    private static void TestProduct(string exe, string form, bool forceEmbedded, string appVersion)
    {
        string native = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ArchivePasswordTestTool",
            "native");

        // 必须先清缓存：否则命中的是上次解压出来的文件，证明不了「资源在产物里」。
        // 删不掉就没什么可讨论的——后面那条「dll 已落地」的断言会变成假绿，宁可直接失败。
        if (forceEmbedded && Directory.Exists(native))
        {
            try
            {
                Directory.Delete(native, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new InvalidOperationException(
                    "无法清空内嵌 dll 的缓存目录 " + native + "（" + ex.Message + "）。"
                    + "不清缓存就无法证明内嵌资源真的在产物里，因此这一条不能降级为警告。");
            }
        }

        var startInfo = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = RepoRoot,
        };

        // -NoQuery 避免触碰在线服务；判据只用 ASCII 密码，规避控制台编码差异
        startInfo.ArgumentList.Add("-F");
        startInfo.ArgumentList.Add(@"TestData\Secret.7z");
        startInfo.ArgumentList.Add("-D");
        startInfo.ArgumentList.Add(@"TestData\PasswordDictionary.txt");
        startInfo.ArgumentList.Add("-NoQuery");

        startInfo.Environment["APTT_NO_UPGRADE_CHECK"] = "1";
        if (forceEmbedded)
        {
            startInfo.Environment["APTT_FORCE_EMBEDDED_7Z"] = "1";
        }

        ExecResult result = Exec(startInfo, TimeSpan.FromMinutes(3));

        string label = form + " / " + (forceEmbedded ? "内嵌 7z.dll" : "默认路径");

        Require(result.ExitCode == 0, "[" + label + "] 执行失败（exit " + result.ExitCode + "）：\n" + Brief(result.Output));
        Require(
            result.Output.Contains("Correct123!", StringComparison.Ordinal),
            "[" + label + "] 未输出预期密码：\n" + Brief(result.Output));

        // 版本号来自程序集元数据的反射读取（Program.ResolveMetadata）。裁剪或 AOT 若把
        // AssemblyMetadataAttribute 移除，版本会静默回退为 0.0.0 并连带关闭更新检查，
        // 单元测试跑的是未裁剪的 apphost，覆盖不到这一点——只能在这里断言。
        Require(
            result.Output.Contains("v" + appVersion, StringComparison.Ordinal),
            "[" + label + "] 版本号不是注入值 v" + appVersion + "（元数据可能在裁剪/AOT 中丢失）：\n" + Brief(result.Output));

        if (forceEmbedded)
        {
            string dll = Path.Combine(native, "7z.dll");
            Require(File.Exists(dll), "[" + label + "] 内嵌 7z.dll 未落地：" + dll);
        }

        Console.WriteLine("[" + label + "] 通过：解出预期密码，版本 v" + appVersion + "，大小 " + new FileInfo(exe).Length + " 字节。");
    }

    // --------------------------------------------------------- resolve-tag

    /// <summary>
    /// tag 就是版本号的唯一真相源：解析出 x.y.z 与类型后注入构建，源码里不需要改任何东西。
    /// 必须校验为三段纯数字——Upgrade.IsNewerVersion 在段数与线上 tag 不一致时会直接判定为「无更新」，
    /// 属于静默失效，宁可在这里硬失败。
    /// <para>
    /// 三个输入都来自环境变量：<c>GITHUB_EVENT_NAME</c> / <c>GITHUB_REF_NAME</c> 由 Actions 自动提供，
    /// <c>RELEASE_TAG_INPUT</c> 是 workflow_dispatch 的输入（非 dispatch 事件下为空）。
    /// 不用位置参数是因为空字符串经 shell 传递时会被丢掉，最后报出来的是「参数个数不对」这种无关信息。
    /// </para>
    /// </summary>
    private static void ResolveTag()
    {
        string eventName = Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME") ?? string.Empty;
        string dispatchTag = Environment.GetEnvironmentVariable("RELEASE_TAG_INPUT") ?? string.Empty;
        string refName = Environment.GetEnvironmentVariable("GITHUB_REF_NAME") ?? string.Empty;

        bool dispatch = string.Equals(eventName, "workflow_dispatch", StringComparison.OrdinalIgnoreCase);
        string tag = (dispatch ? dispatchTag : refName).Trim();
        Require(tag.Length > 0, "无法确定发布 tag（事件 " + eventName + "）。");

        // 只剥一层 v 前缀：TrimStart('v') 会把 "vv2.0.0" 也吃掉，掩盖错误输入
        string core = tag.StartsWith("v", StringComparison.OrdinalIgnoreCase) ? tag[1..] : tag;

        string[] parts = core.Split('-', 2);
        string version = parts[0];
        string versionType = parts.Length > 1 && parts[1].Trim().Length > 0 ? parts[1].Trim() : "Release";

        Require(
            IsThreePartVersion(version),
            "tag '" + tag + "' 的版本号 '" + version + "' 不是三段 x.y.z，更新检查将无法正确比较新旧版本。");

        string envFile = Environment.GetEnvironmentVariable("GITHUB_ENV") ?? string.Empty;
        string payload = "RELEASE_TAG=" + tag + "\nAPP_VERSION=" + version + "\nAPP_VERSION_TYPE=" + versionType + "\n";

        if (envFile.Length > 0)
        {
            File.AppendAllText(envFile, payload, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }

        Console.WriteLine("发布 tag：" + tag);
        Console.WriteLine("注入版本：" + version + "-" + versionType);
    }

    private static bool IsThreePartVersion(string value)
    {
        string[] parts = value.Split('.');
        return parts.Length == 3 && parts.All(part => part.Length > 0 && part.All(char.IsAsciiDigit));
    }

    // ------------------------------------------------------ publish-release

    /// <summary>
    /// 创建或更新 GitHub Release。tag 取上一保存到 <c>GITHUB_ENV</c> 的 <c>RELEASE_TAG</c>，
    /// 仓库取 Actions 自动设置的 <c>GITHUB_REPOSITORY</c>，认证用步骤上的 <c>GH_TOKEN</c>。
    /// </summary>
    private static void PublishRelease()
    {
        string tag = (Environment.GetEnvironmentVariable("RELEASE_TAG") ?? string.Empty).Trim();
        string repo = (Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") ?? string.Empty).Trim();

        Require(tag.Length > 0, "未设置 RELEASE_TAG（应先运行 resolve-tag）。");
        Require(repo.Length > 0, "未设置 GITHUB_REPOSITORY（应在 GitHub Actions 环境中运行）。");

        // **只发 AOT 这一个 exe**。Upgrade.MainAsset 取「第一个 .exe 资产」，两个 .exe 会让自更新在
        // 两种形态间不确定地切换（用户装的是不压缩版，更新后变成 UPX 版，或反之）。
        // 该文件已由 smoke 验收过（单文件、UPX 已压缩、内嵌 7z.dll 可用、版本号等于注入值），此处只确认路径取对了。
        string exe = Path.Combine(RepoRoot, @"dist\aot\ArchivePasswordTestTool.exe");
        Require(File.Exists(exe), "发布产物不存在：" + exe);
        Console.WriteLine("发布产物：" + exe + "（" + new FileInfo(exe).Length + " 字节）");

        // 工具版本跟随上游 latest，产物内部查不出来，只能由构建现场落盘（WriteToolVersions target）。
        // 写进 Release 说明后，用户与复现者才能知道这份二进制是哪一版 7-Zip / UPX / resvg 产出的。
        Dictionary<string, string> versions = ReadToolVersions(Path.Combine(RepoRoot, @"dist\tool-versions.txt"));

        var notes = new StringBuilder();
        notes.Append("## 构建工具\n\n");
        notes.Append("本次发布产物使用以下版本的上游工具构建（版本跟随上游最新）：\n\n");
        notes.Append("| 工具 | 版本 |\n");
        notes.Append("| ---- | ---- |\n");
        foreach (string key in ToolKeys)
        {
            notes.Append("| ").Append(Label(key)).Append(" | ").Append(versions[key]).Append(" |\n");
        }

        string notesPath = Path.Combine(Path.GetTempPath(), "aptt-release-notes.md");
        File.WriteAllText(notesPath, notes.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        if (Exec("gh", "release", "view", tag, "--repo", repo).ExitCode == 0)
        {
            // 幂等：Release 已存在（重跑工作流）时覆盖上传，不新建
            Console.WriteLine("Release " + tag + " 已存在，覆盖上传产物。");

            ExecResult upload = Exec("gh", "release", "upload", tag, exe, "--repo", repo, "--clobber");
            Require(upload.ExitCode == 0, "上传产物失败（exit " + upload.ExitCode + "）：\n" + Brief(upload.Output));

            // 说明只补不覆盖：先取回已有正文（含 --generate-notes 生成的历史段落），已有「构建工具」一节就不重复追加。
            string existing = Exec("gh", "release", "view", tag, "--repo", repo, "--json", "body", "--jq", ".body").Output;
            if (!existing.Contains("构建工具", StringComparison.Ordinal))
            {
                string combined = string.IsNullOrWhiteSpace(existing)
                    ? notes.ToString()
                    : existing.TrimEnd() + "\n\n" + notes;

                File.WriteAllText(notesPath, combined, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                ExecResult edit = Exec("gh", "release", "edit", tag, "--repo", repo, "--notes-file", notesPath);
                Require(edit.ExitCode == 0, "更新发布说明失败（exit " + edit.ExitCode + "）：\n" + Brief(edit.Output));
            }
        }
        else
        {
            // --notes-file 与 --generate-notes 同时给出时，GitHub 会把自动生成的变更列表追加在这段自定义说明之后。
            ExecResult create = Exec(
                "gh", "release", "create", tag, exe,
                "--repo", repo,
                "--title", tag,
                "--notes-file", notesPath,
                "--generate-notes",
                "--verify-tag");

            Require(create.ExitCode == 0, "发布失败（exit " + create.ExitCode + "）：\n" + Brief(create.Output));
        }

        Console.WriteLine("已发布：https://github.com/" + repo + "/releases/tag/" + tag);
    }

    // ------------------------------------------------------------- 公共辅助

    /// <summary>读取 key=value 形式的工具版本清单，并校验必需项齐全。</summary>
    private static Dictionary<string, string> ReadToolVersions(string path)
    {
        string full = Path.GetFullPath(path);
        Require(File.Exists(full), "未找到工具版本清单：" + full);

        var versions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in File.ReadAllLines(full, Encoding.UTF8))
        {
            string line = raw.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int separator = line.IndexOf('=');
            Require(
                separator > 0 && separator < line.Length - 1,
                "工具版本清单行格式不对：'" + line + "'（应为 key=value，见 csproj 的 WriteToolVersions target）。");

            versions[line[..separator].Trim()] = line[(separator + 1)..].Trim();
        }

        foreach (string key in ToolKeys)
        {
            Require(versions.ContainsKey(key), "工具版本清单缺少 " + key + "：" + full);
        }

        return versions;
    }

    private static string Label(string key) => key.ToLowerInvariant() switch
    {
        "sevenzip" => "7-Zip",
        "upx" => "UPX",
        "resvg" => "resvg",
        _ => key,
    };

    private sealed record ExecResult(int ExitCode, string Output);

    /// <summary>运行子进程并捕获输出（UTF-8），超时则杀进程树。输出合并 stdout 与 stderr，失败时一并报出。</summary>
    private static ExecResult Exec(string fileName, params string[] arguments)
    {
        return Exec(new ProcessStartInfo(fileName), CommandTimeout, arguments);
    }

    private static ExecResult Exec(ProcessStartInfo startInfo, TimeSpan timeout, params string[] arguments)
    {
        startInfo.UseShellExecute = false;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.StandardOutputEncoding ??= Encoding.UTF8;
        startInfo.StandardErrorEncoding ??= Encoding.UTF8;

        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        Process process;
        try
        {
            process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("无法启动进程：" + startInfo.FileName);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            // 最常见的是「没装 gh / 不在 PATH」：默认消息只有「系统找不到指定的文件」，看不出是哪个可执行文件
            throw new InvalidOperationException("无法启动 " + startInfo.FileName + "：" + ex.Message);
        }

        using (process)
        {
            // 两个流必须在 WaitForExit 之前并发读完，否则任意一端写满管道缓冲区就会互相死锁
            Task<string> stdout = process.StandardOutput.ReadToEndAsync();
            Task<string> stderr = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit((int)timeout.TotalMilliseconds))
            {
                TryKill(process);
                throw new InvalidOperationException(
                    Path.GetFileName(startInfo.FileName) + " 超时（" + timeout.TotalMinutes + " 分钟）："
                    + startInfo.FileName + " " + string.Join(" ", startInfo.ArgumentList));
            }

            return new ExecResult(process.ExitCode, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
        }
    }

    /// <summary>不重定向的版本：用于 dotnet test，让输出实时出现在 CI 日志里（重定向就要等结束才显示）。</summary>
    private static int ExecStreaming(string fileName, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo(fileName) { UseShellExecute = false };
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动进程：" + fileName);

        process.WaitForExit();
        return process.ExitCode;
    }

    private static void TryKill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch
        {
            // 进程可能刚好自己退出，杀不掉不算失败原因
        }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static void NoArguments(string[] args, string command)
    {
        Require(args.Length == 0, "命令 " + command + " 不接受参数。\n" + Usage);
    }

    private static string SingleArgument(string[] args, string command)
    {
        Require(args.Length == 1, "命令 " + command + " 需要恰好 1 个参数。\n" + Usage);
        return args[0];
    }

    /// <summary>控制单条失败信息的长度：把几 MB 的产物输出原样塞进日志反而看不清真正的原因。</summary>
    private static string Brief(string output, int maxLength = 8000)
    {
        string trimmed = output.Trim();
        return trimmed.Length <= maxLength
            ? trimmed
            : trimmed[..maxLength] + "\n…（输出已截断，共 " + trimmed.Length + " 字符）";
    }

    private static void Report(Exception ex)
    {
        string message = ex.Message.Replace("\r\n", "\n", StringComparison.Ordinal);
        bool usageError = ex is ArgumentException;

        Console.Error.WriteLine(usageError ? message : "CI 任务失败：" + message);

        // 用法错误是「怎么调」的问题，堆栈只会淹没真正的那一行说明
        if (!usageError)
        {
            Console.Error.WriteLine(ex.StackTrace);
        }

        // GitHub Actions 注释：让失败原因直接显示在 PR / 运行摘要的顶部，不必翻日志
        if (string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("::error::" + message.Replace("\n", "%0A", StringComparison.Ordinal));
        }
    }
}
