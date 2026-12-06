# 后端真值表：每种格式走哪条路径

本文件回答一个具体问题：**拿到一个加密压缩包，程序会用哪个后端？**

三条后端并行存在，但它们的启用条件差别很大，而且**不是所有格式都能用上全部三条**。这张表是从代码里逐条核实出来的（2026-12，清理无收益快筛之后），不是设计意图。

## 决策顺序

控制的入口在 `Services/Runner.cs`，顺序固定：

```text
① TryRunHashcat        → 需要「可导出」+「有硬件显卡」+ 用户同意；命中仍由 ③ 复核
      ↓ 未启用或用户拒绝
② PasswordProbeFactory → 自建快筛，只有 3 个探测器；命中必须由 ③ 复核
      ↓ 不适用
③ 7z.dll 完整解码       → 永远可用，也是唯一能给出「终局结论」的路径
```

①命中就直接进入结果展示；②命中后仍要调 ③ 确认；③ 是唯一的权威。

## 三条后端的性质

| | ① hashcat | ② 自建快筛 | ③ 7z.dll 完整解码 |
|---|---|---|---|
| 在哪跑 | GPU（OpenCL / CUDA） | CPU 线程池（逻辑核数） | CPU；7z 用多进程，其余用线程池 |
| 判据 | 密码学原语（CRC32 / PswCheck / AES 校验值） | 解密首块比对文件格式签名（≈ 2⁻³²） | 解完数据比对文件尾 CRC |
| 结果性质 | 候选，**必须**由 ③ 复核 | 候选，**必须**由 ③ 复核 | **终局结论** |
| 启用门槛 | 可导出 **且** 有硬件显卡 **且** 用户同意 | 三种探测器的严格条件（见下） | 永远可用 |
| 关闭方式 | `-NoHashcat` | `APTT_NO_FAST_FILTER=1` | 无 |
| 强制启用 | `-UseHashcat` | — | — |

## 主真值表

「①」列给的是 hashcat 模式号；「②」列给的是探测器类名与实测加速比。

### 7z

| 内部形态 | ① hashcat | ② 自建快筛 | ③ 完整解码 | 说明 |
|---|---|---|---|---|
| Copy（不压缩）+ `-p`，单文件、明文头、扩展名可识别 | `11600` | **`SevenZipStoreProbe`（53.5×）** | 多进程 | 快筛覆盖的唯一 7z 形态 |
| LZMA1 | `11600`（类型 1） | ❌ 已移除（1.1×） | 多进程 | 判据实测 > 17.6 位，但完整路径本来就快 |
| LZMA2（7-Zip 默认） | `11600`（类型 2） | ❌ 已移除（1.1×） | 多进程 | 同上 |
| BZip2 | `11600`（类型 6） | ❌ 已移除（1.1×） | 多进程 | 同上 |
| PPMd | `11600`（类型 3） | ❌ 从未实现 | 多进程 | 没有可用的托管解码器 |
| Deflate | `11600`（类型 7） | ❌ | 多进程 | — |
| Deflate64 | ❌ 拒绝 | ❌ | 多进程 | 导出器不支持 |
| 多级压缩 / BCJ2 / Delta 滤镜 | ❌ 拒绝 | ❌ | 多进程 | 导出器要求「AES + 至多 1 个压缩器」的直连链 |
| 任意编码 + `-mhe`（头加密） | `11600`（导出编码头流） | ❌ | 多进程 | Open 阶段即校验密码，快筛无意义（实测 0.5×） |
| 分卷 `.7z.001` | 按逻辑流拼卷后导出 | ❌ | 多进程 | 快筛只读首卷，打包流长度校验必然失败 |
| 密文 > 8 MiB | ❌ 拒绝 | — | 多进程 | `MaxCipherBytes = 8 MiB` |
| 多文件 / 部分加密 / 扩展名未知 | `11600` | ❌ | 多进程 | 快筛要求 `FileCount == 1 && !SupportsQuickTest` 且扩展名有签名 |

### RAR4

| 内部形态 | ① hashcat | ② 自建快筛 | ③ 完整解码 | 说明 |
|---|---|---|---|---|
| 仅数据加密 + Store（`0x30`）+ 单文件 + 非分卷 + 有 Salt + `UNP_VER ≥ 29` + 扩展名可识别 | `23700` | **`Rar4StoreProbe`（19.5×）** | 线程池 | 快筛覆盖的唯一 RAR4 形态 |
| 仅数据加密 + 压缩（`0x31–0x35`） | `23800` | ❌ | 线程池 | 私有压缩算法；**`23800` 无端到端标定** |
| `-hp`（头加密）+ 非分卷 | `12500` | ❌ 已移除（**0.5×**） | 线程池 | 7-Zip 本来就只解头部 |
| `-hp` + 分卷 | ❌ 拒绝 | ❌ | 线程池 | 分卷结束头布局不同，暂不支持 |
| `UNP_VER < 29` / RAR 2.x 旧加密 / `LHD_LARGE` / 分卷 / 加密目录项 | ❌ 拒绝 | ❌ | 线程池 | 密码编码或布局与 hashcat 契约不符 |
| 压缩后长度不是 16 的倍数 | ❌ 拒绝 | ❌ | 线程池 | CBC 必然补零，出现这种值说明头部读取有偏差 |

### RAR5

| 内部形态 | ① hashcat | ② 自建快筛 | ③ 完整解码 | 说明 |
|---|---|---|---|---|
| PswCheck 存在（含 `-hp`） | `13000` | ❌ | 线程池 | **7-Zip 自己就用 PswCheck 快速判错**，无需自建 |
| PswCheck 缺失 | ❌ 拒绝 | ❌ | 线程池 | 只能退化解压后比 CRC |

### ZIP

| 内部形态 | ① hashcat | ② 自建快筛 | ③ 完整解码 | 说明 |
|---|---|---|---|---|
| ZipCrypto + Store + 扩展名可识别 | `17210` | **`ZipCryptoProbe`（96.3×）** | 线程池 | 快筛覆盖的唯一 ZIP 形态 |
| ZipCrypto + Deflate | `17200` | ❌ 已移除（1.0×） | 线程池 | 判据有效（6.22 位），但完整解密本来只有约 0.07 ms/候选 |
| WinZip AES，AE-2 | `13600` | ❌ 已移除（0.9×） | 线程池 | PBKDF2-1000 只有约 20 μs |
| WinZip AES，AE-1 | ❌ 拒绝 | ❌ | 线程池 | 认证码覆盖明文，没有密码无法取得 |
| 置了 bit 3（data descriptor） | ✅ `17210`/`17200` | ✅ 可用 | 线程池 | 两者都靠中央目录拿真实 CRC/大小 |
| ZIP64 | ✅ 同上 | ✅ 可用 | 线程池 | 两者都靠中央目录的 `0x0001` extra |
| 分卷 `.zip.001` | 按逻辑流拼卷 | 视首个加密条目是否落在首卷 | 线程池 | 快筛只打开首卷 |
| 条目密文 > 320 KiB（ZipCrypto）/ 8 MiB（AES） | ❌ 拒绝 | — | 线程池 | hashcat 自身的 `MAX_DATA` 上限 |
| 压缩方法不是 Store / Deflate | ❌ 拒绝 | ❌ | 线程池 | — |

### 所有格式

| 情形 | ① | ② | ③ |
|---|---|---|---|
| 未加密 | ❌（不需要测密） | ❌ | ✅ |
| 混合加密（部分条目未加密） | 视具体条目 | ❌ | ✅ |
| CAB / ISO / gzip / 其它 7z.dll 支持的格式 | ❌ | ❌ | 视 7z.dll |

## 快筛三个探测器的精确启用条件

这一节是上表的展开，写的是 `TryCreate` 里的实际判断顺序。

### `SevenZipStoreProbe`

1. `info.Type == 7z`
2. `info.IsEncrypted && !info.IsHeaderEncryption`
3. `info.FileCount == 1 && !info.SupportsQuickTest`
4. `SevenZipAesKeyDerivation.IsAvailable`（KDF 可用）
5. `SevenZipHeaderReader.TryRead` 成功（明文头、单打包流、打包大小 16 对齐）
6. `layout.IsCopyContent`（内容编码必须是 Copy）
7. AES properties 可解析
8. `ContentSignature.ForFileName(EntryName)` 非空
9. 至少能读出 1 个 AES 块

任一不满足即返回 `null`，退回完整解码。

### `Rar4StoreProbe`

1. `info.Type == RAR4`
2. `info.IsEncrypted && !info.IsHeaderEncryption`
3. `info.FileCount == 1 && !info.SupportsQuickTest`
4. `Rar4HeaderReader.TryReadLayout` 成功
5. `!IsHeaderEncrypted && !IsMultiVolume && Files.Count == 1`
6. 该文件：非目录、非分卷、无 `LHD_LARGE`、已加密、`Salt.Length == SaltSize`、`Method == 0x30`（Store）、`UnpackVersion >= 29`、`UnpackSize > 0`
7. `PackSize == align16(UnpackSize)`（CBC 补零一致性）
8. `ContentSignature.ForFileName(Name)` 非空
9. 数据区至少 1 个 AES 块

### `ZipCryptoProbe`

1. `info.Type == ZIP`
2. `info.IsEncrypted && !info.IsHeaderEncryption`
3. `ZipEntryReader.ReadEntries` 成功
4. 存在加密且非 AES（`entry.Aes is null`）的条目
5. 该条目 `ActualMethod == 0`（Store）——deflate 档已移除
6. `entry.PackedSize > 12`（超过加密头长度）
7. `ContentSignature.ForFileName(entry.Name)` 非空

**注意**：不检查 `HasDataDescriptor`。有中央目录时边界已知，校验字节按 bit 3 取 DOS 时间高字节。

## 两个剩余的不对称

这两个不是 bug，但值得记住——它们解释了「为什么同一个包在两个后端里表现不同」。

### 1. `-hp` / `-mhe`：快筛天然无用，不是做不到

这两类都曾在文档里写成「每候选要解密全部数据」。实测是错的：7-Zip 打开 `-hp` 的 RAR4 或 `-mhe` 的 7z 时，**只解头部、用头部自身校验值判错**，完全不解数据区。

所以自建快筛要做同一份 KDF 再解 64 KB 头，并行度还不如 7z 的多进程通道——RAR4 `-hp` 实测 **0.5×，慢一倍**。已移除。

### 2. 判据强度 ≠ 性能收益

三条被删除的判据都真实有效：

| 判据 | 实测强度 | 实测加速比 | 结论 |
|---|---|---|---|
| ZipCrypto deflate 结构 | 6.22 位 | 1.0× | 删 |
| LZMA1 语法 | > 17.6 位 | 1.1× | 删 |
| LZMA2 块头 + 块内 LZMA1 | 误命中 0/200000 | 1.1× | 删 |

完整解密路径对错误密码本来就在首个压缩块或首个加密头就退出，两条路径的瓶颈是同一份密钥派生。**判据强不等于有加速。**

## 已修掉的两个不对称（2.10 版本）

### data descriptor 与 ZIP64：导出器不再直接拒

两者的困难都在「拿不到真实大小」，而这正好是中央目录已经解决的事。现在 `ZipEntry.SizesFromCentralDirectory` 是两边的唯一真相源：中央目录给出权威值时导出器照常导出，只有退回本地头顺序扫描（中央目录被裁掉）才拒绝——那时的错误原因文案会明说「中央目录不可用」。

两个形态都已经用**真 hashcat** 标定过（`HashcatCalibrationTests.ZipDataDescriptorCryptoHashIsCrackedByRealHashcat` / `Zip64CryptoHashIsCrackedByRealHashcat`），并用合成样本跑过完整解码端到端（`EndToEndTests.SyntheticZipShapesFindPassword`）——后者同时证明 7-Zip 自己能读这两份合成归档，所以「导出的 hash 能破」不只是自洽。

为什么当初数据校验字节是个坎：data descriptor 条目的加密头第 12 字节写的是 **DOS 时间高字节**而非 CRC 高字节。hashcat 的 `$pkzip2$` 串本来就有 `checksum_from_timestamp` 字段，把中央目录给出的真 DOS 时间填进去即可，不需要额外处理。

## 保留的判据与它的用途

`LzmaDecoder.TryValidatePrefix` 从快筛里移除了，但**保留在 `Proof/` 下**。它现在的唯一用途是在线共享文档（`ONLINE-SHARE-PROOF.md` §6.5.1）里那条结论的可复现依据：

> 7z + LZMA1 用 LZMA 语法当判据，随机字节通过率 0/200000（> 17.6 位），仍不足在线共享的 32 位门槛。

`LzmaStructuralGateTests` 持续验证这些数字。如果将来在线门槛下调，或者证明位数能过 32，这段实现可以直接复用。

## 复测方式

三条后端的性能测量：

```powershell
dotnet test ArchivePasswordTestTool.Tests -c Release `
  --filter "FullyQualifiedName~FastFilterBenchmarkTests" `
  --logger "console;verbosity=detailed" `
  --environment APTT_BENCH=1 --environment APTT_BENCH_MB=512
```

hashcat 导出器的标定（需要真 hashcat）：

```powershell
$env:APTT_HASHCAT = "$env:LOCALAPPDATA\ArchivePasswordTestTool\hashcat\8.1.0\hashcat.exe"
dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~HashcatCalibrationTests"
```

测量口径必须用**墙钟边际成本**（两边都扣掉「1 条字典」的启动开销）。曾拿「探测器单线程 CPU 成本」去除「完整解密含并行的墙钟成本」，印出「成本交叉点约 1 MB」这种荒谬数字——两个量不是同一个口径。
