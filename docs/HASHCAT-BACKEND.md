# hashcat 后端加速：调研与实现

> 状态：**四个阶段全部实现并完成真机验证**（导出器 / 获取 / 调用 / 交互与接入），另有 JIT 与 Native AOT 两种发布形态下的实测记录。本文是设计与决策记录。

## 1. 为什么考虑 hashcat

本项目现有三条测密路径，各自的瓶颈不同：

| 路径 | 单候选成本 | 瓶颈 | 加线程/进程有效？ |
| --- | --- | --- | --- |
| 全量解密（任意格式） | 解完整个加密数据 | 内存带宽与 AES 吞吐 | 加线程有效，加进程一般无效 |
| 7z 多进程（`7z.dll` KDF 全局锁） | 约 16 ms KDF | dll 内进程级临界区 | 只有加进程有效 |
| 快筛（`IPasswordProbe`） | 派生密钥 + 解首块 | 纯 CPU 的 KDF | 逻辑核线性扩展 |

最坏情况在文档里已有实测记录：1.2 GB copy 模式 7z + 250 万字典 ≈ **116 小时**（每个候选都要解完整个数据才能靠 CRC 判错，加线程加进程都无效）。

hashcat 能改善的正是这类场景，原因很具体：**copy 编码下「解密即可校验」**，hashcat 不需要解包，只需拆解头部拿到 KDF 参数 + 一块密文 + 一个 CRC 即可在 GPU 上穷举。

但 hashcat 的价值与前缀判错能力**互补而非替代**：

- 快筛覆盖不到的地方（多文件、多打包流、扩展名不在签名表内），正是 hashcat 最挣钱的地方。
- 快筛已经覆盖的地方，hashcat 的收益只是「同一 KDF 从 CPU 搬到 GPU」，**没有独立显卡时通常更慢**。

## 2. 已核实的事实（全部实测，含被推翻的早期假设）

### 2.1 发行形态：不是单 exe

hashcat 最新版 **v8.1.0**（2026-11-30），Release 资产只有 `hashcat-8.1.0.7z`（23 049 543 字节）+ `.asc`，**带 `sha256:` digest**——校验直接用它，不需要我们自己写死一份哈希（见 §5）。

解压后 **3641 个文件 / 113 076 903 字节**。运行必需：

```text
hashcat.exe            78 848
hashcat-8.1.dll     3 987 456
hashcat.hcstat2       240 526
modules/             （各 hash 模式的元数据）
OpenCL/              （kernel 源码，运行时 JIT 编译）
liblzma.dll / libzstd.dll / zlib1.dll
```

> 早期设计里假设「Windows 版是单体可执行，落地约 1.4 MB」——**这个假设是错的**。真实落地接近 113 MB，必须按这个体积重新评估下载与缓存策略。

### 2.2 7z 模式支持全部常见压缩器

hashcat `11600` 通过 `data type indicator` + `coder attributes` 字段支持 **Copy(0) / LZMA1(1) / LZMA2(2) / PPMd(3) / BZip2(6) / Deflate(7)**，预处理过滤器（BCJ / Delta 等）走独立的 `preprocessor attributes` 字段。

> 早期文档写「`7z2hashcat` 不支持 LZMA2」——那是 **7z2hashcat 自己的实现缺口**（源码注释原文：`lzma2 compression found ... is currently not supported, but could be probably added easily`），**不是 hashcat 的限制**。我们的导出器直接支持全部压缩器。

### 2.3 RAR5 的密码校验值不是 HMAC(key, IV)

unrar 的 `pbkdf2()`（`crypt5.cpp`）一次算出三份输出：

1. 迭代 `2^kdfCount` 轮 → **AES-256 密钥**；
2. 再迭代 16 轮 → **HashKey**；
3. 再迭代 16 轮 → **校验源值**（32 字节）；
4. `PswCheck[8]`：把校验源值按 `psw[i % 8] ^= value[i]` 折叠。

用真实 WinRAR 7.21 的样本标定过：按这个算法重算出的 8 字节与归档里存的一致。

而且——**hashcat 的 `13000` 不使用 IV 字段**。实测把 IV 填成「盐」「全零」「记录里的 IV」三种值，真 hashcat 都能破解同一个归档。所以 `$rar5$` 串里的 IV 只要是 16 字节合法 hex 就行；我们仍填归档里的真实值，纯粹是为了「串能对上原始材料」。

> 早期实现按 `HMAC(派生密钥, IV)[0..8]` 写测试写入器，导出的 hash 交给真 hashcat **跑不出结果**。而 hashcat 不会报错，只会说字典已耗尽——这类错误只有「真 hashcat 能破解」这条断言能拦住。

### 2.4 RAR5 extra 记录的 `size` 不包含 `size` 字段自身

用真实 WinRAR 归档标定：extra 区 60 字节，首条记录 `size = 48`，恰好等于「type 到 csum」的长度（`1+1+1+1+16+16+8+4`），而整个 extra 区后面还有一条 11 字节的记录。

按「包含自身」解读会少算 1 字节，让 body 差一位——**差一位恰好能通过宽松的长度校验**，却会读出错位的盐与 IV。

### 2.5 hashcat 在无控制台句柄时会卡死

从测试宿主（无控制台）启动 `hashcat.exe` 时，它会停在初始化阶段：进程存活、CPU 不再增长、线程全部睡眠，而同样参数在控制台里手跑只需 4.4 秒。

**应对**：`RedirectStandardInput = true` + 启动后立刻 `StandardInput.Close()`，让它拿到 EOF 而不是继承父进程的管道。

### 2.6 解压后有一层 `hashcat-8.1.0/` 目录

真实包含 3641 个文件，顶层唯一的目录是 `hashcat-8.1.0/`——`hashcat.exe` 在它里面，不在解压根下。安装器因此**探测内容根**（解压根自带 `hashcat.exe`，或唯一子目录里有），而不是写死目录名；嵌套超过一层则报错，不猜。

### 2.7 GitHub Releases API 会被匿名限流

匿名请求 Releases API 只有 60 次/小时/**IP**，而「每 IP」在现实中往往是一整个办公室、校园网或运营商 CGNAT 出口，很容易被同网段的其它请求耗尽。

**应对（三条一起）**：

1. **支持凭证**：读环境变量 `APTT_GITHUB_TOKEN`，其次 `GITHUB_TOKEN`（见 `GitHubAuth`）。带上后配额升到每小时 5000 次。只接受环境变量，不接受命令行参数——参数会进进程列表与 shell 历史。
2. **把限流与其它失败分开报**：`GitHubReleaseResult.Failure` 区分 `RateLimited`(403/429) / `NotFound`(404) / `Unauthorized`(401) / `Network`。用户看到 `403` 会以为程序坏了，必须明确告诉他是共享出口把匿名配额用完了。
3. **token 失效时退回匿名**：401 说明该凭证过期或被吊销，此时重发一次匿名请求，而不是让安装彻底不可用（`GITHUB_TOKEN` 常被用户给别的工具设过）。

**为什么不再用「固定下载地址 + 编译期 sha256」**：那样等于我们替上游决定「哪个版本是好版本」，而上游的修复与新增格式我们无从预知。现在改为查 latest，**digest 由 API 直接给出**（无需预置常量），版本相关的风险改由「装完自己查模式支持」兜底（见 §5）。

> 顺带排除过一条备选路：`https://github.com/<repo>/releases/latest` 的 302 重定向能拿到 tag（实测不耗配额），但它**不返回 digest**，也拿不到资产大小。用它的唯一后果是「下载无法校验」——那等于放弃安全性，所以不走。

## 3. 决策：先做导出器

**这是本方案最重要的一条结论。**

调用 hashcat 的唯一输入是一个 hash 字符串。如果导出器把字段拼错一位，hashcat 不会报错——它会正常跑完全部字典，然后说「没找到」。用户看到的结果与「密码确实不在字典里」**完全无法区分**。

因此工程顺序必须是：

```
导出器（可独立标定） → 获取 → 调用 → 交互
```

反过来做（先下载、先调用），得到的是一个「看起来能跑、结果不可信」的功能。

## 4. 已实现的「地基」

新增命名空间 `ArchivePasswordTestTool.Hashcat`：

| 文件 | 职责 |
| --- | --- |
| `HashcatMode.cs` | 模式编号（`11600` / `12500` / `13000` / `13600` / `17200` / `17210` / `23700` / `23800`，直接取 hashcat 的模块号，不做重映射） |
| `HashcatExport.cs` | 导出结果：二态（`Supported` / `Unsupported`）+ 失败原因枚举 |
| `HashcatExporter.cs` | 按格式分派的入口；分卷走 `LogicalFileStream` |
| `SevenZipHashExporter.cs` | `$7z$` 串，含「规范化」 |
| `Rar5HashExporter.cs` | `$rar5$` 串 |
| `Rar4HashExporter.cs` | RAR4 三种串：`$RAR3$*1*`（数据加密）+ `$RAR3$*0*`（头加密） |
| `ZipHashExporter.cs` | `$pkzip2$`（ZipCrypto）+ `$zip2$`（WinZip AES） |
| `HashcatDictionaryFile.cs` | 字典规范化（编码 / 去重 / 空行 / BOM / 行尾） |
| `HashcatPreparation.cs` | 编排：产出 `hash.txt` + 规范化字典 + 模式 + `--encoding-from` |
| `HashcatInstaller.cs` | 获取：查 latest → digest 校验 → 解压 → 验证模式支持 → 缓存 |
| `ArchiveExtractor.cs` | 用内嵌 `7z.dll` 解压（含路径穿越防护） |

### 4.1 「规范化」到底是什么

这不是「把归档转成另一种归档」（没有密码做不到），而是**从不可用的整体里抽出一个可验证的子单元**：

| 情形 | 处理 | 为什么正确 |
| --- | --- | --- |
| 多个 folder（非固实、多文件） | 挑 CRC 覆盖明文最短的那个 folder 导出 | 一个 7z 归档只有一个密码，任何一条加密流的验证结果都是同一个密码的验证结果 |
| `-mhe`（加密文件名） | 导出**加密头流本身** | 外层 `kEncodedHeader` 的 StreamsInfo 是明文，里面有这条流的 CRC 与 KDF 参数 |
| 多打包流 | 只取该 folder 自己的打包流 | 同上；AES 只有一个输入，天然排除了 BCJ2 那种四流布局 |
| 压缩块 | **不需要规范化** | hashcat 支持 Copy/LZMA1/LZMA2/PPMd/BZip2/Deflate（见 §2.2），我们直接把 coder 属性写进串里 |

挑选顺序按「CRC 覆盖的明文长度」升序（哈希行长度与之成正比），与 `7z2hashcat` 的 `ANALYZE_ALL_STREAMS_TO_FIND_SHORTEST_DATA_BUF` 同一思路。

**这些取舍不给用户看。** 曾经为它们配了一套「hashcat 输入已规范化：……」的提示，连同 `Normalized` 状态与 `Notes` 管道一起删了：无论是整个包还是加密头流，验证的都是同一个密码，用户拿到结论即可；解释我们抽了哪个 folder 只会把输出变噪（实测用户第一反应就是问「这段意义何在」）。

**明确拒绝**（不降级、不猜）：未加密、结构读不通、没有定义 CRC、密文超过 8 MiB（hash 行上限 16 MiB 的一半）、coder 链是级联多压缩器或 BCJ2、RAR5 缺 `PswCheck`。

### 4.1.1 已支持的格式与模式

| 格式 | 模式 | 判定依据 | 大小上限 |
| --- | --- | --- | --- |
| 7z | `11600` | coder 属性 + CRC | 密文 8 MiB |
| RAR5 | `13000` | PswCheck（HMAC-SHA256 前 8 字节） | 与数据无关 |
| RAR4 头加密 | `12500` | 结束头的固定明文 | 与数据无关 |
| RAR4 仅数据 + store | `23700` | 解出的明文 CRC32 | 压缩后 320 KB / 原始 640 KB |
| RAR4 仅数据 + 压缩 | `23800` | 解压后 CRC32 | 同上 |
| ZIP ZipCrypto + store | `17210` | 12 字节加密头 + CRC 高 16 位 | 密文 320 KB |
| ZIP ZipCrypto + deflate | `17200` | 同上 | 密文 320 KB |
| ZIP WinZip AES（AE-2） | `13600` | 2 字节校验值 + 10 字节 HMAC | 密文 8 MiB |

三种 RAR4 情形各有明确的不支持清单，且都写进代码注释：

- **`12500` 只能导出结束头**。hashcat 把「解密后的 16 字节」写死成 `c4 3d 7b 00 40 07 00 …`——那是结束头的明文，而结束头的内容对所有归档都一样，只有它能提供固定判据。导出文件头（文件名、大小、CRC 每个归档都不同）会永远匹配不上，且 hashcat 不会报任何错。分卷归档的结束头是 20 字节明文（32 字节密文），末尾布局不同，明确拒绝。
- **`23700` / `23800` 拒绝 `UNP_VER < 29`**：更早版本密码按 ANSI 字节参与 KDF，而 hashcat 一律按 UTF-16LE 编码，导出必然对不上。没有 `LHD_SALT` 的 RAR 2.x 旧加密、分卷、`LHD_LARGE`（大小超出 32 位）、压缩后长度不是 16 的倍数，同样拒绝。
- **ZIP 拒绝**：AE-1（认证码覆盖明文，没密码取不到）、Store/Deflate 以外的压缩方法、密文超过 hash 行上限。**data descriptor 与 ZIP64 现已支持**：两者的难处只是「本地头里没有真实大小」，而中央目录给了权威值。

这些情形目前由快筛（store 单文件）或 7-Zip 完整解密承担，所以功能上不缺；缺的只是「把 KDF 搬到 GPU」这一层收益。

### 4.2 字典规范化

hashcat 默认按 UTF-8 读字典，而本项目的 `DictionaryEncoding` 会探测 UTF-8 / BOM / 系统 ANSI。两边不一致时 hashcat 会「跑完全部字典、报未找到」——与「密码确实不在字典里」无法区分。

所以：**探测到不是 UTF-8 就重写成 UTF-8（无 BOM）**，并返回 `--encoding-from utf-8`。顺带去重、丢空行、去掉 BOM。干净的 UTF-8 文件直接沿用原路径，不为 2 GiB 的密码本白写副本。

## 5. 获取（阶段 2，已实现并通过真机安装验证）

```text
缓存根   %LOCALAPPDATA%\ArchivePasswordTestTool\hashcat（可用 APTT_HASHCAT_CACHE 改盘）
版本目录 <缓存根>\8.1.0
落地     3641 个文件 / 107.8 MiB
```

三个模块，各自只干一件事：

| 文件 | 只负责 |
| --- | --- |
| `GitHubRelease.cs` | 查 `owner/name` 的最新 Release（空 SNI 优先 + 标准握手回退 + token + 失败分类） |
| `AssetDownloader.cs` | 搬字节并确认字节没被篡改（多候选地址 × 双 TLS 模式；digest 不符即删文件） |
| `HashcatInstaller.cs` | 安装策略：挑资产、解压、验证、落盘、复用缓存 |

> 这三件事早先都长在 `Upgrade`（自动更新）里。让 hashcat 复用一个叫「升级」的类型是语义错位：更新检查可以「查不到就算了」，安装 hashcat 不行；两者对失败的处理完全不同。解耦后 `Upgrade` 只剩「怎么用查询结果」。

流程：

```text
查 latest（hashcat/hashcat）
  → 挑首个 .7z 资产（同目录还有 .asc，不能取「第一个资产」）
  → 下载到 <名字>.downloading，用 API 给的 digest 校验（无 digest 一律拒绝）
  → 解到 8.1.0.staging
  → 探测内容根（解压根自带 hashcat.exe，或唯一子目录里有）
  → 必需项校验（hashcat.exe / modules / OpenCL；刻意不含 hashcat-8.1.dll——文件名带版本号）
  → 模式支持校验（FindMissingModes）
  → Directory.Move 到 8.1.0
```

**为什么追随 latest 而不固定 tag**：固定版本要我们替上游决定「哪个版本是好版本」，而上游的修复与新增格式我们无从预知。代价是「新版本可能移除某个模式」——这一点不靠预置常量解决，而是**装完自己查**：缺了就明确告诉用户「这个版本的 hashcat 不支持 7z / RAR5 / …」，锅在上游，不在我们，也不该假装装好了。

**模式支持的判据是 `modules/module_<mode>.dll` 是否存在**（实测：对不存在的模式，hashcat 自己报 `Cannot load module ...module_11999.dll` + `Invalid hash-mode` 并在 157 ms 内退出）。静态检查与该行为等价，且不用起进程。注意 kernel 文件名不统一（`m17200_a0-pure.cl` 带后缀），因此 **kernel 文件不能当判据**。

`FindInstalled` 的语义是「可用」而不是「完整」：结构齐全但缺模块的目录会被跳过，取版本号最高的可用版本。早先只查结构，会把一个「跑不出结果」的安装当成已装好。

为什么先解到 staging：半解的目录如果直接叫 `8.1.0`，下次启动会被「已安装检测」当成可用版本。

为什么必须区分两种失败：`hashcat.exe` 找不到 → 「可能被安全软件隔离」；某个必需项（`modules` / `OpenCL`）缺失 → 「解压不完整」。合起来报「加载失败」会让用户去查错的日志。

**路径穿越防护**：这是解从网络下载的第三方包，条目名完全由对方决定。`ArchiveExtractor.SafeCombine` 用**解析后的完整路径**做前缀比较（而不是检查字符串里有没有 `..`），绝对路径 / 盘符直接拒绝，越界即中止整次解压而不是跳过那一条。

## 6. 标定结果

### 6.1 7z：与 `7z2hashcat 2.0` 逐字节一致
| 样本 | 类型 | CRC | 密文长度 | 解密长度 | CRC 覆盖 | coder 属性 |
| --- | --- | --- | --- | --- | --- | --- |
| `Secret.7z` | 2 (LZMA2) | 2612501852 | 51216 | 51207 | 51200 | `08` |
| `SecretHeader.7z`（`-mhe`） | 0 (Copy) | 1948600843 | 144 | 130 | — | — |
| `SecretSfx.exe` | 2 | 2612501852 | 51216 | 51207 | 51200 | `08` |
| `SecretSfxHeader.exe` | 0 | 907769913 | 144 | 130 | — | — |

四份的**全部字段 + 密文 SHA-256** 都与参照相同。类型 0 时末尾两段不写（字段数 12），其余 14。

### 6.2 真 hashcat 破解

| 样本 | 模式 | 结果 | 耗时 |
| --- | --- | --- | --- |
| `Secret.7z` | 11600 | 破解出 `Correct123!` | 3 s |
| 合成 RAR5（真 PswCheck） | 13000 | 破解出 `Correct123!` | 12 s |
| `SecretZip.zip`（store） | 17210 | 破解出 `Correct123!` | 7 s |
| 合成 ZIP（deflate） | 17200 | 破解出 `Correct123!` | 4 s |
| 合成 ZIP（2 个条目） | 17200 | 破解出 `Correct123!` | 2 s |
| 合成 ZIP（data descriptor） | 17210 | 破解出 `Correct123!` | 2 s |
| 合成 ZIP（ZIP64） | 17210 | 破解出 `Correct123!` | 2 s |
| 合成 ZIP（WinZip AES-256，AE-2） | 13600 | 破解出 `Correct123!` | 5 s |
| 合成 RAR4（数据加密 + store） | 23700 | 破解出 `Correct123!` | 3 s |
| 合成 RAR4（头加密 `-hp`） | 12500 | 破解出 `Correct123!` | 4 s |

**`23800`（RAR4 压缩条目）没有端到端校准**，原因不是懒：RAR 的 `METHOD 0x31–0x35` 是私有压缩算法，UnRAR 只提供解压器、没有任何托管或开源压缩器，因此无法合成一个「hashcat 真能解压」的样本（实测：用 Deflate 冒充会被 7-Zip 直接判 `Data Error in encrypted file. Wrong password?`）。它的串格式与 `23700` 共用同一个 `BuildDataHashLine`、且已被 23700 的端到端校准覆盖，差异只剩 `method` 字节与 kernel 的解压步骤；前者由 `Rar4HashExportTests.OfficialExampleHashesRoundTrip` 对齐 hashcat 自带的两条官方 `ST_HASH` 样例逐字节验证（进制、CRC 小端字节序、字段顺序任一写错都会让往返结果不等）。

环境：hashcat 8.1.0，OpenCL 后端（未装 CUDA RTC 库时 hashcat 自动回退到 OpenCL）。

这两条断言由 `APTT_HASHCAT` 环境变量门控（CI 没有 hashcat），是**发布前必须手动跑一次**的标定：

```powershell
$env:APTT_HASHCAT = 'C:\path\to\hashcat.exe'
dotnet test ArchivePasswordTestTool.Tests --filter "FullyQualifiedName~HashcatCalibrationTests"
Remove-Item Env:\APTT_HASHCAT
```

## 7. 触发判定（阶段 4，已实现 `HashcatAdvisor`）

两条**同时**成立才向用户提供（见 `Hashcat/HashcatAdvisor.cs`）：

1. 导出器成功（归档落在支持集内）
2. 本机存在**非软件渲染**的显示适配器 —— 无显卡时 hashcat 走 OpenCL CPU 运行时，实测通常慢于本项目快筛

**不拿耗时当条件**：这两条成立时，同一份 hash 在 GPU 上必然快过本方案的每候选解密/派生，快只是「快多少」的差别，不是「值不值得」的差别。用耗时阈值再挡一道，反而会在「本方案要跑 8 分钟」这种场景里替用户否决一个明显更好的选择。

本方案耗时也**不估算、不展示**：估算依赖假设吞吐，给出的数字容易被用户当成承诺。

判定全部是纯函数，可单测。

### 7.1 显卡探测为什么不用 `hashcat -I`

`hashcat -I` 需要先装好 hashcat，而我们恰恰要在**下载之前**决定是否询问。改用 `EnumDisplayDevicesW`：一次 `user32` 调用、< 1 ms、不启动进程。代价是它只回答「有没有硬件显示适配器」：

- 排除软件渲染 / 远程会话适配器（Microsoft Basic、Remote Display、RDP、Parsec、VirtualBox、VMware、Hyper-V、Citrix、DameWare、DisplayLink）
- **不区分集显与独显**：驱动名里没有可靠判据，靠猜只会给出错误的建议

探测失败（调用异常）与「没有显卡」是两回事，前者只跳过自动建议，不影响用户显式 `-UseHashcat`。

## 8. 交互（阶段 4，已实现）

在**下载之前**询问，默认 N。只给一个已知事实：**检测到的显卡名**（让用户知道依据是什么）。

下载与磁盘占用**不在这里给**：还没答应就先报开销，而且真到下载那一刻还会再提示一次（`HashcatPreparing`，只在未缓存时输出）。缓存已存在时一句话都不输出——那时本地扫描是毫秒级，进度条本身就是反馈。

**不给耗时**：本方案的耗时依赖假设吞吐，hashcat 的耗时取决于具体显卡型号，两者我们都无从预知。编一个数字比不给更糟——用户会拿它当承诺。

开关与边界：

- `-UseHashcat`：跳过自动判定，但仍要求归档可导出；交互终端里不再重复询问。**导出不支持时会明确说明原因**，而不是静默回退
- `-NoHashcat`：完全禁用
- **自动建议路径**下，输入或输出被重定向（`> log.txt`、CI）就既不询问也不下载，行为与引入本功能前一致；用户自己写了 `-UseHashcat` 时不再有任何询问环节，因此重定向也会照做

## 9. 调用约定（阶段 3，已实现 `HashcatRunner`）

```text
hashcat -m <mode> -a 0 --potfile-path <tmp>/hc.pot \
        --outfile <tmp>/hc.out --outfile-format 2 \
        --status --status-timer 2 --status-json \
        --encoding-from utf-8 --encoding-to utf-8 \
        --restore-disable --logfile-disable <hashfile> <dictionary>
```

必须守住的细节：

- **显式 `--potfile-path` 指向临时目录**。默认 potfile 在用户主目录，一次污染会永久改变该用户后续所有 hashcat 行为。
- **同样关掉 `hashcat.log`（`--logfile-disable`）与 restore 文件（`--restore-disable`）**：两者默认都写在 cwd，而 cwd 就是缓存里的安装目录。实测确认不加时每次运行都会在 `<缓存>\<版本>\hashcat.log` 里追加一份记录运行时间与设备信息的日志。
- **工作目录必须是 hashcat 所在目录**：它按相对路径找 `modules/` 与 `OpenCL/`。
- **因此交给 hashcat 的每个路径都必须是绝对路径**。用户给的是相对路径（如 `.\TestData\DictOK.txt`），在 hashcat 的 cwd 下会解析失败，表现为退出码 `-2` + `No such file or directory`——这个缺陷真的发生过一次，现由 `HashcatPreparation` 统一 `Path.GetFullPath`，并有回归测试。
- 退出码只有 `0`（已穷尽且找到）与 `1`（已穷尽未找到）能当「跑完了」。`2` 中止、`3` checkpoint、`4` 显存不足、`255` 错误 —— 必须回退本方案并说明原因。**被调用方主动取消时**进程由我们终止，退出码是平台相关值（Windows 上 `-1`），按「已取消」处理而不是「未预期退出码」。
- **进度读 `--status-json`，不解析人类可读的状态屏**（8.1.0 起提供，本项目只支持带它的版本）。JSON 给出 `status`（5 = 已穷尽、6 = 已破解）、`progress`（`[已尝试, 总数]`）与 `devices[].speed`。
- **慢哈希 + 整份词表时，hashcat 没有中间进度**：它把词表当作一轮交给设备，`progress` 与 `restore_point` 全程都是 0，整轮结束才一次性跳到总数。实测 20 万条 / 24 秒的运行里，收到的 11 条状态全是 `[0, 200000]`。所以进度条在拿到第一个非零进度前保持**不确定态**，并把 hashcat 报的实时速度写进描述；不显示百分比列（Spectre 的百分比列不看不确定态，会老实写 0%），也不按「速度 × 时间」推算一个百分比——那是把估算当成进度。
- **`APTT_HASHCAT_STATUS_LOG=<文件>` 可以把每条状态 JSON 原样追写下来**，用于排查进度、速度与 ETA。
- **stdout 的分隔符不止换行**：定时状态用 `\r` 回到行首覆写（实测 9 秒运行有 119 个 CR、95 个 LF）。用 `BeginOutputReadLine` 会把整段运行的状态块积在同一个逻辑行里，直到进程退出才交付，进度因此永远是 0%。必须自己按 `\r`/`\n` 双分隔符切流。
- **命中后仍由 7-Zip 完整解包确认**（与 `IPasswordProbe` 的既有原则一致）。
- **重定向 stdin 并立即关闭**（见 §2.5）。

## 10. 剩余硬风险

### 10.1 安全软件拦截

`hashcat.exe` 是安全软件的长期误报对象。解压后必须立即校验文件存在与可执行，失败文案要明确指出「可能被安全软件拦截」。

### 10.2 113 MB 的磁盘与下载成本

23 MB 下载 / 107.8 MiB 落地。`APTT_HASHCAT_CACHE` 可把缓存导向其它盘（系统盘吃紧的用户需要这个）。

上游升版不需要改任何常量：必需项只列了不随版本变化的 `hashcat.exe` / `modules` / `OpenCL`，刻意不列 `hashcat-8.1.dll`——它的文件名带版本号，写死会在升版时误报「解压不完整」。真正需要跟版本走的判断交给 `FindMissingModes`（模式缺失 ≠ 解压不完整，两者必须分开判断）。

### 10.3 匿名 API 配额与出口 IP

见 §2.7。最坏情况下用户连版本号都查不到，此时必须给明确指引（设 `APTT_GITHUB_TOKEN` 或稍后重试），而不是报一句「安装失败」。

### 10.4 上游移除模式

hashcat 未来可能移除 11600 / 12500 / 13000 / 13600 / 17200 / 17210 / 23700 / 23800 中的某个。我们不预置防线，而是在安装后用 `FindMissingModes` 检查，缺失即 `MissingHashModes` 并如实告知用户这是该版本的限制。

## 11. 实施切片

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| **1** | 导出器 + 字典规范化 + 归档规范化 | **已完成**（7z / RAR5 / RAR4 / ZIP 共 8 个模式，真 hashcat 标定通过；`23800` 例外，见 §6.2） |
| **2** | 获取：查 latest → digest 校验 → 7z 提取 → 模式验证 → 缓存 | **已完成**（真机安装 3641 文件 / 107.8 MiB，装好即可破解） |
| **3** | 调用（`HashcatRunner`）+ JSON 进度 + 取消 + 退出码分类 | **已完成**（真 hashcat 标定：命中 / 穷尽 / 取消） |
| **4** | 判定（`HashcatAdvisor`）+ 显卡探测 + 交互 + 接入主流程 + 7-Zip 复核 | **已完成**（端到端实测：命中经复核后采用、穷尽直接出结论、失败自动回退） |

### 接入点

`Runner.TryRunHashcat` 在**信息面板之后、开始测密之前**执行：

```text
导出判定 → 显卡探测 → （询问）→ 下载/复用 hashcat → 准备输入
  → 运行 → 命中则用 7-Zip 复核 → 采用 / 穷尽则直接出结论 / 其余一律回退本方案
```

命中后**必须**用 7-Zip 复核：hashcat 的结论只是候选，与快速判错的既有原则一致（筛选结果永远不当结论用）。穷尽则不必回退——hashcat 做的是完整验证（KDF + 校验值），它的「没找到」就是终局，因此结果面板不会带「签名筛选」的保留说明。


### 手动验证命令

```powershell
# 阶段 1：确认导出的 hash 能被真 hashcat 破解
$env:APTT_HASHCAT = 'C:\path\to\hashcat.exe'
dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~HashcatCalibrationTests"

# 阶段 3：确认调用层能区分命中 / 穷尽 / 取消（同样需要真 hashcat）
dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~HashcatRunnerTests"

# 阶段 2：确认整包能被解压（需本地有一份 hashcat-x.y.z.7z）
$env:APTT_HASHCAT_ARCHIVE = 'C:\path\to\hashcat-8.1.0.7z'
dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~HashcatInstallTests"

# 阶段 2 端到端：真查 latest + 真下载 + 安装（会写缓存，约 23 MB）
# 出口 IP 的匿名配额若已耗尽，请先设 APTT_GITHUB_TOKEN（见 §2.7）
$env:APTT_HASHCAT_INSTALL = '1'
dotnet test ArchivePasswordTestTool.Tests -c Release --filter "FullyQualifiedName~FullInstallDownloadsLatestReleaseAndVerifiesModes"
```
