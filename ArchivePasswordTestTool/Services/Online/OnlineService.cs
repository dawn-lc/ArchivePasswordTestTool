using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ArchivePasswordTestTool.Proof;

namespace ArchivePasswordTestTool
{
    /// <summary>
    /// 在线密码共享服务客户端（契约见 <c>docs/ONLINE-SHARE-PROOF.md</c> §5）。
    /// <para>
    /// 与旧契约的关键差别：请求里<b>没有归档哈希</b>。索引键由服务端从验证材料自己重算，
    /// 因此「拿到别人的 id 就能投毒」这条路不存在——要污染真实 id，必须持有真实归档的字节。
    /// </para>
    /// <para>
    /// 两个功能都是尽力而为：网络/超时/服务端错误只给黄色提示，绝不阻断本地测密。
    /// </para>
    /// </summary>
    internal static class OnlineService
    {
        /// <summary>
        /// 在线服务默认地址。部署实际服务后在此一处修改；
        /// 当前占位地址指向回环保留端口（连接立即失败），保证离线时快速回退到本地字典。
        /// </summary>
        public const string DefaultServiceUrl = "http://127.0.0.1:1";

        /// <summary>请求超时：两个功能都是尽力而为，宁可快速放弃也不要拖慢测密</summary>
        private const int RequestTimeoutSeconds = 5;

        /// <summary>
        /// 该地址是否会把敏感内容以明文送出网络（需要提示用户）。
        /// <para>
        /// 回传的请求体里是验证材料 + <b>明文密码</b>：一旦地址不是 https 且不是环回，
        /// 整条链路都可在网上读到，而用户看到的「成功」与加密传输完全一样。
        /// 环回地址不出网卡，https 已加密，两者都不该打扰用户。
        /// </para>
        /// <para>
        /// 用 Uri 解析而不是字符串前缀判断：<c>HTTPS://</c>、大小写、首尾空白都应当正确归到安全一侧。
        /// 解析失败时按「不安全」处理——地址都看不懂，不应该假设它是安全的。
        /// </para>
        /// </summary>
        public static bool ShouldWarnInsecure(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                return false;
            }

            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
            {
                return true;
            }

            if (uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return !uri.IsLoopback;
        }

        /// <summary>
        /// 统一由 <see cref="HttpTransport"/> 构造（出站请求都带版本标识的 User-Agent）。
        /// 这里必须用标准 TLS 客户端而不能复用更新检查那条「空 SNI」路径：
        /// 本服务地址可由 -Api 指向任意端点，空 SNI 会豁免证书域名不匹配，
        /// 等于对任意地址放宽校验。
        /// </summary>
        private static readonly HttpClient Http =
            HttpTransport.CreateStandardClient(TimeSpan.FromSeconds(RequestTimeoutSeconds));

        /// <summary>
        /// 查询 id 对应的共享密码；无记录（404/空）返回 <see langword="null"/>，
        /// 服务端/网络错误抛异常
        /// </summary>
        public static string? QueryPassword(string url, string id)
        {
            var queryUrl = $"{url.TrimEnd('/')}?id={Uri.EscapeDataString(id)}";
            using var response = Http.GetAsync(queryUrl).GetAwaiter().GetResult();

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }

            _ = response.EnsureSuccessStatusCode();

            var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            var reply = JsonSerializer.Deserialize(body, OnlineJsonContext.Default.OnlinePasswordReply);
            return string.IsNullOrEmpty(reply?.Password) ? null : reply.Password;
        }

        /// <summary>
        /// 回传找到的密码。返回服务端重算的 id（可能与本地不同——那是两端规范化漂移的唯一实时信号）。
        /// 非 2xx 抛异常。
        /// <para>
        /// 提交前先算一份内存硬工作量证明（§8.5）：需要 4 GiB 峰值内存与约 5 秒墙钟（4 lane 并行填充 + 并行建树），
        /// 而服务端验它只要 200 项块压缩、常数内存（实测 8.4 ms）。分配不到内存时抛 <see cref="InvalidOperationException"/>，
        /// 由调用方降级成一条提示，不影响本地测密。
        /// </para>
        /// </summary>
        public static string? ReportPassword(string url, ProofMaterial material, string password, bool found)
        {
            var request = new OnlineReportRequest
            {
                Format = (int)material.Format,
                Header = Convert.ToBase64String(material.Header),
                Sample = Convert.ToBase64String(material.Sample),
                Password = password,
                Pow = MemoryHardPow.ComputeProof(material.Id, password),
                Result = found ? "ok" : "wrong",
            };

            var json = JsonSerializer.Serialize(request, OnlineJsonContext.Default.OnlineReportRequest);

            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = Http.PostAsync(url, content).GetAwaiter().GetResult();
            _ = response.EnsureSuccessStatusCode();

            var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            var reply = JsonSerializer.Deserialize(body, OnlineJsonContext.Default.OnlineReportReply);
            return reply?.Id;
        }
    }

    /// <summary>查询响应：该 id 对应的共享密码</summary>
    internal sealed class OnlinePasswordReply
    {
        [JsonPropertyName("password")]
        public string Password { get; set; } = string.Empty;
    }

    /// <summary>回传请求：验证材料 + 密码 + 工作量证明 + 本地结果</summary>
    internal sealed class OnlineReportRequest
    {
        [JsonPropertyName("format")]
        public int Format { get; set; }

        /// <summary>Base64（只用于传输，不参与 id：服务端先解码再规范化）</summary>
        [JsonPropertyName("header")]
        public string Header { get; set; } = string.Empty;

        /// <summary>Base64；该格式不需要时为空串</summary>
        [JsonPropertyName("sample")]
        public string Sample { get; set; } = string.Empty;

        [JsonPropertyName("password")]
        public string Password { get; set; } = string.Empty;

        /// <summary>
        /// 工作量证明：base64（366 956 字符 / 275 217 字节），内容是 16 字节 Merkle 根 + 200 项「1 KiB 块 + 22 × 16 字节路径」（4 lane 各 2 个锚点 + 64 处抽查 × 3 块）。
        /// 服务端拿它重算 <c>y</c> 链、校验 8 个锚点与 192 个抽查块的压缩关系，全程常数内存（§8.5）。
        /// </summary>
        [JsonPropertyName("pow")]
        public string Pow { get; set; } = string.Empty;

        /// <summary><c>ok</c>（本地完整解包成功）或 <c>wrong</c>（负票）</summary>
        [JsonPropertyName("result")]
        public string Result { get; set; } = string.Empty;
    }

    /// <summary>回传响应：服务端从材料重算出的 id，客户端比对不一致即告警</summary>
    internal sealed class OnlineReportReply
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;
    }

    /// <summary>
    /// JSON 源生成：管道/网络序列化不依赖反射，IL 裁剪后可用
    /// </summary>
    [JsonSourceGenerationOptions(WriteIndented = false)]
    [JsonSerializable(typeof(OnlinePasswordReply))]
    [JsonSerializable(typeof(OnlineReportRequest))]
    [JsonSerializable(typeof(OnlineReportReply))]
    internal partial class OnlineJsonContext : JsonSerializerContext
    {
    }
}
