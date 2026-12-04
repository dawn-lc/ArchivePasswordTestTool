/**
 * 文件密码云共享后端（Cloudflare Worker + D1）
 *
 * 服务端契约：
 * - 查询  GET  {url}?hash={sha256hex}                        → 200 + {"password":"..."}（404/空 = 无记录）
 * - 回传  POST {url}  body {"hash":"...","password":"..."}   → 2xx
 *
 * 约定：
 * - hash 为文件的 SHA-256（64 位 hex，大小写不敏感），同一 hash 重复回传时覆盖旧密码。
 * - 查询不到记录时返回 404 + {"password":""}，便于客户端统一按「空密码」处理。
 * - 存储使用 wrangler.jsonc 中绑定的 D1（env.D1），表 password_shares 在首次访问时自动创建。
 */

const TABLE = "password_shares";
const HASH_RE = /^[0-9a-f]{64}$/;
const MAX_PASSWORD_CHARS = 8192;
const MAX_BODY_CHARS = 64 * 1024;

const CORS_HEADERS: Record<string, string> = {
	"Access-Control-Allow-Origin": "*",
	"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
	"Access-Control-Allow-Headers": "Content-Type",
	"Access-Control-Max-Age": "86400",
};

/** 每个 isolate 只建表一次；失败时清空以便后续请求重试。 */
let schemaReady: Promise<void> | undefined;

function ensureSchema(db: D1Database): Promise<void> {
	schemaReady ??= db
		.prepare(
			`CREATE TABLE IF NOT EXISTS ${TABLE} (
				hash TEXT PRIMARY KEY,
				password TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
		)
		.run()
		.then(() => undefined)
		.catch((error: unknown) => {
			schemaReady = undefined;
			throw error;
		});
	return schemaReady;
}

function json(status: number, body: unknown, headers?: Record<string, string>): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"Content-Type": "application/json; charset=utf-8",
			"Cache-Control": "no-store",
			...CORS_HEADERS,
			...headers,
		},
	});
}

function normalizeHash(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const hash = value.trim().toLowerCase();
	return HASH_RE.test(hash) ? hash : null;
}

async function handleGet(request: Request, env: Env): Promise<Response> {
	const hash = normalizeHash(new URL(request.url).searchParams.get("hash"));
	if (!hash) return json(400, { error: "missing or invalid hash" });

	await ensureSchema(env.D1);
	const row = await env.D1.prepare(`SELECT password FROM ${TABLE} WHERE hash = ?1`)
		.bind(hash)
		.first<{ password: string }>();

	if (!row) return json(404, { password: "" }); // 无记录
	return json(200, { password: row.password });
}

async function handlePost(request: Request, env: Env): Promise<Response> {
	const contentLength = Number(request.headers.get("content-length") ?? 0);
	if (contentLength > MAX_BODY_CHARS) return json(413, { error: "payload too large" });

	const raw = await request.text();
	if (raw.length > MAX_BODY_CHARS) return json(413, { error: "payload too large" });

	let payload: unknown;
	try {
		payload = JSON.parse(raw);
	} catch {
		return json(400, { error: "body must be valid JSON" });
	}
	if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
		return json(400, { error: "body must be a JSON object" });
	}

	const { hash: rawHash, password } = payload as { hash?: unknown; password?: unknown };
	const hash = normalizeHash(rawHash);
	if (!hash) return json(400, { error: "missing or invalid hash" });
	if (typeof password !== "string" || password.length === 0) {
		return json(400, { error: "password must be a non-empty string" });
	}
	if (password.length > MAX_PASSWORD_CHARS) return json(413, { error: "password too long" });

	await ensureSchema(env.D1);
	const now = Date.now();
	await env.D1.prepare(
		`INSERT INTO ${TABLE} (hash, password, created_at, updated_at)
		 VALUES (?1, ?2, ?3, ?3)
		 ON CONFLICT(hash) DO UPDATE SET password = excluded.password, updated_at = excluded.updated_at`,
	)
		.bind(hash, password, now)
		.run();

	return json(200, { ok: true, hash });
}

export default {
	async fetch(request, env): Promise<Response> {
		try {
			if (request.method === "OPTIONS") {
				return new Response(null, { status: 204, headers: CORS_HEADERS });
			}
			if (request.method === "GET") return await handleGet(request, env);
			if (request.method === "POST") return await handlePost(request, env);
			return json(405, { error: "method not allowed" }, { Allow: "GET, POST, OPTIONS" });
		} catch (error) {
			console.error("password share worker error:", error);
			return json(500, { error: "internal error" });
		}
	},
} satisfies ExportedHandler<Env>;
