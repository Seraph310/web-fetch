/**
 * Single-user OAuth 2.1 endpoints for remote MCP clients (ChatGPT, Claude Web, etc.).
 *
 * Exposes:
 *   GET  /.well-known/oauth-protected-resource       (RFC 9728)
 *   GET  /.well-known/oauth-protected-resource/mcp   (RFC 9728 path-scoped)
 *   GET  /.well-known/oauth-authorization-server     (RFC 8414)
 *   GET  /.well-known/openid-configuration           (discovery fallback)
 *   POST /oauth/register                             (RFC 7591 DCR)
 *   GET  /oauth/authorize                            (consent + passcode UI)
 *   POST /oauth/authorize                            (issues one-time auth code)
 *   POST /oauth/token                                (PKCE S256 + refresh_token)
 */

import type { Context, Hono } from "hono";
import type { AppEnv, Env } from "../types.js";
import {
  AUTH_CODE_TTL_SECONDS,
  CLIENT_KV_PREFIX,
  CODE_KV_PREFIX,
  DEFAULT_OAUTH_SCOPES,
  TX_TOKEN_PREFIX,
  TX_TOKEN_TTL_SECONDS,
  constantTimeEqual,
  isAllowedRedirectUri,
  isOAuthEnabled,
  isValidResourceForOrigin,
  mintOAuthTokens,
  normalizeScope,
  randomHex,
  resolveClient,
  sha256Hex,
  signPayload,
  verifyOAuthRefreshToken,
  verifyOwnerPasscode,
  verifyPkceS256,
  verifySignedPayload,
  type OAuthTxClaims,
  type RegisteredClient,
  type StoredAuthCode,
} from "../lib/oauth.js";

const AUTHORIZE_RATE_LIMIT = 10; // attempts per minute per IP
const REGISTER_RATE_LIMIT = 20; // registrations per minute per IP

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getOrigin(c: Context<AppEnv>): string {
  return new URL(c.req.url).origin;
}

function oauthError(
  c: Context<AppEnv>,
  error: string,
  description: string,
  status: 400 | 401 | 429 | 503 = 400,
) {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  return c.json({ error, error_description: description }, status);
}

function redirectWithParams(
  c: Context<AppEnv>,
  redirectUri: string,
  params: Record<string, string | undefined>,
) {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") url.searchParams.set(k, v);
  }
  c.header("Cache-Control", "no-store");
  return c.redirect(url.toString(), 302);
}

async function checkIpRateLimit(
  c: Context<AppEnv>,
  bucketPrefix: string,
  maxPerMinute: number,
): Promise<boolean> {
  if (!c.env.RATE_LIMIT || typeof c.env.RATE_LIMIT.get !== "function") return true;
  const ip =
    c.req.header("CF-Connecting-IP") ||
    c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "unknown";
  const ipHash = (await sha256Hex(ip)).slice(0, 16);
  const minuteBucket = Math.floor(Date.now() / 60_000);
  const key = `rl:${bucketPrefix}:${ipHash}:${minuteBucket}`;

  try {
    const raw = await c.env.RATE_LIMIT.get(key);
    const count = raw ? Number.parseInt(raw, 10) : 0;
    if (count >= maxPerMinute) return false;
    await c.env.RATE_LIMIT.put(key, String(count + 1), { expirationTtl: 120 });
  } catch {
    // Best-effort rate limiting
  }
  return true;
}

function parseBasicAuth(header: string | undefined): { clientId: string; clientSecret: string } | null {
  if (!header || !header.startsWith("Basic ")) return null;
  try {
    const decoded = atob(header.slice(6).trim());
    const sep = decoded.indexOf(":");
    if (sep < 0) return null;
    const rawId = decoded.slice(0, sep);
    const rawSecret = decoded.slice(sep + 1);
    const safeDecode = (s: string) => {
      try {
        return decodeURIComponent(s.replace(/\+/g, "%20"));
      } catch {
        return s;
      }
    };
    return { clientId: safeDecode(rawId), clientSecret: safeDecode(rawSecret) };
  } catch {
    return null;
  }
}

async function parseTokenBody(c: Context<AppEnv>): Promise<Record<string, string> | null> {
  const ct = (c.req.header("Content-Type") ?? "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const json = (await c.req.json()) as Record<string, unknown>;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(json)) {
        if (typeof v === "string") out[k] = v;
      }
      return out;
    } catch {
      return null;
    }
  }

  try {
    const raw = await c.req.text();
    const params = new URLSearchParams(raw);
    const out: Record<string, string> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  } catch {
    return null;
  }
}

async function verifyClientAuth(
  env: Env,
  clientId: string,
  providedSecret: string | undefined,
): Promise<boolean> {
  const raw = await env.CACHE.get(`${CLIENT_KV_PREFIX}${clientId}`, "text");
  if (!raw) {
    // CIMD / public client that was not stored in KV (no secret required).
    return true;
  }
  let client: RegisteredClient;
  try {
    client = JSON.parse(raw) as RegisteredClient;
  } catch {
    return false;
  }
  if (client.token_endpoint_auth_method === "none" || !client.client_secret_hash) {
    return true;
  }
  if (!providedSecret) return false;
  const providedHash = await sha256Hex(providedSecret);
  return constantTimeEqual(providedHash, client.client_secret_hash);
}

function renderHtmlPage(
  c: Context<AppEnv>,
  html: string,
  status: 200 | 400 | 401 | 429 | 503 = 200,
) {
  // Note: deliberately omit `form-action 'self'` because Chromium enforces
  // `form-action` on cross-origin 302 redirects after a form POST, which
  // silently blocks the OAuth redirect back to chatgpt.com.
  c.header(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  );
  c.header("X-Frame-Options", "DENY");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "no-referrer");
  c.header("Cache-Control", "no-store");
  return c.html(html, status);
}

function renderErrorHtml(title: string, message: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} · web-fetch</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: #f7f5f0; color: #2c2a27; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
  main { width: 100%; max-width: 400px; background: #fff; border: 1px solid #e6e1d8; border-radius: 14px; padding: 28px; }
  h1 { margin: 0 0 10px; font-size: 18px; font-weight: 600; }
  p { margin: 0; font-size: 14px; line-height: 1.6; color: #6b655c; word-break: break-word; }
</style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
}

function renderAuthorizeHtml(opts: {
  clientName: string;
  redirectHost: string;
  scope: string;
  txToken: string;
  usesCustomPasscode: boolean;
  errorMessage?: string;
}): string {
  const placeholder = opts.usesCustomPasscode ? "输入授权口令" : "粘贴你的 API Key";
  const errorBlock = opts.errorMessage
    ? `<p class="err">${escapeHtml(opts.errorMessage)}</p>`
    : "";

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权连接 · web-fetch</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: #f7f5f0; color: #2c2a27; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
  main { width: 100%; max-width: 400px; background: #fff; border: 1px solid #e6e1d8; border-radius: 14px; padding: 28px; }
  .tag { display: inline-block; font-size: 12px; color: #4a5d52; background: #eef2ef; border-radius: 999px; padding: 3px 10px; margin-bottom: 14px; }
  h1 { margin: 0 0 8px; font-size: 19px; font-weight: 600; letter-spacing: -0.01em; }
  .meta { margin: 0 0 20px; font-size: 13px; line-height: 1.6; color: #6b655c; }
  .meta strong { color: #2c2a27; font-weight: 500; }
  label { display: block; font-size: 13px; color: #524d46; margin-bottom: 6px; }
  input[type="password"] { width: 100%; height: 42px; padding: 0 12px; border: 1px solid #d8d2c7; border-radius: 9px; font-size: 14px; color: #2c2a27; background: #fcfbf8; outline: none; }
  input[type="password"]:focus { border-color: #4a5d52; background: #fff; }
  .err { margin: 10px 0 0; font-size: 13px; color: #a63d3d; }
  .actions { display: flex; gap: 10px; margin-top: 18px; }
  button { flex: 1; height: 42px; border-radius: 9px; font-size: 14px; font-weight: 500; cursor: pointer; border: 1px solid transparent; }
  .primary { background: #4a5d52; color: #fff; }
  .primary:hover { background: #3d4e44; }
  .ghost { flex: 0 0 92px; background: #fff; color: #6b655c; border-color: #dfd9ce; }
  .ghost:hover { background: #f7f5f0; }
</style>
</head>
<body>
  <main>
    <span class="tag">web-fetch MCP</span>
    <h1>授权 ${escapeHtml(opts.clientName)} 访问</h1>
    <p class="meta">回调目标：<strong>${escapeHtml(opts.redirectHost)}</strong><br>权限范围：<strong>${escapeHtml(opts.scope)}</strong></p>
    <form method="post" action="/oauth/authorize" autocomplete="off">
      <input type="hidden" name="tx" value="${escapeHtml(opts.txToken)}">
      <label for="passcode">访问口令</label>
      <input id="passcode" name="passcode" type="password" placeholder="${escapeHtml(placeholder)}" autofocus>
      ${errorBlock}
      <div class="actions">
        <button type="submit" name="action" value="allow" class="primary">允许连接</button>
        <button type="submit" name="action" value="deny" class="ghost">取消</button>
      </div>
    </form>
  </main>
</body>
</html>`;
}

export function registerOAuthRoutes(app: Hono<AppEnv>): void {
  // -------------------------------------------------------------------------
  // Discovery metadata (RFC 9728 + RFC 8414)
  // -------------------------------------------------------------------------

  const protectedResourceHandler = (c: Context<AppEnv>) => {
    if (!isOAuthEnabled(c.env)) {
      return c.json({ error: "OAuth is not configured on this Worker", status: 404 }, 404);
    }
    const origin = getOrigin(c);
    return c.json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ["header"],
      scopes_supported: [...DEFAULT_OAUTH_SCOPES],
      resource_name: "web-fetch",
    });
  };

  app.get("/.well-known/oauth-protected-resource", protectedResourceHandler);
  app.get("/.well-known/oauth-protected-resource/mcp", protectedResourceHandler);

  const authServerMetadataHandler = (c: Context<AppEnv>) => {
    if (!isOAuthEnabled(c.env)) {
      return c.json({ error: "OAuth is not configured on this Worker", status: 404 }, 404);
    }
    const origin = getOrigin(c);
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: [
        "none",
        "client_secret_post",
        "client_secret_basic",
      ],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: [...DEFAULT_OAUTH_SCOPES],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    });
  };

  app.get("/.well-known/oauth-authorization-server", authServerMetadataHandler);
  app.get("/.well-known/openid-configuration", authServerMetadataHandler);

  // -------------------------------------------------------------------------
  // Dynamic Client Registration (RFC 7591)
  // -------------------------------------------------------------------------

  app.post("/oauth/register", async (c) => {
    if (!isOAuthEnabled(c.env)) {
      return oauthError(c, "temporarily_unavailable", "OAuth is not configured on this Worker", 503);
    }

    if (!(await checkIpRateLimit(c, "oauth_reg", REGISTER_RATE_LIMIT))) {
      return oauthError(c, "too_many_requests", "Registration rate limit exceeded", 429);
    }

    let body: Record<string, unknown>;
    try {
      body = await c.req.json<Record<string, unknown>>();
    } catch {
      return oauthError(c, "invalid_client_metadata", "Request body must be valid JSON");
    }

    const rawRedirects = body.redirect_uris;
    if (!Array.isArray(rawRedirects) || rawRedirects.length === 0 || rawRedirects.length > 10) {
      return oauthError(
        c,
        "invalid_redirect_uri",
        "redirect_uris must be a non-empty array (max 10 entries)",
      );
    }

    const redirectUris: string[] = [];
    for (const entry of rawRedirects) {
      if (typeof entry !== "string" || !isAllowedRedirectUri(c.env, entry)) {
        return oauthError(
          c,
          "invalid_redirect_uri",
          `Redirect URI is not allowed: ${String(entry)}`,
        );
      }
      redirectUris.push(entry);
    }

    const rawAuthMethod =
      typeof body.token_endpoint_auth_method === "string"
        ? body.token_endpoint_auth_method
        : "none";
    if (
      rawAuthMethod !== "none" &&
      rawAuthMethod !== "client_secret_post" &&
      rawAuthMethod !== "client_secret_basic"
    ) {
      return oauthError(
        c,
        "invalid_client_metadata",
        `Unsupported token_endpoint_auth_method: ${rawAuthMethod}`,
      );
    }

    const clientName =
      typeof body.client_name === "string" && body.client_name.trim()
        ? body.client_name.trim().slice(0, 100)
        : "MCP Client";

    const clientId = `wf_cli_${randomHex(16)}`;
    const now = Math.floor(Date.now() / 1000);
    let clientSecret: string | undefined;
    let clientSecretHash: string | undefined;

    if (rawAuthMethod !== "none") {
      clientSecret = `wf_cs_${randomHex(24)}`;
      clientSecretHash = await sha256Hex(clientSecret);
    }

    const record: RegisteredClient = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: rawAuthMethod,
      ...(clientSecretHash ? { client_secret_hash: clientSecretHash } : {}),
      created_at: now,
    };

    await c.env.CACHE.put(`${CLIENT_KV_PREFIX}${clientId}`, JSON.stringify(record));

    c.header("Cache-Control", "no-store");
    return c.json(
      {
        client_id: clientId,
        client_id_issued_at: now,
        client_name: clientName,
        redirect_uris: redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: rawAuthMethod,
        ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
      },
      201,
    );
  });

  // -------------------------------------------------------------------------
  // Authorization endpoint (GET consent page, POST approve/deny)
  // -------------------------------------------------------------------------

  app.get("/oauth/authorize", async (c) => {
    if (!isOAuthEnabled(c.env)) {
      return renderHtmlPage(
        c,
        renderErrorHtml("未启用 OAuth", "此 Worker 尚未配置 OAUTH_SIGNING_KEY。"),
        503,
      );
    }

    const origin = getOrigin(c);
    const responseType = c.req.query("response_type") ?? "";
    const clientId = c.req.query("client_id") ?? "";
    const redirectUri = c.req.query("redirect_uri") ?? "";
    const codeChallenge = c.req.query("code_challenge") ?? "";
    const codeChallengeMethod = c.req.query("code_challenge_method") ?? "";
    const state = c.req.query("state") ?? "";
    const scope = normalizeScope(c.req.query("scope"));
    const rawResource = c.req.query("resource")?.trim();

    if (!clientId || !redirectUri) {
      return renderHtmlPage(
        c,
        renderErrorHtml("请求参数不完整", "缺少 client_id 或 redirect_uri。"),
        400,
      );
    }

    if (!isAllowedRedirectUri(c.env, redirectUri)) {
      return renderHtmlPage(
        c,
        renderErrorHtml("回调地址未授权", "该 redirect_uri 不在允许的白名单内。"),
        400,
      );
    }

    const client = await resolveClient(c.env, clientId);
    if (!client || !client.redirect_uris.includes(redirectUri)) {
      return renderHtmlPage(
        c,
        renderErrorHtml("客户端校验失败", "未知的 client_id，或 redirect_uri 与客户端注册记录不一致。"),
        400,
      );
    }

    // From this point on, redirect_uri is trusted and errors redirect back to the client.
    if (responseType !== "code") {
      return redirectWithParams(c, redirectUri, {
        error: "unsupported_response_type",
        error_description: "Only response_type=code is supported",
        state,
        iss: origin,
      });
    }

    if (
      codeChallengeMethod !== "S256" ||
      codeChallenge.length < 43 ||
      codeChallenge.length > 128 ||
      !/^[A-Za-z0-9_-]+$/.test(codeChallenge)
    ) {
      return redirectWithParams(c, redirectUri, {
        error: "invalid_request",
        error_description: "PKCE with code_challenge_method=S256 is required",
        state,
        iss: origin,
      });
    }

    if (!isValidResourceForOrigin(rawResource, origin)) {
      return redirectWithParams(c, redirectUri, {
        error: "invalid_target",
        error_description: "Requested resource does not match this MCP server",
        state,
        iss: origin,
      });
    }

    const resource = rawResource ? rawResource.replace(/\/+$/, "") : `${origin}/mcp`;
    const txClaims: OAuthTxClaims = {
      typ: "tx",
      cid: client.client_id,
      cname: client.client_name,
      redirect_uri: redirectUri,
      code_challenge: codeChallenge,
      state,
      scope,
      resource,
      exp: Math.floor(Date.now() / 1000) + TX_TOKEN_TTL_SECONDS,
    };

    const txToken = await signPayload(
      c.env.OAUTH_SIGNING_KEY!.trim(),
      TX_TOKEN_PREFIX,
      txClaims,
    );

    return renderHtmlPage(
      c,
      renderAuthorizeHtml({
        clientName: client.client_name,
        redirectHost: new URL(redirectUri).host,
        scope,
        txToken,
        usesCustomPasscode: Boolean(c.env.OAUTH_PASSCODE?.trim()),
      }),
      200,
    );
  });

  app.post("/oauth/authorize", async (c) => {
    if (!isOAuthEnabled(c.env)) {
      return renderHtmlPage(
        c,
        renderErrorHtml("未启用 OAuth", "此 Worker 尚未配置 OAUTH_SIGNING_KEY。"),
        503,
      );
    }

    if (!(await checkIpRateLimit(c, "oauth_auth", AUTHORIZE_RATE_LIMIT))) {
      return renderHtmlPage(
        c,
        renderErrorHtml("尝试次数过多", "请一分钟后再试。"),
        429,
      );
    }

    const rawText = await c.req.text();
    const form = new URLSearchParams(rawText);
    const txToken = form.get("tx") ?? "";
    const action = form.get("action") ?? "allow";
    const passcode = form.get("passcode") ?? "";

    const secret = c.env.OAUTH_SIGNING_KEY!.trim();
    const tx = await verifySignedPayload<OAuthTxClaims>(secret, TX_TOKEN_PREFIX, txToken);
    const now = Math.floor(Date.now() / 1000);
    if (!tx || tx.typ !== "tx" || typeof tx.exp !== "number" || tx.exp <= now) {
      return renderHtmlPage(
        c,
        renderErrorHtml("授权会话已过期", "请返回客户端重新发起连接。"),
        400,
      );
    }

    const origin = getOrigin(c);

    if (action === "deny") {
      return redirectWithParams(c, tx.redirect_uri, {
        error: "access_denied",
        error_description: "The owner denied the authorization request",
        state: tx.state,
        iss: origin,
      });
    }

    if (!(await verifyOwnerPasscode(c.env, passcode))) {
      const refreshedTx = await signPayload(secret, TX_TOKEN_PREFIX, {
        ...tx,
        exp: now + TX_TOKEN_TTL_SECONDS,
      });
      return renderHtmlPage(
        c,
        renderAuthorizeHtml({
          clientName: tx.cname,
          redirectHost: new URL(tx.redirect_uri).host,
          scope: tx.scope,
          txToken: refreshedTx,
          usesCustomPasscode: Boolean(c.env.OAUTH_PASSCODE?.trim()),
          errorMessage: "口令不对，请重新输入。",
        }),
        401,
      );
    }

    const code = randomHex(32);
    const stored: StoredAuthCode = {
      client_id: tx.cid,
      redirect_uri: tx.redirect_uri,
      code_challenge: tx.code_challenge,
      scope: tx.scope,
      resource: tx.resource,
      created_at: now,
    };
    await c.env.CACHE.put(`${CODE_KV_PREFIX}${code}`, JSON.stringify(stored), {
      expirationTtl: AUTH_CODE_TTL_SECONDS,
    });

    return redirectWithParams(c, tx.redirect_uri, {
      code,
      state: tx.state,
      iss: origin,
    });
  });

  // -------------------------------------------------------------------------
  // Token endpoint (authorization_code + PKCE S256, and refresh_token)
  // -------------------------------------------------------------------------

  app.post("/oauth/token", async (c) => {
    if (!isOAuthEnabled(c.env)) {
      return oauthError(c, "temporarily_unavailable", "OAuth is not configured on this Worker", 503);
    }

    const body = await parseTokenBody(c);
    if (!body) {
      return oauthError(c, "invalid_request", "Malformed token request body");
    }

    const basic = parseBasicAuth(c.req.header("Authorization"));
    const clientId = (basic?.clientId ?? body.client_id ?? "").trim();
    const clientSecret = basic?.clientSecret ?? body.client_secret;
    const grantType = (body.grant_type ?? "").trim();
    const origin = getOrigin(c);

    if (grantType === "authorization_code") {
      const code = (body.code ?? "").trim();
      const redirectUri = (body.redirect_uri ?? "").trim();
      const codeVerifier = (body.code_verifier ?? "").trim();

      if (!code || !redirectUri || !codeVerifier || !clientId) {
        return oauthError(
          c,
          "invalid_request",
          "authorization_code grant requires code, redirect_uri, code_verifier, and client_id",
        );
      }

      const kvKey = `${CODE_KV_PREFIX}${code}`;
      const rawCode = await c.env.CACHE.get(kvKey, "text");
      if (!rawCode) {
        return oauthError(c, "invalid_grant", "Authorization code is invalid or expired");
      }

      // Consume immediately so codes are strictly single-use.
      await c.env.CACHE.delete(kvKey);

      let stored: StoredAuthCode;
      try {
        stored = JSON.parse(rawCode) as StoredAuthCode;
      } catch {
        return oauthError(c, "invalid_grant", "Authorization code is invalid");
      }

      if (stored.client_id !== clientId || stored.redirect_uri !== redirectUri) {
        return oauthError(c, "invalid_grant", "Client ID or redirect URI mismatch");
      }

      if (!(await verifyClientAuth(c.env, clientId, clientSecret))) {
        return oauthError(c, "invalid_client", "Client authentication failed", 401);
      }

      if (!(await verifyPkceS256(codeVerifier, stored.code_challenge))) {
        return oauthError(c, "invalid_grant", "PKCE verification failed");
      }

      const reqResource = body.resource?.trim();
      if (reqResource && !isValidResourceForOrigin(reqResource, origin)) {
        return oauthError(c, "invalid_target", "Requested resource does not match this server");
      }

      const minted = await mintOAuthTokens(c.env, {
        clientId,
        audience: stored.resource,
        scope: stored.scope,
      });

      c.header("Cache-Control", "no-store");
      c.header("Pragma", "no-cache");
      return c.json({
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: minted.expires_in,
        refresh_token: minted.refresh_token,
        scope: minted.scope,
      });
    }

    if (grantType === "refresh_token") {
      const refreshToken = (body.refresh_token ?? "").trim();
      if (!refreshToken) {
        return oauthError(c, "invalid_request", "Missing refresh_token");
      }

      const claims = await verifyOAuthRefreshToken(c.env, refreshToken, origin);
      if (!claims) {
        return oauthError(c, "invalid_grant", "Refresh token is invalid or expired");
      }

      if (clientId && clientId !== claims.cid) {
        return oauthError(c, "invalid_grant", "Client ID mismatch");
      }

      const effectiveClientId = clientId || claims.cid;
      if (!(await verifyClientAuth(c.env, effectiveClientId, clientSecret))) {
        return oauthError(c, "invalid_client", "Client authentication failed", 401);
      }

      const minted = await mintOAuthTokens(c.env, {
        clientId: claims.cid,
        audience: claims.aud,
        scope: claims.scope,
      });

      c.header("Cache-Control", "no-store");
      c.header("Pragma", "no-cache");
      return c.json({
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: minted.expires_in,
        refresh_token: minted.refresh_token,
        scope: minted.scope,
      });
    }

    return oauthError(
      c,
      "unsupported_grant_type",
      "Supported grant types are authorization_code and refresh_token",
    );
  });
}
