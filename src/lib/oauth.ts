/**
 * Minimal single-user OAuth 2.1 helpers for remote MCP clients (e.g. ChatGPT).
 *
 * Design goals:
 * - Zero external dependencies (pure Web Crypto API).
 * - Stateless HMAC-SHA256 signed access & refresh tokens so `/mcp` requests
 *   incur zero extra KV reads/writes.
 * - Instant revocation by rotating `OAUTH_SIGNING_KEY`, completely isolated
 *   from static `API_KEYS` used by CLI/desktop clients (Codex, DSH).
 * - Supports both Dynamic Client Registration (RFC 7591) and Client ID
 *   Metadata Documents (CIMD), plus RFC 9207 `iss` reflection and PKCE S256.
 */

import type { Env } from "../types.js";
import { validateUrlWithDns } from "./validate-url.js";

export const ACCESS_TOKEN_PREFIX = "wf_at.";
export const REFRESH_TOKEN_PREFIX = "wf_rt.";
export const TX_TOKEN_PREFIX = "wf_tx.";

export const ACCESS_TOKEN_TTL_SECONDS = 60 * 60; // 1 hour
export const REFRESH_TOKEN_TTL_SECONDS = 60 * 60 * 24 * 90; // 90 days
export const AUTH_CODE_TTL_SECONDS = 60 * 5; // 5 minutes
export const TX_TOKEN_TTL_SECONDS = 60 * 10; // 10 minutes

export const DEFAULT_OAUTH_SCOPES = ["mcp:tools", "offline_access"] as const;

const DEFAULT_ALLOWED_HTTPS_HOSTS = new Set([
  "chatgpt.com",
  "chat.openai.com",
  "platform.openai.com",
  "openai.com",
  "claude.ai",
  "console.anthropic.com",
]);

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);

export type OAuthTokenClaims = {
  typ: "access" | "refresh";
  sub: "owner";
  cid: string;
  aud: string;
  scope: string;
  iat: number;
  exp: number;
  jti: string;
};

export type OAuthTxClaims = {
  typ: "tx";
  cid: string;
  cname: string;
  redirect_uri: string;
  code_challenge: string;
  state: string;
  scope: string;
  resource: string;
  exp: number;
};

export type RegisteredClient = {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  token_endpoint_auth_method: "none" | "client_secret_post" | "client_secret_basic";
  client_secret_hash?: string;
  created_at: number;
};

export type StoredAuthCode = {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  scope: string;
  resource: string;
  created_at: number;
};

// ---------------------------------------------------------------------------
// Basic encoding & constant-time crypto helpers
// ---------------------------------------------------------------------------

export function isOAuthEnabled(env: Env): boolean {
  return Boolean(env.OAUTH_SIGNING_KEY?.trim());
}

/** Constant-time string comparison via SHA-256 digest XOR. */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < viewA.length; i++) {
    diff |= (viewA[i] ?? 0) ^ (viewB[i] ?? 0);
  }
  return diff === 0;
}

export function randomHex(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] as number);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlEncodeString(value: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(value));
}

export function base64UrlDecodeString(input: string): string | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return null;
  }
}

async function hmacSign(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return base64UrlEncodeBytes(new Uint8Array(sig));
}

export async function signPayload<T extends Record<string, unknown>>(
  secret: string,
  prefix: string,
  payload: T,
): Promise<string> {
  const encoded = base64UrlEncodeString(JSON.stringify(payload));
  const sig = await hmacSign(secret, `${prefix}${encoded}`);
  return `${prefix}${encoded}.${sig}`;
}

export async function verifySignedPayload<T>(
  secret: string,
  prefix: string,
  token: string,
): Promise<T | null> {
  if (!token.startsWith(prefix)) return null;
  const body = token.slice(prefix.length);
  const dot = body.indexOf(".");
  if (dot <= 0 || dot !== body.lastIndexOf(".")) return null;

  const encoded = body.slice(0, dot);
  const providedSig = body.slice(dot + 1);
  if (!encoded || !providedSig) return null;

  const expectedSig = await hmacSign(secret, `${prefix}${encoded}`);
  if (!(await constantTimeEqual(expectedSig, providedSig))) return null;

  const rawJson = base64UrlDecodeString(encoded);
  if (!rawJson) return null;
  try {
    return JSON.parse(rawJson) as T;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Token minting & verification
// ---------------------------------------------------------------------------

export async function mintOAuthTokens(
  env: Env,
  params: { clientId: string; audience: string; scope: string },
): Promise<{ access_token: string; refresh_token: string; expires_in: number; scope: string }> {
  const secret = env.OAUTH_SIGNING_KEY?.trim();
  if (!secret) throw new Error("OAUTH_SIGNING_KEY is not configured");

  const now = Math.floor(Date.now() / 1000);
  const accessClaims: OAuthTokenClaims = {
    typ: "access",
    sub: "owner",
    cid: params.clientId,
    aud: params.audience,
    scope: params.scope,
    iat: now,
    exp: now + ACCESS_TOKEN_TTL_SECONDS,
    jti: randomHex(16),
  };
  const refreshClaims: OAuthTokenClaims = {
    typ: "refresh",
    sub: "owner",
    cid: params.clientId,
    aud: params.audience,
    scope: params.scope,
    iat: now,
    exp: now + REFRESH_TOKEN_TTL_SECONDS,
    jti: randomHex(16),
  };

  const [access_token, refresh_token] = await Promise.all([
    signPayload(secret, ACCESS_TOKEN_PREFIX, accessClaims),
    signPayload(secret, REFRESH_TOKEN_PREFIX, refreshClaims),
  ]);

  return {
    access_token,
    refresh_token,
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    scope: params.scope,
  };
}

export async function verifyOAuthAccessToken(
  env: Env,
  token: string,
  expectedOrigin: string,
): Promise<OAuthTokenClaims | null> {
  const secret = env.OAUTH_SIGNING_KEY?.trim();
  if (!secret || !token.startsWith(ACCESS_TOKEN_PREFIX)) return null;

  const claims = await verifySignedPayload<OAuthTokenClaims>(secret, ACCESS_TOKEN_PREFIX, token);
  if (!claims) return null;

  const now = Math.floor(Date.now() / 1000);
  if (claims.typ !== "access" || claims.sub !== "owner") return null;
  if (typeof claims.exp !== "number" || claims.exp <= now) return null;
  if (typeof claims.cid !== "string" || !claims.cid) return null;
  if (!isValidResourceForOrigin(claims.aud, expectedOrigin)) return null;

  return claims;
}

export async function verifyOAuthRefreshToken(
  env: Env,
  token: string,
  expectedOrigin: string,
): Promise<OAuthTokenClaims | null> {
  const secret = env.OAUTH_SIGNING_KEY?.trim();
  if (!secret || !token.startsWith(REFRESH_TOKEN_PREFIX)) return null;

  const claims = await verifySignedPayload<OAuthTokenClaims>(secret, REFRESH_TOKEN_PREFIX, token);
  if (!claims) return null;

  const now = Math.floor(Date.now() / 1000);
  if (claims.typ !== "refresh" || claims.sub !== "owner") return null;
  if (typeof claims.exp !== "number" || claims.exp <= now) return null;
  if (typeof claims.cid !== "string" || !claims.cid) return null;
  if (!isValidResourceForOrigin(claims.aud, expectedOrigin)) return null;

  return claims;
}

// ---------------------------------------------------------------------------
// PKCE S256
// ---------------------------------------------------------------------------

export async function verifyPkceS256(verifier: string, expectedChallenge: string): Promise<boolean> {
  if (verifier.length < 43 || verifier.length > 128) return false;
  if (!/^[A-Za-z0-9._~-]+$/.test(verifier)) return false;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const computed = base64UrlEncodeBytes(new Uint8Array(digest));
  return constantTimeEqual(computed, expectedChallenge);
}

// ---------------------------------------------------------------------------
// Passcode verification (reuses API_KEYS unless OAUTH_PASSCODE is set)
// ---------------------------------------------------------------------------

export async function verifyOwnerPasscode(env: Env, candidate: string): Promise<boolean> {
  const trimmed = candidate.trim();
  if (!trimmed) return false;

  const explicit = env.OAUTH_PASSCODE?.trim();
  if (explicit) {
    return constantTimeEqual(explicit, trimmed);
  }

  const keys = (env.API_KEYS ?? "")
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean);
  if (keys.length === 0) return false;

  let matched = false;
  for (const key of keys) {
    if (await constantTimeEqual(key, trimmed)) {
      matched = true;
    }
  }
  return matched;
}

// ---------------------------------------------------------------------------
// Host / redirect_uri / resource / scope validation
// ---------------------------------------------------------------------------

export function allowedHttpsHosts(env: Env): Set<string> {
  const hosts = new Set(DEFAULT_ALLOWED_HTTPS_HOSTS);
  for (const raw of (env.OAUTH_ALLOWED_REDIRECT_HOSTS ?? "").split(",")) {
    const h = raw.trim().toLowerCase();
    if (h) hosts.add(h);
  }
  return hosts;
}

export function isAllowedRedirectUri(env: Env, uri: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash || parsed.username || parsed.password) return false;

  const host = parsed.hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(host)) {
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  }
  if (parsed.protocol !== "https:") return false;

  return allowedHttpsHosts(env).has(host);
}

export function isValidResourceForOrigin(resource: string | undefined, origin: string): boolean {
  if (!resource) return true;
  const norm = resource.replace(/\/+$/, "");
  const normOrigin = origin.replace(/\/+$/, "");
  return norm === normOrigin || norm === `${normOrigin}/mcp`;
}

export function normalizeScope(raw: string | undefined): string {
  const cleaned = (raw ?? "")
    .trim()
    .split(/\s+/)
    .filter((token) => /^[\x21\x23-\x5B\x5D-\x7E]{1,64}$/.test(token))
    .slice(0, 12)
    .join(" ");
  return cleaned || "mcp:tools";
}

// ---------------------------------------------------------------------------
// Client lookup (DCR in KV + CIMD over HTTPS)
// ---------------------------------------------------------------------------

export const CLIENT_KV_PREFIX = "oauth:client:";
export const CODE_KV_PREFIX = "oauth:code:";

export function isCimdClientId(env: Env, clientId: string): boolean {
  if (!clientId.startsWith("https://")) return false;
  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    return false;
  }
  if (parsed.hash || parsed.username || parsed.password) return false;
  if (!parsed.pathname || parsed.pathname === "/") return false;
  return allowedHttpsHosts(env).has(parsed.hostname.toLowerCase());
}

const CIMD_USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

const CIMD_CACHE_PREFIX = "oauth:cimd:";
const CIMD_CACHE_TTL_SECONDS = 60 * 60; // 1 hour

/**
 * Verified fallback metadata for OpenAI's official ChatGPT CIMD URLs in case
 * upstream WAF challenges Worker datacenter IPs when fetching client.json.
 * Redirect URIs remain strictly pinned to chatgpt.com and owner passcode +
 * PKCE S256 are still enforced.
 */
function knownChatGptCimdFallback(clientId: string): RegisteredClient | null {
  if (clientId === "https://chatgpt.com/oauth/client.json") {
    return {
      client_id: clientId,
      client_name: "ChatGPT",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "none",
      created_at: Math.floor(Date.now() / 1000),
    };
  }

  const m = /^https:\/\/chatgpt\.com\/oauth\/([A-Za-z0-9_-]{8,128})\/client\.json$/.exec(clientId);
  if (m?.[1]) {
    return {
      client_id: clientId,
      client_name: "ChatGPT",
      redirect_uris: [
        `https://chatgpt.com/connector/oauth/${m[1]}`,
        "https://chatgpt.com/connector_platform_oauth_redirect",
      ],
      token_endpoint_auth_method: "none",
      created_at: Math.floor(Date.now() / 1000),
    };
  }

  return null;
}

export async function resolveClient(
  env: Env,
  clientId: string,
): Promise<RegisteredClient | null> {
  if (!clientId || clientId.length > 512) return null;

  // 1. Check dynamically registered clients in KV
  const raw = await env.CACHE.get(`${CLIENT_KV_PREFIX}${clientId}`, "text");
  if (raw) {
    try {
      return JSON.parse(raw) as RegisteredClient;
    } catch {
      return null;
    }
  }

  // 2. Fallback to Client ID Metadata Document (CIMD) for trusted HTTPS client URLs
  if (!isCimdClientId(env, clientId)) return null;

  // Check cached CIMD document first
  const cachedCimd = await env.CACHE.get(`${CIMD_CACHE_PREFIX}${clientId}`, "text");
  if (cachedCimd) {
    try {
      return JSON.parse(cachedCimd) as RegisteredClient;
    } catch {
      /* ignore corrupt cache entry */
    }
  }

  const ssrfCheck = await validateUrlWithDns(clientId);
  if (!ssrfCheck.valid) return null;

  let res: Response | null = null;
  try {
    res = await fetch(clientId, {
      headers: {
        Accept: "application/json",
        "User-Agent": CIMD_USER_AGENT,
      },
      redirect: "follow",
      signal: AbortSignal.timeout(5_000),
    });
  } catch {
    res = null;
  }

  if (!res || !res.ok) {
    return knownChatGptCimdFallback(clientId);
  }

  // If redirected, ensure the final URL is still on an allowed host
  if (res.url && res.url !== clientId && !isCimdClientId(env, res.url)) {
    return null;
  }

  const text = await res.text();
  if (text.length > 32_768) return null;

  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(text) as Record<string, unknown>;
  } catch {
    return knownChatGptCimdFallback(clientId);
  }

  if (doc.client_id !== clientId) return null;
  if (!Array.isArray(doc.redirect_uris)) return null;

  const redirectUris = doc.redirect_uris.filter(
    (u): u is string => typeof u === "string" && isAllowedRedirectUri(env, u),
  );
  if (redirectUris.length === 0) return null;

  const clientName =
    typeof doc.client_name === "string" && doc.client_name.trim()
      ? doc.client_name.trim().slice(0, 100)
      : new URL(clientId).hostname;

  const resolved: RegisteredClient = {
    client_id: clientId,
    client_name: clientName,
    redirect_uris: redirectUris,
    token_endpoint_auth_method: "none",
    created_at: Math.floor(Date.now() / 1000),
  };

  try {
    await env.CACHE.put(`${CIMD_CACHE_PREFIX}${clientId}`, JSON.stringify(resolved), {
      expirationTtl: CIMD_CACHE_TTL_SECONDS,
    });
  } catch {
    /* best-effort cache */
  }

  return resolved;
}
