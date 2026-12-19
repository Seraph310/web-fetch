import { afterEach, describe, expect, it, vi } from "vitest";
import app from "../src/index.js";
import { base64UrlEncodeBytes } from "../src/lib/oauth.js";
import { baseEnv, dnsResponse } from "./helpers.js";
import type { Env } from "../src/types.js";

const SIGNING_KEY = "a".repeat(64);
const CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect";

function oauthEnv(overrides: Partial<Env> = {}): Env {
  return baseEnv({
    OAUTH_SIGNING_KEY: SIGNING_KEY,
    ...overrides,
  });
}

async function makePkce(verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_len") {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = base64UrlEncodeBytes(new Uint8Array(digest));
  return { verifier, challenge };
}

function extractHiddenTx(html: string): string {
  const m = html.match(/name="tx"\s+value="([^"]+)"/);
  if (!m?.[1]) throw new Error("tx input not found in authorize HTML");
  return m[1];
}

async function registerClient(
  env: Env,
  body: Record<string, unknown> = {
    client_name: "ChatGPT",
    redirect_uris: [CHATGPT_REDIRECT],
    token_endpoint_auth_method: "none",
  },
) {
  return app.fetch(
    new Request("http://localhost/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
    env,
  );
}

describe("OAuth 2.1 disabled by default", () => {
  it("hides discovery endpoints and omits resource_metadata when OAUTH_SIGNING_KEY is unset", async () => {
    const env = baseEnv();
    const pr = await app.fetch(new Request("http://localhost/.well-known/oauth-protected-resource"), env);
    expect(pr.status).toBe(404);

    const reg = await registerClient(env);
    expect(reg.status).toBe(503);

    const unauth = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toBe('Bearer realm="web-fetch"');

    const health = await app.fetch(new Request("http://localhost/health"), env);
    const hBody = await health.json<{ capabilities: { oauth: boolean } }>();
    expect(hBody.capabilities.oauth).toBe(false);
  });
});

describe("OAuth 2.1 discovery & DCR", () => {
  it("exposes RFC 9728, RFC 8414, and WWW-Authenticate resource_metadata", async () => {
    const env = oauthEnv();

    for (const path of [
      "/.well-known/oauth-protected-resource",
      "/.well-known/oauth-protected-resource/mcp",
    ]) {
      const res = await app.fetch(new Request(`http://localhost${path}`), env);
      expect(res.status).toBe(200);
      const body = await res.json<Record<string, unknown>>();
      expect(body.resource).toBe("http://localhost/mcp");
      expect(body.authorization_servers).toEqual(["http://localhost"]);
    }

    const asRes = await app.fetch(
      new Request("http://localhost/.well-known/oauth-authorization-server"),
      env,
    );
    expect(asRes.status).toBe(200);
    const asBody = await asRes.json<Record<string, unknown>>();
    expect(asBody.issuer).toBe("http://localhost");
    expect(asBody.authorization_endpoint).toBe("http://localhost/oauth/authorize");
    expect(asBody.token_endpoint).toBe("http://localhost/oauth/token");
    expect(asBody.registration_endpoint).toBe("http://localhost/oauth/register");
    expect(asBody.code_challenge_methods_supported).toEqual(["S256"]);
    expect(asBody.authorization_response_iss_parameter_supported).toBe(true);
    expect(asBody.client_id_metadata_document_supported).toBe(true);

    const unauth = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toContain(
      'resource_metadata="http://localhost/.well-known/oauth-protected-resource"',
    );

    const health = await app.fetch(new Request("http://localhost/health"), env);
    const hBody = await health.json<{ capabilities: { oauth: boolean } }>();
    expect(hBody.capabilities.oauth).toBe(true);
  });

  it("rejects untrusted redirect URIs during dynamic registration", async () => {
    const env = oauthEnv();
    const res = await registerClient(env, {
      client_name: "Evil",
      redirect_uris: ["https://evil.example/callback"],
    });
    expect(res.status).toBe(400);
    const body = await res.json<{ error: string }>();
    expect(body.error).toBe("invalid_redirect_uri");
  });
});

describe("OAuth 2.1 full authorization_code + PKCE + refresh + MCP flow", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("completes DCR -> authorize -> token -> MCP call -> refresh -> key rotation revocation", async () => {
    const env = oauthEnv();

    // 1. Dynamic client registration
    const regRes = await registerClient(env);
    expect(regRes.status).toBe(201);
    const reg = await regRes.json<{ client_id: string }>();
    expect(reg.client_id).toMatch(/^wf_cli_/);

    // 2. GET /oauth/authorize
    const { verifier, challenge } = await makePkce();
    const authUrl = new URL("http://localhost/oauth/authorize");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", reg.client_id);
    authUrl.searchParams.set("redirect_uri", CHATGPT_REDIRECT);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", "xyz-state");
    authUrl.searchParams.set("scope", "mcp:tools offline_access");
    authUrl.searchParams.set("resource", "http://localhost/mcp");

    const getAuth = await app.fetch(new Request(authUrl.toString()), env);
    expect(getAuth.status).toBe(200);
    expect(getAuth.headers.get("X-Frame-Options")).toBe("DENY");
    expect(getAuth.headers.get("Content-Security-Policy")).not.toContain("form-action");
    const html = await getAuth.text();
    expect(html).toContain("ChatGPT");
    const tx = extractHiddenTx(html);

    // 3. Wrong passcode is rejected with 401
    const badPost = await app.fetch(
      new Request("http://localhost/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tx, action: "allow", passcode: "wrong-passcode" }).toString(),
      }),
      env,
    );
    expect(badPost.status).toBe(401);
    const retryTx = extractHiddenTx(await badPost.text());

    // 4. Deny redirects back with access_denied + iss
    const denyPost = await app.fetch(
      new Request("http://localhost/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tx: retryTx, action: "deny" }).toString(),
      }),
      env,
    );
    expect(denyPost.status).toBe(302);
    const denyLoc = new URL(denyPost.headers.get("Location")!);
    expect(denyLoc.searchParams.get("error")).toBe("access_denied");
    expect(denyLoc.searchParams.get("state")).toBe("xyz-state");
    expect(denyLoc.searchParams.get("iss")).toBe("http://localhost");

    // 5. Approve with valid API_KEYS fallback passcode -> 302 with code + state + iss
    const approvePost = await app.fetch(
      new Request("http://localhost/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tx: retryTx, action: "allow", passcode: "valid-key" }).toString(),
      }),
      env,
    );
    expect(approvePost.status).toBe(302);
    const approveLoc = new URL(approvePost.headers.get("Location")!);
    expect(approveLoc.origin + approveLoc.pathname).toBe(CHATGPT_REDIRECT);
    const code = approveLoc.searchParams.get("code")!;
    expect(code).toMatch(/^[0-9a-f]{64}$/);
    expect(approveLoc.searchParams.get("state")).toBe("xyz-state");
    expect(approveLoc.searchParams.get("iss")).toBe("http://localhost");

    // 6. Exchange authorization code with valid PKCE verifier
    const tokenRes = await app.fetch(
      new Request("http://localhost/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: CHATGPT_REDIRECT,
          client_id: reg.client_id,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.headers.get("Cache-Control")).toBe("no-store");
    const tokens = await tokenRes.json<{
      access_token: string;
      token_type: string;
      expires_in: number;
      refresh_token: string;
      scope: string;
    }>();
    expect(tokens.token_type).toBe("Bearer");
    expect(tokens.access_token.startsWith("wf_at.")).toBe(true);
    expect(tokens.refresh_token.startsWith("wf_rt.")).toBe(true);
    expect(tokens.expires_in).toBe(3600);

    // 7. Reusing the same authorization code fails (strict one-time use)
    const replayRes = await app.fetch(
      new Request("http://localhost/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: CHATGPT_REDIRECT,
          client_id: reg.client_id,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    expect(replayRes.status).toBe(400);

    // 8. Access /mcp using the OAuth access_token
    const mcpRes = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    expect(mcpRes.status).toBe(200);
    const mcpBody = await mcpRes.json<{ result: { tools: Array<{ name: string }> } }>();
    expect(mcpBody.result.tools.map((t) => t.name)).toContain("web_fetch");

    // 9. Refresh token cannot be used directly as an access token, nor can a tampered access token
    const rtAsBearer = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.refresh_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      }),
      env,
    );
    expect(rtAsBearer.status).toBe(401);

    const tampered = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}x`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
      }),
      env,
    );
    expect(tampered.status).toBe(401);

    // 10. Refresh token mints a new access token that works against /mcp
    const refreshRes = await app.fetch(
      new Request("http://localhost/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token,
          client_id: reg.client_id,
        }).toString(),
      }),
      env,
    );
    expect(refreshRes.status).toBe(200);
    const refreshed = await refreshRes.json<{ access_token: string; refresh_token: string }>();
    expect(refreshed.access_token).not.toBe(tokens.access_token);

    const mcpRefreshed = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${refreshed.access_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping" }),
      }),
      env,
    );
    expect(mcpRefreshed.status).toBe(200);

    // 11. Rotating OAUTH_SIGNING_KEY revokes OAuth tokens immediately while API_KEYS keeps working
    const rotatedEnv = oauthEnv({ OAUTH_SIGNING_KEY: "b".repeat(64) });
    const revokedMcp = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${refreshed.access_token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "ping" }),
      }),
      rotatedEnv,
    );
    expect(revokedMcp.status).toBe(401);

    const staticKeyStillWorks = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer valid-key",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "ping" }),
      }),
      rotatedEnv,
    );
    expect(staticKeyStillWorks.status).toBe(200);
  });

  it("supports CIMD URL client_id without dynamic registration", async () => {
    const cimdUrl = "https://chatgpt.com/oauth/client.json";
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.startsWith("https://cloudflare-dns.com")) return dnsResponse();
        if (url === cimdUrl) {
          return new Response(
            JSON.stringify({
              client_id: cimdUrl,
              client_name: "ChatGPT CIMD",
              redirect_uris: [CHATGPT_REDIRECT],
              token_endpoint_auth_method: "none",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        throw new Error(`Unexpected fetch: ${url}`);
      }),
    );

    const env = oauthEnv({ OAUTH_PASSCODE: "my-pin-999" });
    const { verifier, challenge } = await makePkce();
    const authUrl = new URL("http://localhost/oauth/authorize");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", cimdUrl);
    authUrl.searchParams.set("redirect_uri", CHATGPT_REDIRECT);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");

    const getRes = await app.fetch(new Request(authUrl.toString()), env);
    expect(getRes.status).toBe(200);
    const html = await getRes.text();
    expect(html).toContain("ChatGPT CIMD");
    const tx = extractHiddenTx(html);

    // Explicit OAUTH_PASSCODE overrides API_KEYS
    const approve = await app.fetch(
      new Request("http://localhost/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tx, action: "allow", passcode: "my-pin-999" }).toString(),
      }),
      env,
    );
    expect(approve.status).toBe(302);
    const code = new URL(approve.headers.get("Location")!).searchParams.get("code")!;

    const tokRes = await app.fetch(
      new Request("http://localhost/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: CHATGPT_REDIRECT,
          client_id: cimdUrl,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    expect(tokRes.status).toBe(200);
    const tok = await tokRes.json<{ access_token: string }>();

    const mcpRes = await app.fetch(
      new Request("http://localhost/mcp", {
        method: "POST",
        headers: { Authorization: `Bearer ${tok.access_token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(mcpRes.status).toBe(200);
  });

  it("enforces PKCE verifier match and rejects wrong verifier", async () => {
    const env = oauthEnv();
    const reg = await (await registerClient(env)).json<{ client_id: string }>();
    const { challenge } = await makePkce();

    const authUrl = new URL("http://localhost/oauth/authorize");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", reg.client_id);
    authUrl.searchParams.set("redirect_uri", CHATGPT_REDIRECT);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");

    const tx = extractHiddenTx(await (await app.fetch(new Request(authUrl.toString()), env)).text());
    const approve = await app.fetch(
      new Request("http://localhost/oauth/authorize", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ tx, action: "allow", passcode: "valid-key" }).toString(),
      }),
      env,
    );
    const code = new URL(approve.headers.get("Location")!).searchParams.get("code")!;

    const tokRes = await app.fetch(
      new Request("http://localhost/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: CHATGPT_REDIRECT,
          client_id: reg.client_id,
          code_verifier: "wrong-verifier-that-is-still-long-enough-to-pass-length-check-12345",
        }).toString(),
      }),
      env,
    );
    expect(tokRes.status).toBe(400);
    const err = await tokRes.json<{ error: string }>();
    expect(err.error).toBe("invalid_grant");
  });

  it("falls back to verified ChatGPT CIMD profile when upstream client.json returns 403", async () => {
    const cimdUrl = "https://chatgpt.com/oauth/client.json";
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.startsWith("https://cloudflare-dns.com")) return dnsResponse();
        if (url === cimdUrl) {
          return new Response("Forbidden", { status: 403 });
        }
        throw new Error(`Unexpected fetch: ${url}`);
      }),
    );

    const env = oauthEnv();
    const { challenge } = await makePkce();
    const authUrl = new URL("http://localhost/oauth/authorize");
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("client_id", cimdUrl);
    authUrl.searchParams.set("redirect_uri", CHATGPT_REDIRECT);
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");

    const okRes = await app.fetch(new Request(authUrl.toString()), env);
    expect(okRes.status).toBe(200);
    expect(await okRes.text()).toContain("ChatGPT");

    // Non-ChatGPT redirect must still be rejected even with fallback
    authUrl.searchParams.set("redirect_uri", "https://claude.ai/api/mcp/auth_callback");
    const badRes = await app.fetch(new Request(authUrl.toString()), env);
    expect(badRes.status).toBe(400);
  });
});
