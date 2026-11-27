import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createApp } from "../src/app.ts";
import { clearJWKSCacheForTests } from "../src/jwks.ts";
import type { Env, XWorkmateProfile } from "../src/types.ts";

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function generateEd25519Keypair() {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, x: pubJwk.x! };
}

async function signJWT(
  privateKey: CryptoKey,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid })));
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(`${header}.${payload}`)),
  );
  return `${header}.${payload}.${toBase64Url(sig)}`;
}

function createFakeDONamespace(): DurableObjectNamespace {
  const profiles = new Map<string, XWorkmateProfile>();
  const credsByUserTenant = new Map<string, { credentialUuid: string; token: string; userId: string; tenantId: string }>();
  const credsByToken = new Map<string, { credentialUuid: string; token: string; userId: string; tenantId: string }>();

  const stub = {
    async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      const method = init?.method ?? (input instanceof Request ? input.method : "GET");

      if (url.pathname === "/ping" && method === "GET") {
        return Response.json({ ok: true, storage: "durable-object-sqlite" });
      }
      if (url.pathname === "/profile" && method === "GET") {
        const key = `${url.searchParams.get("tenantId")}|${url.searchParams.get("userId")}|${url.searchParams.get("scope")}`;
        return Response.json({ profile: profiles.get(key) ?? null });
      }
      if (url.pathname === "/profile" && method === "PUT") {
        const profile = JSON.parse(String(init?.body ?? "{}")) as XWorkmateProfile;
        const key = `${profile.tenantId}|${profile.userId}|${profile.scope}`;
        profiles.set(key, profile);
        return Response.json({ profile });
      }
      if (url.pathname === "/credentials/issue" && method === "POST") {
        const { userId, tenantId } = JSON.parse(String(init?.body ?? "{}")) as { userId: string; tenantId: string };
        const key = `${userId}|${tenantId}`;
        const existing = credsByUserTenant.get(key);
        if (existing) {
          credsByToken.delete(existing.token);
        }
        const credentialUuid = existing?.credentialUuid ?? crypto.randomUUID();
        const token = `xwm_${toBase64Url(crypto.getRandomValues(new Uint8Array(24)))}`;
        const record = { credentialUuid, token, userId, tenantId };
        credsByUserTenant.set(key, record);
        credsByToken.set(token, record);
        return Response.json({ credentialUuid, token });
      }
      if (url.pathname === "/credentials/introspect" && method === "POST") {
        const { token } = JSON.parse(String(init?.body ?? "{}")) as { token: string };
        const rec = credsByToken.get(token);
        if (!rec) return Response.json({ active: false });
        return Response.json({
          active: true,
          accountId: rec.userId,
          tenantId: rec.tenantId,
          credentialId: rec.credentialUuid,
          status: "active",
        });
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    },
  } as unknown as DurableObjectStub;

  return {
    idFromName: (name: string) => ({ toString: () => name }) as unknown as DurableObjectId,
    get: () => stub,
  } as unknown as DurableObjectNamespace;
}

describe("xworkmate-profile-bridge-edge worker", () => {
  it("serves /healthz and /readyz", async () => {
    const app = createApp();
    const env: Env = { XWORKMATE_PROFILES: createFakeDONamespace() };

    const health = await app.request("http://localhost/healthz", {}, env);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), {
      status: "ok",
      runtime: "cloudflare-worker",
      service: "xworkmate-profile-bridge",
    });

    const ready = await app.request("http://localhost/readyz", {}, env);
    assert.equal(ready.status, 200);
    assert.deepEqual(await ready.json(), {
      status: "ready",
      storage: "durable-object-sqlite",
    });
  });

  it("enforces JWT auth, rejects forbidden plaintext fields, syncs credentials, introspects, and calls Vault KV v2", async () => {
    clearJWKSCacheForTests();
    const { privateKey, x } = await generateEd25519Keypair();
    const vaultStore = new Map<string, Record<string, string>>();

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/.well-known/jwks.json")) {
        return Response.json({
          keys: [{ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig", kid: "k1", x }],
        });
      }
      if (url.includes("/v1/secret/data/")) {
        const path = url.split("/v1/secret/data/")[1];
        const method = init?.method ?? "GET";
        if (method === "GET") {
          const data = vaultStore.get(path);
          if (!data) return new Response("not found", { status: 404 });
          return Response.json({ data: { data } });
        }
        if (method === "POST") {
          const body = JSON.parse(String(init?.body ?? "{}")) as { data: Record<string, string> };
          vaultStore.set(path, body.data);
          return Response.json({ data: { version: 1 } });
        }
      }
      if (url.includes("/v1/secret/metadata/") && init?.method === "DELETE") {
        const path = url.split("/v1/secret/metadata/")[1];
        vaultStore.delete(path);
        return new Response(null, { status: 204 });
      }
      return new Response("not found", { status: 404 });
    };

    const app = createApp({ fetcher: mockFetch });
    const env: Env = {
      XWORKMATE_PROFILES: createFakeDONamespace(),
      ACCOUNTS_JWKS_URL: "https://accounts.svc.plus/.well-known/jwks.json",
      XWORKMATE_VAULT_URL: "https://vault.svc.plus",
      XWORKMATE_VAULT_TOKEN: "vault-tok",
      INTERNAL_SERVICE_TOKEN: "internal-tok-999",
    };

    // Missing token -> 401
    const unauth = await app.request("http://localhost/api/auth/xworkmate/profile", {}, env);
    assert.equal(unauth.status, 401);

    const jwt = await signJWT(privateKey, "k1", {
      user_id: "user-edge-1",
      email: "edge@example.com",
      roles: ["admin"],
      exp: Math.floor(Date.now() / 1000) + 3600,
    });

    // Forbidden plaintext token field -> 400
    const badPut = await app.request(
      "http://localhost/api/auth/xworkmate/profile",
      {
        method: "PUT",
        headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
        body: JSON.stringify({ profile: { BRIDGE_SERVER_URL: "https://bridge.svc.plus", vaultToken: "nope" } }),
      },
      env,
    );
    assert.equal(badPut.status, 400);

    // Valid PUT profile
    const okPut = await app.request(
      "http://localhost/api/auth/xworkmate/profile",
      {
        method: "PUT",
        headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
        body: JSON.stringify({ profile: { BRIDGE_SERVER_URL: "https://bridge.svc.plus" } }),
      },
      env,
    );
    assert.equal(okPut.status, 200);

    // Sync issues bridge credential
    const syncRes = await app.request(
      "http://localhost/api/auth/xworkmate/profile/sync",
      { headers: { Authorization: `Bearer ${jwt}` } },
      env,
    );
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { BRIDGE_AUTH_TOKEN: string; BRIDGE_SERVER_URL: string };
    assert.equal(syncBody.BRIDGE_SERVER_URL, "https://bridge.svc.plus");
    assert.ok(syncBody.BRIDGE_AUTH_TOKEN.startsWith("xwm_"));

    // Introspect
    const introRes = await app.request(
      "http://localhost/api/internal/bridge/credentials/introspect",
      {
        method: "POST",
        headers: {
          "X-Internal-Service-Token": "internal-tok-999",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ token: syncBody.BRIDGE_AUTH_TOKEN }),
      },
      env,
    );
    assert.equal(introRes.status, 200);
    const introBody = (await introRes.json()) as { active: boolean; accountId: string };
    assert.equal(introBody.active, true);
    assert.equal(introBody.accountId, "user-edge-1");

    // Secrets PUT / GET / DELETE via Vault HTTP
    const putSec = await app.request(
      "http://localhost/api/auth/xworkmate/secrets/bridge_auth_token",
      {
        method: "PUT",
        headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
        body: JSON.stringify({ value: "secret-bridge-val" }),
      },
      env,
    );
    assert.equal(putSec.status, 200);

    const getSec = await app.request(
      "http://localhost/api/auth/xworkmate/secrets",
      { headers: { Authorization: `Bearer ${jwt}` } },
      env,
    );
    assert.equal(getSec.status, 200);
    const secBody = (await getSec.json()) as { tokenConfigured: { bridge: boolean }; vaultBackendEnabled: boolean };
    assert.equal(secBody.vaultBackendEnabled, true);
    assert.equal(secBody.tokenConfigured.bridge, true);

    const delSec = await app.request(
      "http://localhost/api/auth/xworkmate/secrets/bridge_auth_token",
      { method: "DELETE", headers: { Authorization: `Bearer ${jwt}` } },
      env,
    );
    assert.equal(delSec.status, 200);
  });
});
