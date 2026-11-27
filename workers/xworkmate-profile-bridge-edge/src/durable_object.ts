import type { Env, SecretLocator, XWorkmateProfile } from "./types.ts";

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function hashCredentialToken(token: string, pepper?: string): Promise<string> {
  const encoder = new TextEncoder();
  const trimmedPepper = (pepper ?? "").trim();
  if (trimmedPepper) {
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(trimmedPepper),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(token));
    return encodeBase64Url(new Uint8Array(mac));
  }
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return encodeBase64Url(new Uint8Array(digest));
}

function generateBridgeToken(): string {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  return `xwm_${encodeBase64Url(raw)}`;
}

export class XWorkmateProfileDO {
  private readonly ctx: DurableObjectState;
  private readonly env: Env;
  private initialized = false;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }

  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS xworkmate_profiles (
        tenant_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        bridge_server_url TEXT NOT NULL DEFAULT '',
        bridge_server_origin TEXT NOT NULL DEFAULT '',
        vault_url TEXT NOT NULL DEFAULT '',
        vault_namespace TEXT NOT NULL DEFAULT '',
        vault_secret_path TEXT NOT NULL DEFAULT '',
        vault_secret_key TEXT NOT NULL DEFAULT '',
        secret_locators_json TEXT NOT NULL DEFAULT '[]',
        apisix_url TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, user_id, scope)
      );
      CREATE TABLE IF NOT EXISTS bridge_credentials (
        credential_uuid TEXT PRIMARY KEY,
        user_uuid TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        updated_at TEXT NOT NULL,
        UNIQUE (user_uuid, tenant_id)
      );
      CREATE INDEX IF NOT EXISTS idx_bridge_credentials_token_hash
        ON bridge_credentials (token_hash, status);
    `);
    this.initialized = true;
  }

  async fetch(request: Request): Promise<Response> {
    this.ensureSchema();
    const url = new URL(request.url);

    if (url.pathname === "/ping" && request.method === "GET") {
      return Response.json({ ok: true, storage: "durable-object-sqlite" });
    }

    if (url.pathname === "/profile" && request.method === "GET") {
      const tenantId = url.searchParams.get("tenantId") ?? "";
      const userId = url.searchParams.get("userId") ?? "";
      const scope = url.searchParams.get("scope") ?? "";
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT tenant_id, user_id, scope, bridge_server_url, bridge_server_origin,
                  vault_url, vault_namespace, vault_secret_path, vault_secret_key,
                  secret_locators_json, apisix_url, updated_at
           FROM xworkmate_profiles
           WHERE tenant_id = ? AND user_id = ? AND scope = ?
           LIMIT 1`,
          tenantId,
          userId,
          scope,
        )
        .toArray();
      if (rows.length === 0) {
        return Response.json({ profile: null });
      }
      const row = rows[0] as Record<string, unknown>;
      let locators: SecretLocator[] = [];
      try {
        locators = JSON.parse(String(row.secret_locators_json ?? "[]")) as SecretLocator[];
      } catch {
        locators = [];
      }
      const profile: XWorkmateProfile = {
        tenantId: String(row.tenant_id ?? ""),
        userId: String(row.user_id ?? ""),
        scope: String(row.scope ?? ""),
        BRIDGE_SERVER_URL: String(row.bridge_server_url ?? ""),
        bridgeServerOrigin: String(row.bridge_server_origin ?? ""),
        vaultUrl: String(row.vault_url ?? ""),
        vaultNamespace: String(row.vault_namespace ?? ""),
        vaultSecretPath: String(row.vault_secret_path ?? ""),
        vaultSecretKey: String(row.vault_secret_key ?? ""),
        secretLocators: locators,
        apisixUrl: String(row.apisix_url ?? ""),
        updatedAt: String(row.updated_at ?? ""),
      };
      return Response.json({ profile });
    }

    if (url.pathname === "/profile" && request.method === "PUT") {
      const profile = (await request.json()) as XWorkmateProfile;
      const now = new Date().toISOString();
      this.ctx.storage.sql.exec(
        `INSERT INTO xworkmate_profiles (
           tenant_id, user_id, scope, bridge_server_url, bridge_server_origin,
           vault_url, vault_namespace, vault_secret_path, vault_secret_key,
           secret_locators_json, apisix_url, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id, user_id, scope) DO UPDATE SET
           bridge_server_url = excluded.bridge_server_url,
           bridge_server_origin = excluded.bridge_server_origin,
           vault_url = excluded.vault_url,
           vault_namespace = excluded.vault_namespace,
           vault_secret_path = excluded.vault_secret_path,
           vault_secret_key = excluded.vault_secret_key,
           secret_locators_json = excluded.secret_locators_json,
           apisix_url = excluded.apisix_url,
           updated_at = excluded.updated_at`,
        profile.tenantId,
        profile.userId,
        profile.scope,
        profile.BRIDGE_SERVER_URL ?? "",
        profile.bridgeServerOrigin ?? "",
        profile.vaultUrl ?? "",
        profile.vaultNamespace ?? "",
        profile.vaultSecretPath ?? "",
        profile.vaultSecretKey ?? "",
        JSON.stringify(profile.secretLocators ?? []),
        profile.apisixUrl ?? "",
        now,
      );
      return Response.json({ profile: { ...profile, updatedAt: now } });
    }

    if (url.pathname === "/credentials/issue" && request.method === "POST") {
      const body = (await request.json()) as { userId: string; tenantId: string };
      const token = generateBridgeToken();
      const tokenHash = await hashCredentialToken(token, this.env.BRIDGE_CREDENTIAL_TOKEN_PEPPER);
      const tokenPrefix = token.slice(0, 8);
      const now = new Date().toISOString();

      const existing = this.ctx.storage.sql
        .exec(
          `SELECT credential_uuid FROM bridge_credentials WHERE user_uuid = ? AND tenant_id = ? LIMIT 1`,
          body.userId,
          body.tenantId,
        )
        .toArray();

      let credentialUuid: string;
      if (existing.length > 0 && existing[0]?.credential_uuid) {
        credentialUuid = String(existing[0].credential_uuid);
        this.ctx.storage.sql.exec(
          `UPDATE bridge_credentials
           SET token_hash = ?, token_prefix = ?, status = 'active', updated_at = ?
           WHERE credential_uuid = ?`,
          tokenHash,
          tokenPrefix,
          now,
          credentialUuid,
        );
      } else {
        credentialUuid = crypto.randomUUID();
        this.ctx.storage.sql.exec(
          `INSERT INTO bridge_credentials (
             credential_uuid, user_uuid, tenant_id, token_hash, token_prefix, status, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'active', ?)`,
          credentialUuid,
          body.userId,
          body.tenantId,
          tokenHash,
          tokenPrefix,
          now,
        );
      }
      return Response.json({ credentialUuid, token });
    }

    if (url.pathname === "/credentials/introspect" && request.method === "POST") {
      const body = (await request.json()) as { token: string };
      const trimmed = (body.token ?? "").trim();
      if (!trimmed) {
        return Response.json({ active: false });
      }
      const tokenHash = await hashCredentialToken(trimmed, this.env.BRIDGE_CREDENTIAL_TOKEN_PEPPER);
      const rows = this.ctx.storage.sql
        .exec(
          `SELECT credential_uuid, user_uuid, tenant_id, status
           FROM bridge_credentials
           WHERE token_hash = ? AND status = 'active'
           LIMIT 2`,
          tokenHash,
        )
        .toArray();
      if (rows.length !== 1) {
        return Response.json({ active: false });
      }
      const row = rows[0] as Record<string, unknown>;
      return Response.json({
        active: true,
        accountId: String(row.user_uuid ?? ""),
        tenantId: String(row.tenant_id ?? ""),
        credentialId: String(row.credential_uuid ?? ""),
        status: String(row.status ?? "active"),
      });
    }

    return Response.json({ error: "not_found" }, { status: 404 });
  }
}
