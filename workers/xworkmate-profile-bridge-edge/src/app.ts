import { Hono, type Context } from "hono";
import { extractRole, extractUserId, verifyJWT, type AccessTokenClaims } from "./jwks.ts";
import {
  containsForbiddenTokenField,
  findManagedSecretTarget,
  MANAGED_SECRET_TARGETS,
  normalizeSecretLocator,
  type Env,
  type SecretLocator,
  type XWorkmateProfile,
} from "./types.ts";
import { createVaultClient } from "./vault.ts";

const DEFAULT_JWKS_URL = "https://accounts.svc.plus/.well-known/jwks.json";
const DEFAULT_TENANT_ID = "shared-xworkmate";
const DEFAULT_TENANT_NAME = "XWorkmate Shared";
const DEFAULT_TENANT_DOMAIN = "xworkmate.svc.plus";
const PROFILE_SCOPE_USER_PRIVATE = "user_private";
const GLOBAL_DO_NAME = "global";

export interface AppOptions {
  fetcher?: typeof fetch;
  staticEd25519Keys?: Map<string, CryptoKey>;
}

interface AccessContext {
  tenantId: string;
  tenantName: string;
  domain: string;
  edition: string;
  membershipRole: string;
  profileScope: string;
  canEditIntegrations: boolean;
  canManageTenant: boolean;
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function extractBearerOrCookie(c: Context<{ Bindings: Env }>): string {
  const auth = c.req.header("Authorization") ?? "";
  if (auth.startsWith("Bearer ")) {
    const tok = auth.slice("Bearer ".length).trim();
    if (tok) return tok;
  }
  const cookieHeader = c.req.header("Cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "xc_session") {
      const val = rest.join("=").trim();
      if (val) return val;
    }
  }
  return "";
}

function extractInternalToken(c: Context<{ Bindings: Env }>): string {
  const h1 = (c.req.header("X-Internal-Service-Token") ?? "").trim();
  if (h1) return h1;
  const h2 = (c.req.header("X-Service-Token") ?? "").trim();
  if (h2) return h2;
  const auth = c.req.header("Authorization") ?? "";
  if (auth.startsWith("Bearer ")) {
    return auth.slice("Bearer ".length).trim();
  }
  return "";
}

function resolveAccess(c: Context<{ Bindings: Env }>, claims: AccessTokenClaims): AccessContext {
  const tenantId = (c.req.header("X-Tenant-ID") ?? "").trim() || DEFAULT_TENANT_ID;
  const domain =
    (c.req.header("X-Forwarded-Host") ?? "").trim() ||
    (c.req.header("Host") ?? "").trim() ||
    DEFAULT_TENANT_DOMAIN;
  const role = extractRole(claims);
  const isAdmin = role === "admin" || role === "root" || role === "superadmin" || role === "operator";
  return {
    tenantId,
    tenantName: DEFAULT_TENANT_NAME,
    domain,
    edition: "shared_public",
    membershipRole: isAdmin ? "admin" : "user",
    profileScope: PROFILE_SCOPE_USER_PRIVATE,
    canEditIntegrations: role !== "demo" && role !== "readonly",
    canManageTenant: isAdmin,
  };
}

function buildManagedLocator(access: AccessContext, userId: string, target: string): SecretLocator {
  const mt = findManagedSecretTarget(target);
  if (!mt) {
    throw new Error(`unknown xworkmate secret target: ${target}`);
  }
  return normalizeSecretLocator({
    id: ["managed", access.tenantId, userId.trim(), access.profileScope, mt.target].join("|"),
    provider: "vault",
    secretPath: `xworkmate/tenants/${access.tenantId}/users/${userId.trim()}`,
    secretKey: mt.target,
    target: mt.target,
    required: mt.required,
  });
}

function findStoredLocator(profile: XWorkmateProfile | null, target: string): SecretLocator | null {
  if (!profile) return null;
  const norm = target.trim().toLowerCase();
  for (const loc of profile.secretLocators ?? []) {
    if (
      (loc.target ?? "").trim().toLowerCase() === norm &&
      (loc.secretPath ?? "").trim() !== "" &&
      (loc.secretKey ?? "").trim() !== ""
    ) {
      return normalizeSecretLocator(loc);
    }
  }
  return null;
}

function upsertLocator(profile: XWorkmateProfile, locator: SecretLocator): void {
  const norm = normalizeSecretLocator(locator);
  const list = [...(profile.secretLocators ?? [])];
  const idx = list.findIndex((l) => (l.target ?? "").trim().toLowerCase() === norm.target);
  if (idx >= 0) {
    list[idx] = norm;
  } else {
    list.push(norm);
  }
  profile.secretLocators = list;
}

function buildTokenConfigured(
  profile: XWorkmateProfile | null,
  vaultStatus?: Record<string, boolean>,
): Record<string, boolean> {
  const res: Record<string, boolean> = {
    bridge: false,
    vault: false,
    apisix: false,
  };
  if (profile) {
    if ((profile.vaultSecretPath ?? "").trim() && (profile.vaultSecretKey ?? "").trim()) {
      res.bridge = true;
    }
    for (const loc of profile.secretLocators ?? []) {
      if (!(loc.secretPath ?? "").trim() || !(loc.secretKey ?? "").trim()) continue;
      const t = (loc.target ?? "").trim().toLowerCase();
      if (t === "bridge_auth_token") res.bridge = true;
      if (t === "vault_root_token") res.vault = true;
      if (t === "ai_gateway_access_token") res.apisix = true;
    }
  }
  if (vaultStatus) {
    if (typeof vaultStatus.bridge_auth_token === "boolean") res.bridge = vaultStatus.bridge_auth_token;
    if (typeof vaultStatus.vault_root_token === "boolean") res.vault = vaultStatus.vault_root_token;
    if (typeof vaultStatus.ai_gateway_access_token === "boolean") res.apisix = vaultStatus.ai_gateway_access_token;
  }
  return res;
}

function buildSecretStatus(locator: SecretLocator, configured: boolean) {
  const mt = findManagedSecretTarget(locator.target);
  const required = Boolean(mt?.required || locator.required);
  return {
    target: locator.target,
    configured,
    state: configured ? "configured" : "missing",
    required,
    locator: {
      id: locator.id,
      provider: locator.provider,
      secretPath: locator.secretPath,
      secretKey: locator.secretKey,
      target: locator.target,
      required,
    },
  };
}

function buildProfileResponse(
  access: AccessContext,
  profile: XWorkmateProfile | null,
  tokenConfigured: Record<string, boolean>,
) {
  return {
    edition: access.edition,
    tenant: {
      id: access.tenantId,
      name: access.tenantName,
      domain: access.domain,
    },
    membershipRole: access.membershipRole,
    profileScope: access.profileScope,
    canEditIntegrations: access.canEditIntegrations,
    canManageTenant: access.canManageTenant,
    profile: {
      BRIDGE_SERVER_URL: profile?.BRIDGE_SERVER_URL ?? "",
      bridgeServerOrigin: profile?.bridgeServerOrigin ?? "",
      vaultUrl: profile?.vaultUrl ?? "",
      vaultNamespace: profile?.vaultNamespace ?? "",
      vaultSecretPath: profile?.vaultSecretPath ?? "",
      vaultSecretKey: profile?.vaultSecretKey ?? "",
      secretLocators: profile?.secretLocators ?? [],
      apisixUrl: profile?.apisixUrl ?? "",
    },
    tokenConfigured,
  };
}

function getDOStub(env: Env): DurableObjectStub {
  const id = env.XWORKMATE_PROFILES.idFromName(GLOBAL_DO_NAME);
  return env.XWORKMATE_PROFILES.get(id);
}

export function createApp(options: AppOptions = {}): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();

  async function authenticate(c: Context<{ Bindings: Env }>): Promise<AccessTokenClaims | Response> {
    const token = extractBearerOrCookie(c);
    if (!token) {
      return c.json(
        { error: "session_token_required", message: "missing authorization bearer token" },
        401,
      );
    }
    try {
      return await verifyJWT(token, {
        jwksUrl: (c.env.ACCOUNTS_JWKS_URL ?? "").trim() || DEFAULT_JWKS_URL,
        staticEd25519Keys: options.staticEd25519Keys,
        fetcher: options.fetcher,
      });
    } catch {
      return c.json(
        { error: "invalid_token", message: "invalid or expired bearer token" },
        401,
      );
    }
  }

  async function loadProfile(
    env: Env,
    tenantId: string,
    userId: string,
    scope: string,
  ): Promise<XWorkmateProfile | null> {
    const stub = getDOStub(env);
    const qs = new URLSearchParams({ tenantId, userId, scope });
    const resp = await stub.fetch(`https://do.internal/profile?${qs.toString()}`);
    if (!resp.ok) {
      throw new Error(`DO profile read failed: ${resp.status}`);
    }
    const data = (await resp.json()) as { profile: XWorkmateProfile | null };
    return data.profile;
  }

  async function saveProfile(env: Env, profile: XWorkmateProfile): Promise<XWorkmateProfile> {
    const stub = getDOStub(env);
    const resp = await stub.fetch("https://do.internal/profile", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(profile),
    });
    if (!resp.ok) {
      throw new Error(`DO profile write failed: ${resp.status}`);
    }
    const data = (await resp.json()) as { profile: XWorkmateProfile };
    return data.profile;
  }

  async function describeSecrets(
    env: Env,
    access: AccessContext,
    userId: string,
    profile: XWorkmateProfile | null,
  ) {
    const vault = createVaultClient(
      env.XWORKMATE_VAULT_URL,
      env.XWORKMATE_VAULT_TOKEN,
      env.XWORKMATE_VAULT_MOUNT,
      env.XWORKMATE_VAULT_NAMESPACE,
      options.fetcher,
    );
    const secrets = [];
    const statusByTarget: Record<string, boolean> = {};

    for (const mt of MANAGED_SECRET_TARGETS) {
      const locator = findStoredLocator(profile, mt.target) ?? buildManagedLocator(access, userId, mt.target);
      const configured = vault
        ? await vault.hasSecret(locator)
        : Boolean(findStoredLocator(profile, mt.target));
      statusByTarget[mt.target] = configured;
      secrets.push(buildSecretStatus(locator, configured));
    }
    return { secrets, statusByTarget, vaultEnabled: Boolean(vault) };
  }

  app.get("/healthz", (c) =>
    c.json({
      status: "ok",
      runtime: "cloudflare-worker",
      service: "xworkmate-profile-bridge",
    }),
  );

  app.get("/readyz", async (c) => {
    try {
      const stub = getDOStub(c.env);
      const resp = await stub.fetch("https://do.internal/ping");
      if (!resp.ok) {
        return c.json({ status: "not_ready", storage: "durable-object-sqlite" }, 503);
      }
      return c.json({ status: "ready", storage: "durable-object-sqlite" });
    } catch {
      return c.json({ status: "not_ready", storage: "durable-object-sqlite" }, 503);
    }
  });

  app.get("/api/auth/xworkmate/profile", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const access = resolveAccess(c, authResult);
    const userId = extractUserId(authResult);
    const profile = await loadProfile(c.env, access.tenantId, userId, access.profileScope);

    let vaultStatus: Record<string, boolean> | undefined;
    try {
      const { statusByTarget, vaultEnabled } = await describeSecrets(c.env, access, userId, profile);
      if (vaultEnabled) vaultStatus = statusByTarget;
    } catch {
      // Keep profile readable even if Vault is temporarily unreachable
    }

    return c.json(buildProfileResponse(access, profile, buildTokenConfigured(profile, vaultStatus)));
  });

  app.get("/api/auth/xworkmate/profile/sync", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const access = resolveAccess(c, authResult);
    const userId = extractUserId(authResult);
    const profile = await loadProfile(c.env, access.tenantId, userId, access.profileScope);

    const bridgeServerUrl = (profile?.BRIDGE_SERVER_URL ?? "").trim();
    if (!bridgeServerUrl) {
      return c.json(
        { error: "bridge_server_url_unavailable", message: "bridge server url is unavailable" },
        409,
      );
    }

    const stub = getDOStub(c.env);
    const resp = await stub.fetch("https://do.internal/credentials/issue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ userId, tenantId: access.tenantId }),
    });
    if (!resp.ok) {
      return c.json(
        { error: "bridge_credential_unavailable", message: "failed to issue bridge credential" },
        500,
      );
    }
    const issued = (await resp.json()) as { credentialUuid: string; token: string };
    return c.json({
      BRIDGE_SERVER_URL: bridgeServerUrl,
      BRIDGE_AUTH_TOKEN: issued.token,
      bridgeCredential: {
        credentialUuid: issued.credentialUuid,
        token: issued.token,
      },
    });
  });

  app.put("/api/auth/xworkmate/profile", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const access = resolveAccess(c, authResult);
    if (!access.canEditIntegrations) {
      return c.json(
        { error: "xworkmate_profile_forbidden", message: "you are not allowed to update integrations" },
        403,
      );
    }

    let raw: Record<string, unknown>;
    try {
      raw = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return c.json({ error: "invalid_request", message: "invalid request payload" }, 400);
    }

    if (containsForbiddenTokenField(raw)) {
      return c.json(
        { error: "token_persistence_forbidden", message: "raw token fields cannot be persisted" },
        400,
      );
    }

    const profileObj = ((raw.profile && typeof raw.profile === "object" ? raw.profile : raw) ??
      {}) as Record<string, unknown>;
    const userId = extractUserId(authResult);
    const rawLocators = Array.isArray(profileObj.secretLocators)
      ? (profileObj.secretLocators as SecretLocator[]).map(normalizeSecretLocator)
      : [];

    const saved = await saveProfile(c.env, {
      tenantId: access.tenantId,
      userId,
      scope: access.profileScope,
      BRIDGE_SERVER_URL: String(profileObj.BRIDGE_SERVER_URL ?? "").trim(),
      bridgeServerOrigin: String(profileObj.bridgeServerOrigin ?? "").trim(),
      vaultUrl: String(profileObj.vaultUrl ?? "").trim(),
      vaultNamespace: String(profileObj.vaultNamespace ?? "").trim(),
      vaultSecretPath: String(profileObj.vaultSecretPath ?? "").trim(),
      vaultSecretKey: String(profileObj.vaultSecretKey ?? "").trim(),
      secretLocators: rawLocators,
      apisixUrl: String(profileObj.apisixUrl ?? "").trim(),
    });

    let vaultStatus: Record<string, boolean> | undefined;
    try {
      const { statusByTarget, vaultEnabled } = await describeSecrets(c.env, access, userId, saved);
      if (vaultEnabled) vaultStatus = statusByTarget;
    } catch {
      // Ignore transient vault error
    }

    return c.json(buildProfileResponse(access, saved, buildTokenConfigured(saved, vaultStatus)));
  });

  app.get("/api/auth/xworkmate/secrets", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const access = resolveAccess(c, authResult);
    const userId = extractUserId(authResult);
    const profile = await loadProfile(c.env, access.tenantId, userId, access.profileScope);
    const { secrets, statusByTarget, vaultEnabled } = await describeSecrets(
      c.env,
      access,
      userId,
      profile,
    );

    return c.json({
      edition: access.edition,
      profileScope: access.profileScope,
      membershipRole: access.membershipRole,
      canEditIntegrations: access.canEditIntegrations,
      canManageTenant: access.canManageTenant,
      tenant: {
        id: access.tenantId,
        name: access.tenantName,
        domain: access.domain,
      },
      secrets,
      tokenConfigured: buildTokenConfigured(profile, statusByTarget),
      vaultBackendEnabled: vaultEnabled,
    });
  });

  app.put("/api/auth/xworkmate/secrets/:target", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const vault = createVaultClient(
      c.env.XWORKMATE_VAULT_URL,
      c.env.XWORKMATE_VAULT_TOKEN,
      c.env.XWORKMATE_VAULT_MOUNT,
      c.env.XWORKMATE_VAULT_NAMESPACE,
      options.fetcher,
    );
    if (!vault) {
      return c.json(
        { error: "xworkmate_vault_unavailable", message: "xworkmate vault integration is not configured" },
        503,
      );
    }

    const access = resolveAccess(c, authResult);
    if (!access.canEditIntegrations) {
      return c.json(
        { error: "xworkmate_secret_forbidden", message: "you are not allowed to update integrations" },
        403,
      );
    }

    const target = c.req.param("target").trim().toLowerCase();
    if (!findManagedSecretTarget(target)) {
      return c.json(
        { error: "xworkmate_secret_unknown_target", message: "unknown xworkmate secret target" },
        400,
      );
    }

    let body: { value?: string };
    try {
      body = (await c.req.json()) as { value?: string };
    } catch {
      return c.json({ error: "invalid_request", message: "invalid request payload" }, 400);
    }
    const secretValue = (body.value ?? "").trim();
    if (!secretValue) {
      return c.json(
        { error: "xworkmate_secret_value_required", message: "secret value is required" },
        400,
      );
    }

    const userId = extractUserId(authResult);
    const existing = await loadProfile(c.env, access.tenantId, userId, access.profileScope);
    const profile: XWorkmateProfile = existing ?? {
      tenantId: access.tenantId,
      userId,
      scope: access.profileScope,
      BRIDGE_SERVER_URL: "",
      bridgeServerOrigin: "",
      vaultUrl: "",
      vaultNamespace: "",
      vaultSecretPath: "",
      vaultSecretKey: "",
      secretLocators: [],
      apisixUrl: "",
    };

    const locator = buildManagedLocator(access, userId, target);
    await vault.writeSecret(locator, secretValue);
    upsertLocator(profile, locator);
    await saveProfile(c.env, profile);

    return c.json({
      secret: buildSecretStatus(locator, true),
      profileScope: access.profileScope,
      tokenConfigured: buildTokenConfigured(profile, { [target]: true }),
    });
  });

  app.delete("/api/auth/xworkmate/secrets/:target", async (c) => {
    const authResult = await authenticate(c);
    if (authResult instanceof Response) return authResult;

    const vault = createVaultClient(
      c.env.XWORKMATE_VAULT_URL,
      c.env.XWORKMATE_VAULT_TOKEN,
      c.env.XWORKMATE_VAULT_MOUNT,
      c.env.XWORKMATE_VAULT_NAMESPACE,
      options.fetcher,
    );
    if (!vault) {
      return c.json(
        { error: "xworkmate_vault_unavailable", message: "xworkmate vault integration is not configured" },
        503,
      );
    }

    const access = resolveAccess(c, authResult);
    if (!access.canEditIntegrations) {
      return c.json(
        { error: "xworkmate_secret_forbidden", message: "you are not allowed to update integrations" },
        403,
      );
    }

    const target = c.req.param("target").trim().toLowerCase();
    if (!findManagedSecretTarget(target)) {
      return c.json(
        { error: "xworkmate_secret_unknown_target", message: "unknown xworkmate secret target" },
        400,
      );
    }

    const userId = extractUserId(authResult);
    const profile = await loadProfile(c.env, access.tenantId, userId, access.profileScope);
    const locator = findStoredLocator(profile, target) ?? buildManagedLocator(access, userId, target);
    await vault.deleteSecret(locator);

    const { statusByTarget } = await describeSecrets(c.env, access, userId, profile);
    return c.json({
      secret: buildSecretStatus(locator, false),
      profileScope: access.profileScope,
      tokenConfigured: buildTokenConfigured(profile, statusByTarget),
    });
  });

  app.post("/api/internal/bridge/credentials/introspect", async (c) => {
    const configuredToken = (c.env.INTERNAL_SERVICE_TOKEN ?? "").trim();
    if (!configuredToken) {
      return c.json(
        { error: "internal_auth_not_configured", message: "internal service token is not configured" },
        503,
      );
    }
    const candidate = extractInternalToken(c);
    if (!candidate || !timingSafeEqualStr(candidate, configuredToken)) {
      return c.json(
        { error: "invalid_internal_token", message: "invalid internal service token" },
        401,
      );
    }

    let body: { token?: string };
    try {
      body = (await c.req.json()) as { token?: string };
    } catch {
      return c.json({ error: "invalid_request", message: "token is required" }, 400);
    }
    const token = (body.token ?? "").trim();
    if (!token) {
      return c.json({ error: "invalid_request", message: "token is required" }, 400);
    }

    const stub = getDOStub(c.env);
    const resp = await stub.fetch("https://do.internal/credentials/introspect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (!resp.ok) {
      return c.json({ error: "credential_lookup_failed", message: "credential lookup failed" }, 500);
    }
    return c.json(await resp.json());
  });

  return app;
}
