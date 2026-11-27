export interface JWK {
  kty: string;
  crv: string;
  alg?: string;
  use?: string;
  kid: string;
  x: string;
}

export interface JWKS {
  keys: JWK[];
}

export interface AccessTokenClaims {
  user_id?: string;
  sub?: string;
  email?: string;
  roles?: string[];
  role?: string;
  exp?: number;
  nbf?: number;
  iat?: number;
}

interface JWTHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

interface CachedJWKS {
  keysByKid: Map<string, CryptoKey>;
  fetchedAt: number;
}

const DEFAULT_CACHE_TTL_MS = 5 * 60_000;
const REFRESH_MIN_GAP_MS = 5_000;

const jwksCache = new Map<string, CachedJWKS>();

export function decodeBase64Url(input: string): Uint8Array {
  let b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) {
    b64 += "=";
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeBase64UrlJSON<T>(segment: string): T {
  const bytes = decodeBase64Url(segment);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

async function fetchJWKSKeys(
  jwksUrl: string,
  force: boolean,
  fetcher: typeof fetch = fetch,
): Promise<Map<string, CryptoKey>> {
  const now = Date.now();
  const cached = jwksCache.get(jwksUrl);
  if (cached) {
    if (!force && now - cached.fetchedAt < DEFAULT_CACHE_TTL_MS) {
      return cached.keysByKid;
    }
    if (force && now - cached.fetchedAt < REFRESH_MIN_GAP_MS) {
      return cached.keysByKid;
    }
  }

  const resp = await fetcher(jwksUrl, { headers: { Accept: "application/json" } });
  if (!resp.ok) {
    if (cached) return cached.keysByKid;
    throw new Error(`JWKS fetch failed: HTTP ${resp.status}`);
  }
  const body = (await resp.json()) as JWKS;
  const keysByKid = new Map<string, CryptoKey>();
  for (const jwk of body.keys ?? []) {
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.kid || !jwk.x) {
      continue;
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    keysByKid.set(jwk.kid, key);
  }
  jwksCache.set(jwksUrl, { keysByKid, fetchedAt: now });
  return keysByKid;
}

export async function verifyJWT(
  token: string,
  options: {
    jwksUrl?: string;
    staticEd25519Keys?: Map<string, CryptoKey>;
    nowSeconds?: number;
    fetcher?: typeof fetch;
  },
): Promise<AccessTokenClaims> {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    throw new Error("malformed JWT");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeBase64UrlJSON<JWTHeader>(headerB64);
  if (header.alg !== "EdDSA") {
    throw new Error(`unsupported JWT alg: ${header.alg ?? "none"}`);
  }

  const kid = (header.kid ?? "").trim();
  let pubKey = kid ? options.staticEd25519Keys?.get(kid) : undefined;
  if (!pubKey && options.jwksUrl) {
    let keys = await fetchJWKSKeys(options.jwksUrl, false, options.fetcher);
    pubKey = kid ? keys.get(kid) : keys.size === 1 ? keys.values().next().value : undefined;
    if (!pubKey) {
      keys = await fetchJWKSKeys(options.jwksUrl, true, options.fetcher);
      pubKey = kid ? keys.get(kid) : keys.size === 1 ? keys.values().next().value : undefined;
    }
  }
  if (!pubKey) {
    throw new Error(`unknown EdDSA signing kid: ${kid}`);
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sigBytes = decodeBase64Url(sigB64);
  const verified = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigBytes, signingInput);
  if (!verified) {
    throw new Error("invalid JWT signature");
  }

  const claims = decodeBase64UrlJSON<AccessTokenClaims>(payloadB64);
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof claims.exp === "number" && now >= claims.exp) {
    throw new Error("JWT expired");
  }
  if (typeof claims.nbf === "number" && now < claims.nbf) {
    throw new Error("JWT not active yet");
  }
  const uid = extractUserId(claims);
  if (!uid || uid === "system") {
    throw new Error("JWT missing user_id");
  }
  return claims;
}

export function extractUserId(claims: AccessTokenClaims): string {
  return (claims.user_id || claims.sub || "").trim();
}

export function extractRole(claims: AccessTokenClaims): string {
  if (Array.isArray(claims.roles) && claims.roles.length > 0 && claims.roles[0]?.trim()) {
    return claims.roles[0].trim().toLowerCase();
  }
  if (claims.role?.trim()) {
    return claims.role.trim().toLowerCase();
  }
  return "user";
}

export function clearJWKSCacheForTests(): void {
  jwksCache.clear();
}
