export interface Env {
  XWORKMATE_PROFILES: DurableObjectNamespace;
  ACCOUNTS_JWKS_URL?: string;
  XWORKMATE_VAULT_URL?: string;
  XWORKMATE_VAULT_MOUNT?: string;
  XWORKMATE_VAULT_NAMESPACE?: string;
  XWORKMATE_VAULT_TOKEN?: string;
  INTERNAL_SERVICE_TOKEN?: string;
  BRIDGE_CREDENTIAL_TOKEN_PEPPER?: string;
}

export interface SecretLocator {
  id: string;
  provider: string;
  secretPath: string;
  secretKey: string;
  target: string;
  required: boolean;
}

export interface XWorkmateProfile {
  tenantId: string;
  userId: string;
  scope: string;
  BRIDGE_SERVER_URL: string;
  bridgeServerOrigin: string;
  vaultUrl: string;
  vaultNamespace: string;
  vaultSecretPath: string;
  vaultSecretKey: string;
  secretLocators: SecretLocator[];
  apisixUrl: string;
  updatedAt?: string;
}

export interface ManagedSecretTarget {
  target: string;
  required: boolean;
  tokenConfiguredId: string;
}

export const MANAGED_SECRET_TARGETS: ManagedSecretTarget[] = [
  { target: "bridge_auth_token", required: true, tokenConfiguredId: "bridge" },
  { target: "vault_root_token", required: false, tokenConfiguredId: "vault" },
  { target: "ai_gateway_access_token", required: false, tokenConfiguredId: "apisix" },
  { target: "ollama_cloud_api_key", required: false, tokenConfiguredId: "" },
];

export const FORBIDDEN_TOKEN_FIELDS = new Set<string>([
  "bridge_auth_token",
  "bridgeauthtoken",
  "gatewaytoken",
  "vaulttoken",
  "apisixtoken",
]);

export function findManagedSecretTarget(target: string): ManagedSecretTarget | undefined {
  const norm = target.trim().toLowerCase();
  return MANAGED_SECRET_TARGETS.find((item) => item.target === norm);
}

export function normalizeSecretLocator(loc: SecretLocator): SecretLocator {
  return {
    id: (loc.id ?? "").trim(),
    provider: (loc.provider ?? "").trim().toLowerCase() || "vault",
    secretPath: (loc.secretPath ?? "").trim().replace(/^\/+|\/+$/g, ""),
    secretKey: (loc.secretKey ?? "").trim(),
    target: (loc.target ?? "").trim().toLowerCase(),
    required: Boolean(loc.required),
  };
}

export function containsForbiddenTokenField(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => containsForbiddenTokenField(item));
  }
  if (value && typeof value === "object") {
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_TOKEN_FIELDS.has(key.trim().toLowerCase())) {
        return true;
      }
      if (containsForbiddenTokenField(nested)) {
        return true;
      }
    }
  }
  return false;
}
