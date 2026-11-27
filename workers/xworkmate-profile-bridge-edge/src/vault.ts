import { normalizeSecretLocator, type SecretLocator } from "./types.ts";

export interface VaultClientConfig {
  baseUrl: string;
  token: string;
  mount?: string;
  namespace?: string;
  fetcher?: typeof fetch;
}

export class VaultClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly mount: string;
  private readonly namespace: string;
  private readonly fetcher: typeof fetch;

  constructor(cfg: VaultClientConfig) {
    this.baseUrl = cfg.baseUrl.trim().replace(/\/+$/, "");
    this.token = cfg.token.trim();
    this.mount = (cfg.mount ?? "secret").trim().replace(/^\/+|\/+$/g, "") || "secret";
    this.namespace = (cfg.namespace ?? "").trim();
    this.fetcher = cfg.fetcher ?? fetch;
  }

  private headers(extra?: Record<string, string>): HeadersInit {
    const h: Record<string, string> = {
      "X-Vault-Token": this.token,
      ...(extra ?? {}),
    };
    if (this.namespace) {
      h["X-Vault-Namespace"] = this.namespace;
    }
    return h;
  }

  private dataUrl(secretPath: string): string {
    const cleaned = secretPath.trim().replace(/^\/+|\/+$/g, "");
    return `${this.baseUrl}/v1/${this.mount}/data/${cleaned}`;
  }

  private metadataUrl(secretPath: string): string {
    const cleaned = secretPath.trim().replace(/^\/+|\/+$/g, "");
    return `${this.baseUrl}/v1/${this.mount}/metadata/${cleaned}`;
  }

  private async readSecretMap(secretPath: string): Promise<Record<string, string>> {
    const resp = await this.fetcher(this.dataUrl(secretPath), {
      method: "GET",
      headers: this.headers(),
    });
    if (resp.status === 404) {
      return {};
    }
    if (!resp.ok) {
      throw new Error(`vault status ${resp.status}: ${await resp.text()}`);
    }
    const payload = (await resp.json()) as { data?: { data?: Record<string, string> } };
    return payload.data?.data ?? {};
  }

  async hasSecret(locator: SecretLocator): Promise<boolean> {
    const norm = normalizeSecretLocator(locator);
    if (!norm.secretPath || !norm.secretKey) {
      return false;
    }
    const map = await this.readSecretMap(norm.secretPath);
    return Object.prototype.hasOwnProperty.call(map, norm.secretKey);
  }

  async writeSecret(locator: SecretLocator, value: string): Promise<void> {
    const norm = normalizeSecretLocator(locator);
    if (!norm.secretPath || !norm.secretKey) {
      throw new Error("vault locator is incomplete");
    }
    const map = await this.readSecretMap(norm.secretPath);
    map[norm.secretKey] = value;

    const resp = await this.fetcher(this.dataUrl(norm.secretPath), {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({ data: map }),
    });
    if (!resp.ok) {
      throw new Error(`vault status ${resp.status}: ${await resp.text()}`);
    }
  }

  async deleteSecret(locator: SecretLocator): Promise<void> {
    const norm = normalizeSecretLocator(locator);
    if (!norm.secretPath || !norm.secretKey) {
      return;
    }
    const map = await this.readSecretMap(norm.secretPath);
    if (!Object.prototype.hasOwnProperty.call(map, norm.secretKey)) {
      return;
    }
    delete map[norm.secretKey];

    if (Object.keys(map).length === 0) {
      const resp = await this.fetcher(this.metadataUrl(norm.secretPath), {
        method: "DELETE",
        headers: this.headers(),
      });
      if (!resp.ok && resp.status !== 404) {
        throw new Error(`vault status ${resp.status}: ${await resp.text()}`);
      }
      return;
    }

    const resp = await this.fetcher(this.dataUrl(norm.secretPath), {
      method: "POST",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify({ data: map }),
    });
    if (!resp.ok) {
      throw new Error(`vault status ${resp.status}: ${await resp.text()}`);
    }
  }
}

export function createVaultClient(
  url?: string,
  token?: string,
  mount?: string,
  namespace?: string,
  fetcher?: typeof fetch,
): VaultClient | null {
  const baseUrl = (url ?? "").trim();
  const tok = (token ?? "").trim();
  if (!baseUrl || !tok) {
    return null;
  }
  return new VaultClient({ baseUrl, token: tok, mount, namespace, fetcher });
}
