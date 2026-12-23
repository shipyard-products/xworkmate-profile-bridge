# xworkmate-profile-bridge

Dual-form XWorkmate profile and bridge credential microservice:

- **Form B (Primary)**: Cloudflare Worker (`workers/xworkmate-profile-bridge-edge`) with Hono, SQLite Durable Objects (`XWorkmateProfileDO`), Vault KV v2 HTTP integration, and offline EdDSA/Ed25519 JWKS verification.
- **Form A (Cold-standby fallback, K3s `replicas: 0`)**: Static Go 1.25 binary (`cmd/xworkmate-profile-bridge`) packaged in `gcr.io/distroless/static-debian12:nonroot`.

## API Contract

- `GET /healthz`
- `GET /readyz`
- `GET /api/auth/xworkmate/profile`
- `GET /api/auth/xworkmate/profile/sync`
- `PUT /api/auth/xworkmate/profile`
- `GET /api/auth/xworkmate/secrets`
- `PUT /api/auth/xworkmate/secrets/:target`
- `DELETE /api/auth/xworkmate/secrets/:target`
- `POST /api/internal/bridge/credentials/introspect`

## License

`LicenseRef-MITNC-1.0`

- Supplemental addendum: [LICENSE-MITNC-1.0](LICENSE-MITNC-1.0) (NO CLAUDE License / `MITNC-1.0`, referencing <https://github.com/the-shop/mitnc>; applies to Shipyard Products original works and modifications only while preserving upstream/third-party notices).
