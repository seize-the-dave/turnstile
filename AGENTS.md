# Agent guide: Turnstile demo playground

When you change the **authorization server** (`cmd/authserver`, `internal/oauth2/**`, configs, metadata), also update the **demo playground** so integrators can exercise new behavior without a separate app.

## Scope

Update `cmd/demo`, `internal/demo/**`, example clients in [`configs/clients.example.json`](configs/clients.example.json) and [`configs/issuers.example.json`](configs/issuers.example.json), and the feature table below when you:

- Add or change OAuth/OIDC **endpoints** or **grant types**
- Change **discovery** or **token** response shapes, claims, or formats (opaque/JWT, DPoP, mTLS binding)
- Add **resource server** expectations in [`pkg/oauth2/bearer`](pkg/oauth2/bearer)
- Change demo **clients**, redirect URIs, scopes, or resource identifiers

Stay **Go-only**: embedded HTML/CSS/JS via `embed.FS` — no npm or separate frontend repo.

Source of truth for AS capabilities: [ARCHITECTURE.md](ARCHITECTURE.md).

## Layout

| Path | Purpose |
|------|---------|
| `cmd/demo/main.go` | Playground entrypoint (`:9000` default) |
| `internal/demo/server.go` | Routes: UI, OAuth proxy APIs, session cookies |
| `internal/demo/oauth/` | AS HTTP client, PKCE, authorize URL builders |
| `internal/demo/api/` | Resource server: JWT validation, `/api/*`, RFC 9728 |
| `internal/demo/web/static/` | Playground UI |

## Feature checklist

Keep this table accurate. **Panel** = tab in the playground UI; **API** = demo process route.

| AS feature | Panel / route | Notes |
|------------|---------------|--------|
| OIDC / RFC 8414 discovery | Discovery & JWKS | `GET /api/discovery`, `GET /api/jwks` |
| Authorization code + PKCE | Authorization code | Redirect via `POST /api/auth/start` |
| PAR (RFC 9126) | Authorization code | Checkbox → PAR then authorize |
| JAR (RFC 9101) | Advanced | Not in UI; extend `internal/demo/oauth` |
| Client credentials | Client credentials | `POST /api/client-credentials` |
| Refresh + rotation | Tokens | `POST /api/token/refresh` |
| Revocation (RFC 7009) | Introspect & revoke | `POST /api/token/revoke` |
| UserInfo | UserInfo & logout | `POST /api/userinfo` |
| RP-initiated logout | UserInfo & logout | `GET /api/logout-url` |
| OIDC Session Management 1.0 | Discovery & callback | `check_session_iframe` in discovery; `session_state` on OIDC authorize |
| OIDC Back-Channel Logout 1.0 | Discovery & AS `/logout` | `backchannel_logout_supported` / `backchannel_logout_session_supported` in discovery; OP POSTs `logout+jwt` to registered `backchannel_logout_uri` |
| Introspection JSON/JWT | Introspect & revoke | `POST /api/introspect` |
| Device flow (RFC 8628) | Device flow | AS `/device`; `tv-device` client |
| CIBA poll | CIBA | AS `/ciba`; `ciba-client` |
| Token exchange (RFC 8693) | Token exchange | `demo-client` grant + `POST /api/token-exchange` |
| DCR / management (RFC 7591/7592) | Dynamic registration | `POST /api/dcr` |
| RFC 8707 `resource` | Authorization code | Default `https://api.example.com` |
| RFC 9470 step-up (ACR/max_age) | Authorization code + RS | Authorize params; `GET /api/step-up` |
| RFC 9728 protected resource metadata | Resource server | `GET /.well-known/oauth-protected-resource` |
| JWT access tokens (RFC 9068) | Resource server | JWKS from AS; `GET /api/me` |
| DPoP (RFC 9449) | Advanced | AS supports; RS/UI hook TBD |
| mTLS / cert-bound tokens | Advanced | Documented stub panel |
| JWT/SAML bearer grants | Advanced | Documented; extend oauth client |
| RAR `authorization_details` | — | Add panel when widely used in configs |

## Config sync

- Redirect: `http://localhost:9000/callback`
- Post-logout: `http://localhost:9000/logout`
- Resource / JWT `aud`: `https://api.example.com`
- Mirror `demo-client` grants and URIs in **both** clients and issuers example JSON files.

## Tests

- Add or extend tests under `internal/demo/oauth` and `internal/demo/api` for new helpers or RS behavior.
- Do not duplicate full AS flow coverage — keep canonical tests in `internal/oauth2/transport/http/*_flow_test.go`.

## Run locally

```bash
go run ./cmd/authserver -addr :8080
go run ./cmd/demo -addr :9000 -issuer http://localhost:8080
```

Docker Compose: `authserver` + `demo` services on ports 8080 and 9000.