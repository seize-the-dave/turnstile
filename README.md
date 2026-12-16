# Turnstile

![Turnstile](docs/logo.png)

Standards-compliant **OAuth 2.0 authorization server** and **OpenID Connect provider** in Go.

Use this when you need to deploy an AS/OP that clients and resource servers can discover and integrate with via the usual metadata documents, token endpoints, and security defaults (PKCE, issuer identification, JWKS, and related BCPs).

> **Demo binary note:** `cmd/authserver` ships with in-memory stores and a fixed authenticator. Treat it as a reference deployment. For production, replace storage and login/consent with your own implementations (see [Production](#production)).

## What you get

| Area | Support |
|------|---------|
| Grants | Authorization code, client credentials, refresh token, device code (RFC 8628), JWT/SAML bearer (RFC 7521–7523), token exchange (RFC 8693) |
| OpenID Connect | ID Tokens, UserInfo, Discovery (`.well-known/openid-configuration`), RP-Initiated / Front-Channel Logout, CIBA poll mode |
| Discovery | RFC 8414 AS metadata, RFC 9728 protected resource metadata, JWKS (`/.well-known/jwks.json`) |
| Tokens | Opaque or JWT access tokens (RFC 9068), refresh rotation, revocation (RFC 7009), introspection (RFC 7662 / JWT RFC 9701) |
| Client / app profiles | Confidential & public clients, native apps (RFC 8252), PKCE (RFC 7636), PAR (RFC 9126), JAR (RFC 9101), dynamic registration + management (RFC 7591 / 7592) |
| Sender constraint | DPoP (RFC 9449), mTLS certificate-bound tokens (RFC 8705) |
| Step-up | ACR / `max_age` (RFC 9470), `amr` (RFC 8176) |
| Security BCP | Aligned with RFC 9700 where implemented (no implicit or password grants) |

Full RFC → code mapping lives in [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick start

Requires **Go 1.23.12** (pinned in [`.mise.toml`](.mise.toml) and `go.mod`).

```bash
# From the repo root (mise trust once if you use mise)
go run ./cmd/authserver -addr :8080
```

Then verify discovery:

```bash
curl -s http://localhost:8080/.well-known/openid-configuration | jq .
curl -s http://localhost:8080/.well-known/oauth-authorization-server | jq .
curl -s http://localhost:8080/.well-known/jwks.json | jq .
```

### Demo client

Loaded from [`configs/clients.example.json`](configs/clients.example.json):

| | |
|--|--|
| `client_id` | `demo-client` |
| `client_secret` | `demo-secret` |
| `redirect_uri` | `http://localhost:9000/callback` |
| Scopes | `openid profile` |

Also included: `tv-device` (device grant) and `native-app` (RFC 8252 public + PKCE).

### Demo playground (web client + resource server)

[`cmd/demo`](cmd/demo) serves an embedded OAuth/OIDC playground and a protected API on port **9000**:

```bash
# Terminal 1 — authorization server
go run ./cmd/authserver -addr :8080

# Terminal 2 — playground + resource server
go run ./cmd/demo -addr :9000 -issuer http://localhost:8080
```

Open [http://localhost:9000](http://localhost:9000) to exercise authorization code (+ PKCE/PAR), token refresh/revoke, UserInfo, logout, client credentials, device and CIBA flows, token exchange, DCR, introspection, discovery, and RS routes (`/api/me`, `/api/step-up`, RFC 9728 metadata).

JWT access tokens use audience `https://api.example.com` (logical resource id); the HTTP API is under `http://localhost:9000/api/*`.

When adding AS features, keep the playground in sync per [AGENTS.md](AGENTS.md).

## Docker demo

Run the authorization server in a container with example clients and signing keys mounted from [`configs/`](configs/). Requires Docker with Compose.

```bash
docker compose up --build
```

Then verify:

```bash
curl -s http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8080/.well-known/openid-configuration | jq .
```

The Compose file runs the authorization server on port `8080` and the playground on port `9000` (loads [`configs/issuers.example.json`](configs/issuers.example.json)).

> **Demo only:** stores are in-memory inside the container. Restarting the container clears authorization codes and tokens. Do not use this layout for production (see [Production](#production)).

## Configure a deployment

### Flags and env

| Flag | Env | Default | Purpose |
|------|-----|---------|---------|
| `-addr` | — | `:8080` | HTTP listen address |
| `-issuers-file` | `GO_AUTH_ISSUERS_FILE` | — | Multi-issuer configuration (hosts, clients, keys per issuer). Preferred for production |
| `-issuer` | — | `http://localhost:8080` | Single-issuer shorthand when `-issuers-file` is unset |
| `-clients-file` | `GO_AUTH_CLIENTS_FILE` | `configs/clients.example.json` | Clients file for single-issuer shorthand |
| `-keys-file` | `GO_AUTH_KEYS_FILE` | `configs/keys.example.json` | Keys file for single-issuer shorthand |
| `-registration-open` | `GO_AUTH_REGISTRATION_OPEN` | `true` | Open registration for single-issuer shorthand |
| `-registration-initial-access-token` | `GO_AUTH_REGISTRATION_INITIAL_ACCESS_TOKEN` | empty | Initial access token for single-issuer shorthand |

Example (multi-issuer):

```bash
go run ./cmd/authserver \
  -addr :8443 \
  -issuers-file /etc/turnstile/issuers.json
```

Example (single issuer, legacy flags):

```bash
go run ./cmd/authserver \
  -addr :8443 \
  -issuer https://auth.example.com \
  -clients-file /etc/turnstile/clients.json \
  -keys-file /etc/turnstile/keys.json
```

### Issuers (multi-tenant)

[`configs/issuers.example.json`](configs/issuers.example.json) defines one or more isolated authorization servers in a single process. Each entry includes:

| Field | Description |
|-------|-------------|
| `issuer` | Canonical AS/OP URL (`iss`, discovery). Must be `https` in production |
| `hosts` | Allowlist of `Host` header values that route to this issuer (include port when clients send one). Unknown hosts receive `404` |
| `clients` | Inline OAuth client registry (same shape as `clients.example.json` entries) |
| `keys` | Inline signing keys (same shape as `keys.example.json` entries; `private_key_file` paths resolve relative to the issuers file, or use absolute paths for mounted secrets) |
| `registration_open` | Per-issuer RFC 7591 open registration (default `true`) |
| `registration_initial_access_token` | Optional Bearer token for closed registration |
| `protected_resources` | Extra RFC 9728 resource identifiers advertised on AS metadata |

Each issuer has its own clients, keys, ephemeral stores, and registration policy. Requests are routed by `Host` only (no `X-Forwarded-Host` in this release).

### Clients

Each entry in the `clients` array of an issuers file (or standalone clients JSON when using single-issuer flags):

| Field | Description |
|-------|-------------|
| `client_id` | Required |
| `client_secret` | Required for `confidential` clients (hashed at load; never logged) |
| `type` | `confidential` or `public` |
| `application_type` | Optional: `native` ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)) or `web`; native must be `public` and enforces redirect/PKCE policy |
| `redirect_uris` | Required when `authorization_code` is enabled; native/web validate scheme (private-use, loopback, or https) |
| `grant_types` | e.g. `authorization_code`, `client_credentials`, `refresh_token`, device / exchange / assertion URNs |
| `scopes` | JSON array (or `scopes_string` space-delimited) |
| `access_token_format` | `opaque` (default) or `jwt` ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html)) |
| `access_token_audiences` | JWT `aud` when format is `jwt` (defaults to the AS issuer) |
| `resources` | Optional allow-list of resource indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)); empty allows any absolute URI |
| `required_amr` | Optional [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html) `amr` values that authentication must include |
| `backchannel_token_delivery_mode` | CIBA delivery mode; only `poll` is supported |
| `backchannel_user_code` | Optional; enables CIBA `user_code` parameter when true |

Keep secrets out of source control; the example file is for demos only.

### Signing keys

[`configs/keys.example.json`](configs/keys.example.json) points at PEM files (e.g. `keys/rsa-sig.pem`) with `kid`, `alg`, and `active`. Publish the public set at `jwks_uri` and keep retired keys available during rotation grace periods.

## Endpoints

| Method | Path | Role |
|--------|------|------|
| `GET`/`POST` | `/authorize` | Authorization endpoint |
| `POST` | `/token` | Token endpoint |
| `POST` | `/par` | Pushed authorization requests (RFC 9126) |
| `POST` | `/register` | Dynamic client registration (RFC 7591) |
| `GET`/`PUT`/`DELETE` | `/register/{client_id}` | Client configuration management (RFC 7592) |
| `POST` | `/revoke` | Token revocation (RFC 7009) |
| `POST` | `/introspect` | Token introspection (RFC 7662; JWT responses via `Accept: application/token-introspection+jwt`) |
| `GET`/`POST` | `/userinfo` | OIDC UserInfo |
| `GET`/`POST` | `/logout` | OIDC RP-Initiated Logout (front-channel iframes when registered) |
| `POST` | `/device_authorization` | Device authorization (RFC 8628) |
| `GET`/`POST` | `/device` | Device user verification |
| `POST` | `/bc_authorize` | CIBA backchannel authentication |
| `GET`/`POST` | `/ciba` | CIBA demo user approval |
| `GET` | `/.well-known/openid-configuration` | OIDC Discovery |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 metadata |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 resource metadata |
| `GET` | `/.well-known/jwks.json` | Public JWK Set (RFC 7517) |

Authorization redirects include `iss` matching the configured issuer ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)). Clients that talk to multiple ASes should reject mismatched `iss`.

Resource servers can validate Bearer tokens and emit RFC 6750 / step-up challenges with [`pkg/oauth2/bearer`](pkg/oauth2/bearer).

## Common flows

### Authorization code (+ OIDC)

1. Browser: `GET /authorize?response_type=code&client_id=demo-client&redirect_uri=http://localhost:9000/callback&scope=openid&state=…` (add PKCE for public clients; optional `nonce`).
2. Exchange: `POST /token` with `grant_type=authorization_code`, `code`, `redirect_uri`, and client authentication.
3. With `openid` in scope, the token response includes a signed `id_token`. Call `GET /userinfo` with `Authorization: Bearer <access_token>`.
4. Logout: `GET /logout?id_token_hint=…&post_logout_redirect_uri=…&state=…` (URIs must be registered as `post_logout_redirect_uris`). The OP revokes tokens for the end-user, notifies RPs via front-channel iframes when `frontchannel_logout_uri` is registered, and redirects when permitted. Browser third-party cookie / iframe restrictions may limit front-channel reliability.

### Client credentials

`POST /token` with `grant_type=client_credentials` and confidential client auth.

### Device authorization

1. Device: `POST /device_authorization` with `client_id` (e.g. `tv-device`).
2. User opens `verification_uri` / `verification_uri_complete` and approves at `/device`.
3. Device polls `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.

### CIBA (poll mode)

1. Client: `POST /bc_authorize` with client auth, `scope=openid`, and `login_hint` (demo client `ciba-client`).
2. User approves at `/ciba` with the returned `auth_req_id` (demo consumption-device stand-in).
3. Client polls `POST /token` with `grant_type=urn:openid:params:grant-type:ciba` and `auth_req_id` until tokens (including `id_token`) are issued.

### Dynamic client registration (RFC 7591 / RFC 7592)

`POST /register` with JSON metadata (`redirect_uris`, `scope`, optional `grant_types` / `token_endpoint_auth_method`). The response is `201` with `client_id`, optional `client_secret`, `registration_access_token`, and `registration_client_uri`. Manage that client with Bearer `registration_access_token` on `GET`/`PUT`/`DELETE` `{registration_client_uri}`. Metadata advertises `registration_endpoint`.

### Step-up (RFC 9470)

Pass `acr_values` and/or `max_age` on authorize. Successful ID Tokens / JWT access tokens / introspection include `acr` and `auth_time`. If requirements cannot be met, `/authorize` redirects with `error=unmet_authentication_requirements`. Resource servers can challenge with `pkg/oauth2/bearer.StepUpChallenge`.

Further grants (token exchange, JWT/SAML assertions, DPoP, mTLS, JAR/PAR, RAR) are implemented; see [ARCHITECTURE.md](ARCHITECTURE.md) for the RFC map and package boundaries.

## Production

Before exposing an instance beyond local demos:

1. **TLS** — Terminate HTTPS at the edge. Do not expose `/token`, `/revoke`, or `/introspect` over cleartext.
2. **Issuer** — Set `-issuer` to your public `https` URL (no query or fragment). Metadata and `iss` must match what clients expect.
3. **Clients** — Register only HTTPS redirects (except loopback for native/dev). Prefer S256 PKCE; native/web `application_type` requires it. Disable open DCR (`-registration-open=false`) and require an initial access token outside local demos.
4. **Secrets & keys** — Do not commit real client secrets or private keys. Rotate signing keys via the key set and keep the full set at `jwks_uri` during grace periods.
5. **Storage** — Replace in-memory code/token/device/PAR stores with durable implementations of the `oauth2` store interfaces.
6. **Login & consent** — Replace `memory.FixedAuthenticator` with a real authenticator; return RFC 8176 `amr` values when applicable.
7. **Sender constraint** — Prefer DPoP- or mTLS-bound access tokens where clients allow it; keep short TTLs and audience restriction for unbound bearer tokens.

Security defaults and threat model: [ARCHITECTURE.md § Security](ARCHITECTURE.md#security).

## Develop

```bash
go test -cover ./...
```

CI on pull requests and `main`: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`go vet`, `go test -race`, `go build`).

### Toolchain mismatch (`go1.22.12` vs `go1.23.12`)

Usually `GOROOT` points at a different Go than `PATH` (common after switching mise versions):

```bash
cd go-auth
mise trust    # once
unset GOROOT
go clean -cache -testcache
go build ./...
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — layers, RFC mapping, JWT BCP, security, extension points
