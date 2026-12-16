# Architecture

OAuth 2.0 authorization server implementing [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) (authorization server role only).

## Layers

| Layer | Path | Responsibility |
|-------|------|----------------|
| Transport | `internal/oauth2/transport/http` | `/authorize`, `/token`, form parsing, RFC error responses |
| Use cases | `internal/oauth2/service` | Authorize and token grants |
| Domain | `internal/oauth2` | Types, scopes, errors, interfaces |
| JWT | `internal/jwt` | RFC 7519 claims, compact serialization, claim validation |
| JWS | `internal/jws` | RFC 7515 compact sign/verify; HS256/384/512 |
| JWA | `internal/jwa` | RFC 7518 RS*/ES*, key generation, rotatable `KeySet` (kid/alg → key) |
| JWK | `internal/jwk` | RFC 7517 public JWK/JWKS representation |
| JWE | `internal/jwe` | RFC 7516 compact encrypt/decrypt; RSA-OAEP* + AES-GCM |
| SD-JWT | `internal/sdjwt` | RFC 9901 selective disclosure issuance, presentation, verification, and KB-JWT |
| Storage | `internal/store/memory` | In-memory clients, codes, tokens |
| Observability | `internal/telemetry` | OpenTelemetry traces, metrics, log correlation |

## RFC mapping

| RFC 6749 section | Implementation |
|------------------|----------------|
| 3.1 Authorization endpoint | `GET/POST /authorize`, `AuthorizeService` |
| 3.2 Token endpoint | `POST /token`, `TokenService` |
| 4.1 Authorization code grant | `AuthorizeService` + `TokenService.authorizationCode` |
| 4.4 Client credentials grant | `TokenService.clientCredentials` |
| 6 Refreshing an access token | `TokenService.refreshToken` (rotation) |
| 5.1 Successful response | JSON token response, `Cache-Control: no-store` |
| 5.2 Error response | `writeTokenError`, authorize redirects per 4.1.2.1 |
| 2.3 Client authentication | HTTP Basic + body params, constant-time secret compare |
| RFC 7636 PKCE | `code_challenge` / `code_verifier` on auth code flow; required for public clients |
| RFC 7009 Token revocation | `POST /revoke`, client auth, `token` + optional `token_type_hint` |
| RFC 7662 Token introspection | `POST /introspect`, client auth, `active` + token metadata |
| RFC 8414 Authorization server metadata | `GET /.well-known/oauth-authorization-server` |
| RFC 7591 Dynamic Client Registration | `POST /register`; metadata `registration_endpoint`; open or initial-access-token policy |
| RFC 7592 Dynamic Client Registration Management | `GET`/`PUT`/`DELETE /register/{client_id}` with registration access token; credential rotation |
| RFC 9728 Protected resource metadata | `GET /.well-known/oauth-protected-resource`; AS `protected_resources`; bearer `resource_metadata` |
| RFC 8628 Device authorization grant | `POST /device_authorization`, `GET/POST /device`, device_code grant on `/token` |
| RFC 7519 JSON Web Token (JWT) | `internal/jwt` claims set, base64url compact form, `exp`/`nbf` validation |
| RFC 7515 JSON Web Signature (JWS) | `internal/jws` compact sign/verify; `alg=none` rejected by default; JWT introspection path |
| RFC 7518 JSON Web Algorithms (JWA) | `internal/jwa` RS256/ES256 (and RS*/ES* family), keygen, `KeySet` rotation hooks |
| RFC 7517 JSON Web Key (JWK) | `internal/jwk` + `GET /.well-known/jwks.json`; `jwks_uri` in RFC 8414 metadata |
| RFC 7516 JSON Web Encryption (JWE) | `internal/jwe` compact serialization; `RSA-OAEP`/`RSA-OAEP-256`/`dir` + `A128GCM`/`A192GCM`/`A256GCM` |
| RFC 9207 AS issuer identification | `iss` on authorize success/error redirects; metadata `authorization_response_iss_parameter_supported` |
| RFC 9068 JWT access tokens | Per-client `access_token_format=jwt`; `typ=at+jwt` via `jwa.KeySet`; claims `iss`/`sub`/`aud`/`exp`/`iat`/`client_id`/`scope`/`jti` |
| RFC 8707 Resource Indicators | `resource` on authorize/token/device; audience-restricted JWT/`aud` on introspection |
| RFC 6750 Bearer token usage | `pkg/oauth2/bearer` for resource servers: parse header, validate opaque/JWT, `WWW-Authenticate` |
| RFC 9701 JWT introspection response | `Accept: application/token-introspection+jwt`; signed response with `token_introspection` claim |
| RFC 8725 JWT BCP | Explicit alg allowlists; `alg=none` rejected by default; prefer `iss`/`aud`/`exp` checks; `typ` discrimination for access vs introspection JWTs |
| RFC 7638 JWK Thumbprint | `jwk.Key.ThumbprintSHA256` over required members only (RSA/EC/oct) |
| RFC 9278 JWK Thumbprint URI | `urn:ietf:params:oauth:jwk-thumbprint:sha-256:…` via `ThumbprintURI` / `ParseThumbprintURI` |
| RFC 7800 JWT `cnf` | `jwt.Confirmation` (`jkt`/`jwk`/`kid`/`jku`/`x5t#S256`) for PoP-bound tokens (DPoP/mTLS follow-ups) |
| RFC 9449 DPoP | Validate `DPoP` proofs on `/token`; issue `token_type=DPoP` with `cnf.jkt`; bind public-client refresh tokens; metadata `dpop_signing_alg_values_supported`; introspection `cnf` |
| RFC 8705 mTLS | `tls_client_auth` / `self_signed_tls_client_auth`; certificate-bound tokens via `cnf.x5t#S256`; metadata `tls_client_certificate_bound_access_tokens` |
| RFC 9126 PAR | `POST /par` issues single-use `request_uri`; `/authorize?client_id&request_uri`; metadata `pushed_authorization_request_endpoint` |
| RFC 9101 JAR | Signed `request` JWT on `/authorize` and `/par`; verify via client JWKS; metadata `request_object_signing_alg_values_supported` |
| RFC 9396 RAR | `authorization_details` on authorize/PAR/token; persisted on codes/tokens; introspection + JWT claim; metadata `authorization_details_types_supported` |
| RFC 7521 Assertions | Shared assertion claim validation + `AssertionRegistry` profiles; client_assertion auth and jwt/saml bearer grant hooks |
| RFC 7523 JWT Bearer | `JWTBearerGrantProfile` (trusted issuer JWKS) + `ClientAssertionJWTProfile` (`private_key_jwt` via client JWKS); `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` |
| RFC 7522 SAML 2.0 Bearer | `SAML2BearerGrantProfile` + `ClientAssertionSAML2Profile`; base64url Assertion XML; XML-DSig via trusted IdP certs; bearer SubjectConfirmation + Recipient |
| RFC 8693 Token Exchange | `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`; validate `subject_token`/`actor_token`; `resource`/`audience`/`scope`; response `issued_token_type`; JWT `act` claim |
| OpenID Connect Core 1.0 | `openid` scope → ID Token on code exchange (`iss`/`sub`/`aud`/`exp`/`iat`/`auth_time`/`nonce`/`amr`/`acr`); `GET/POST /userinfo` |
| OpenID Connect Discovery 1.0 | `GET /.well-known/openid-configuration`; OP metadata overlaps RFC 8414 fields (`grant_types_supported`, revoke/introspect/PAR, PKCE, JAR); `end_session_endpoint` |
| OpenID Connect RP-Initiated Logout 1.0 | `GET/POST /logout` with `id_token_hint` / `post_logout_redirect_uri` / `state`; revokes tokens for `sub`; client `post_logout_redirect_uris` |
| OpenID Connect Front-Channel Logout 1.0 | On logout, HTML page with iframes to RP `frontchannel_logout_uri?iss=&sid=`; ID Token `sid`; discovery `frontchannel_logout_*`; note: third-party cookie / iframe restrictions may limit reliability |
| OpenID Connect Session Management 1.0 | `session_state` on OIDC authorize redirects; `GET /check_session_iframe` OP iframe (`postMessage` `"unchanged"`/`"changed"`/`"error"`); `op_browser_state` cookie bound to `sid` (cleared on `/logout`); discovery `check_session_iframe` |
| OpenID Connect CIBA | `POST /bc_authorize` + poll `grant_type=urn:openid:params:grant-type:ciba`; demo approval at `/ciba`; metadata `backchannel_authentication_endpoint` |
| RFC 8176 Authentication Method Reference | `amr` on ID Tokens from `ResourceOwnerAuthenticator`; registry helpers in `internal/oauth2/amr.go`; optional client `required_amr` policy |
| RFC 10070 Assertion aud | Client-auth JWT `aud` must be sole AS issuer; grants may use issuer or token endpoint; `typ=client-authentication+jwt` accepted (missing typ allowed) |
| RFC 8252 OAuth for Native Apps | `application_type=native` (public); private-use / loopback / claimed-HTTPS redirect registration; loopback any-port match; PKCE + S256 required |
| RFC 9470 Step-Up Authentication | Authorize `acr_values` / `max_age`; `acr` + `auth_time` on ID Token, JWT access tokens, and introspection; `unmet_authentication_requirements`; RS `insufficient_user_authentication` challenge helpers; metadata `acr_values_supported` |
| RFC 9901 Selective Disclosure for JWTs (SD-JWT) | `internal/sdjwt` salted object/array/recursive disclosures, `_sd`/`_sd_alg` (`sha-256`/`sha-384`/`sha-512`), decoy digests, and `kb+jwt` Key Binding via `cnf.jwk` |

## JWT Best Current Practices (RFC 8725)

| Practice | go-auth behavior |
|----------|------------------|
| Explicit algorithm allowlists | `jws.VerifyOptions.Allowed` / `jwa.KeySet.VerifyOptions` list RS*/ES* (or HS* only when explicitly configured) |
| Reject `alg=none` | Default for JWS verify and JWT verifiers (`AllowNone` / `RejectUnsecured`) |
| Validate `iss` / `aud` / `exp` | Available via `jwt.ValidateOptions`; JWT access introspection enables issuer + exp |
| Avoid algorithm confusion | KeySet matches `kid`+`alg`; HS* and RS*/ES* are not mixed in the default AS key set |
| Distinguish JWT uses via `typ` | Access tokens use `at+jwt`; introspection responses use `token-introspection+jwt` |
| No JWT compression | Compact JWS only; no `zip` / compressed payloads |

## Security

Aligned with [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) (OAuth 2.0 Security Best Current Practice) where implemented:

| RFC 9700 topic | Status in go-auth |
|----------------|-------------------|
| Authorization code + PKCE (public clients) | Required (`code_challenge`); S256 preferred (RFC 7636) |
| No implicit grant (`response_type=token`) | Not implemented; metadata advertises `code` only |
| No resource owner password grant | Not implemented; rejected as `unsupported_grant_type` |
| Exact redirect URI matching | Required (loopback any-port exception per RFC 8252 §7.3) |
| Refresh token rotation | On every refresh |
| Sender-constrained access tokens | DPoP (`cnf.jkt`) and mTLS certificate-bound tokens (`cnf.x5t#S256`, RFC 8705) |
| Confidential client authentication | `client_secret_basic` / `client_secret_post`; secrets hashed at rest; constant-time compare |
| Native apps (RFC 8252) | Public + PKCE (S256); private-use / loopback / claimed-HTTPS redirects; no embedded-webview guidance for clients |

### Threat model (authorization server)

| Threat | Mitigations |
|--------|-------------|
| Authorization code interception / injection | Short-lived single-use codes; PKCE for public clients; replay revokes previously issued tokens for that code |
| Redirect URI manipulation | Exact string match against registered URIs; no wildcards (loopback port may vary) |
| Refresh token theft / reuse | Rotate on use; store hashes only |
| Client impersonation | Confidential clients require secret; public clients cannot use client credentials |
| Token leakage via logs / caches | Opaque tokens hashed at rest; token responses use `Cache-Control: no-store` |
| JWT algorithm confusion | JWS rejects `alg=none` by default; prefer RS*/ES* for multi-party validation |

### Deployment guidance

- Terminate TLS at the edge; never expose `/token`, `/revoke`, or `/introspect` over cleartext in production.
- Register only HTTPS redirect URIs (except local development loopbacks).
- Prefer `S256` PKCE; treat `plain` as legacy interoperability only. Clients with `application_type` `native` or `web` require S256.
- Keep client secrets out of source control; the example JSON is for demos.
- Rotate signing keys via `jwa.KeySet` and publish the full set at `jwks_uri` during grace periods.
- Prefer DPoP- or mTLS-bound access tokens for sender constraint. Short TTL and audience restriction still apply for unbound bearer tokens.

### Native apps (RFC 8252)

- Register native clients as `type=public` with `application_type=native`.
- Supported redirect URI shapes at registration: reverse-DNS private-use schemes (`com.example.app:/…`), loopback `http://127.0.0.1` / `http://[::1]` (any port at authorize time), or claimed HTTPS app links.
- Prefer loopback IP literals over `localhost` when registering desktop loopback redirects.
- Native apps MUST use an external user-agent (system browser / OS browser tab); embedded webviews are an anti-pattern and are not an AS feature—reject them in client integration reviews.
- PKCE with `S256` is required for native clients.

### Step-up authentication (RFC 9470)

Resource servers that need a stronger or fresher authentication event return:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="A different authentication level is required",
  acr_values="urn:mace:incommon:iap:silver",
  max_age="5"
```

`pkg/oauth2/bearer.StepUpChallenge` builds that challenge. Clients SHOULD re-authorize with the same `acr_values` / `max_age` on `/authorize` (or PAR/JAR). The AS:

- Requires the authenticator ACR to satisfy requested `acr_values` (otherwise `unmet_authentication_requirements`)
- Requires `auth_time` within `max_age` when present
- Emits `acr` and `auth_time` on ID Tokens, JWT access tokens, and introspection so the RS can re-evaluate

### OIDC Session Management 1.0 & browser constraints

OpenID Connect Session Management 1.0 relies on a hidden cross-origin OP iframe (`GET /check_session_iframe`) reading an OP-origin cookie (`op_browser_state`, bound to `sid` and non-`HttpOnly` so JavaScript can hash it via `document.cookie`) and responding to RP `postMessage` polls with `"unchanged"`, `"changed"`, or `"error"`.

Modern browser privacy controls constrain this flow:

- **Third-party cookie blocking & storage partitioning** (Safari ITP, Firefox ETP, Chrome third-party cookie restrictions) can prevent the OP iframe from reading `op_browser_state` when the RP and OP are on different eTLD+1 sites, causing false `"changed"` signals.
- **`SameSite=None; Secure`** is required for cross-site cookies over HTTPS; local HTTP development falls back to `SameSite=Lax`.
- **Iframe embedding**: `/check_session_iframe` intentionally omits `X-Frame-Options`; deployers using `Content-Security-Policy: frame-ancestors` should allowlist trusted RP origins.
- For reliable cross-site logout in modern browsers, pair with RP-Initiated Logout and Back-Channel Logout or short-lived tokens.

### Additional controls already in place

- Opaque tokens from `crypto/rand` (≥128 bits), stored hashed (SHA-256).
- Authorization codes use a 10-minute TTL.
- JWS verification rejects `alg=none` unless explicitly allowed; introspection can verify JWT access tokens when `JWTAccess` is configured.
- Prefer asymmetric JWA algorithms (RS*/ES*) for multi-party JWT validation; treat HS* as explicitly configured shared-secret only.

## Multi-issuer (hostname routing)

| Component | Path | Role |
|-----------|------|------|
| Issuers config | `internal/config/issuers.go` | `issuers.json` schema; inline `clients` and `keys` per entry; host uniqueness validation |
| Issuer runtime | `internal/oauth2/issuer/` | `Instance` (isolated services/stores per issuer), `Registry.ByHost` |
| HTTP routing | `internal/oauth2/transport/http` | Middleware resolves `Host` → instance; discovery, tokens, and JWKS use that issuer’s canonical URL |

`GET /health` and `GET /ready` bypass issuer routing. All OAuth/OIDC endpoints require an allowlisted `Host`.

## Extension points

Replace `memory` stores with persistent implementations of `oauth2.CodeStore` and `oauth2.TokenStore`. Load issuers from `-issuers-file` / `GO_AUTH_ISSUERS_FILE`, or use single-issuer shorthand via `-issuer`, `-clients-file`, and `-keys-file`. Clients may also be created at runtime via RFC 7591 `POST /register` (`ClientStore.SaveClient`). Signing keys are per-issuer inline entries (PEM or `private_key_file`) in the issuers file. Swap `memory.FixedAuthenticator` for a real login and consent UI; return RFC 8176 `amr` values on `AuthenticationResult` (demo default is `pwd`).

### Dynamic client registration (RFC 7591 / RFC 7592)

- Endpoint: `POST /register` with `application/json` client metadata; response `201` includes `client_id`, optional `client_secret`, `registration_access_token`, and `registration_client_uri`.
- Management: `GET`/`PUT`/`DELETE` on `registration_client_uri` (`/register/{client_id}`) authenticated with the registration access token (Bearer).
- `GET` rotates the registration access token; `PUT` replaces metadata and rotates registration access token plus `client_secret` for confidential clients; `DELETE` removes the client and revokes its tokens.
- Redirect URIs are validated with `ValidateRegisteredRedirectURI` (same rules as static config / RFC 8252).
- **Policy:** open registration is the demo default (`-registration-open=true`). Production SHOULD set `-registration-open=false` and `-registration-initial-access-token` (or `GO_AUTH_REGISTRATION_*` env vars) so registration requires a Bearer initial access token (RFC 7591 §3.1.1).
- Statically configured clients (JSON file) have no registration access token and cannot use the management endpoint.