# Customers

## Sponsor NeuralMimicry

This service is NeuralMimicry's open-source identity platform — registration, authentication, 2FA, passkeys, SSO, OIDC, and delegated group management, all deployable independently of the wider stack. NeuralMimicry is an independent open-source initiative and we rely on community support to sustain this work.

**[☕ Support us on Crowdfunder](https://www.crowdfunder.co.uk/p/qr/aWggxwPW?utm_campaign=sharemodal&utm_medium=referral&utm_source=shortlink)**

---

Customers is NeuralMimicry's dedicated identity service.
It owns user registration, login, logout, browser sessions, optional authenticator-app 2FA, passkey sign-in, SSO/OIDC exchange, profile management, and voice-token lifecycle.

## Why this repo exists

The original Refiner codebase had four operational concerns mixed together:

- Refiner workflows and job orchestration
- user registration and authentication
- token and billing logic
- speech-to-text

That split is now explicit:

- Refiner stays in `${NM_LOCAL_REPO_ROOT}/rag_demo`
- Customers lives in `${NM_LOCAL_REPO_ROOT}/customers`
- Billing lives in `${NM_LOCAL_REPO_ROOT}/billing`
- nmstt lives in `${NM_LOCAL_REPO_ROOT}/nmstt`
- nmchain in `${NM_LOCAL_REPO_ROOT}/nmchain` remains the audit ledger of record

The public API host remains `https://api.neuralmimicry.ai`.
Refiner proxies auth routes there so the frontend commercial site at `https://neuralmimicry.ai` does not need a second backend host.

## Topology

Request path for public users:

1. Browser loads `https://neuralmimicry.ai`
2. Frontend calls `https://api.neuralmimicry.ai`
3. Traffic enters the internal network through the edge proxy
4. Traffic is routed onward to the cluster gateway and the tenant Kubernetes services
5. Refiner proxies auth/session/profile/voice-token routes to Customers when the split-service env is configured

Service interactions:

- Refiner reads session state from Customers through `/api/session`
- Refiner resolves voice tokens through `/api/internal/voice/resolve`
- Billing verifies passwords through `/api/internal/credentials/verify`
- Customers emits identity and login events to nmchain when `CUSTOMERS_CHAIN_*` is configured

## Responsibilities

Customers owns:

- first-user bootstrap and local account creation
- admin-managed local user creation and password resets
- password verification and login throttling
- authenticator-app 2FA enrolment and verification for local accounts
- passkey registration, passkey sign-in, and passkey lifecycle management for local accounts
- self-service password changes
- browser session cookies
- SSO token issue/exchange
- OIDC login and callback handling
- user profile reads and updates
- group and service catalog state
- delegated group memberships and service grants
- hierarchical team ownership and membership metadata
- team invitations, acceptance/rejection, and leaving a team
- voice-token issue, list, revoke, and internal resolution

Customers does not own:

- job execution
- token balances or payment settlement
- speech recognition

## Team model

Customers keeps the top-level identity role model intentionally small:

- `admin`
- `user`

Team collaboration is tracked separately from those global roles:

- a user can create a team they own
- admins can create nested teams through `parent_id`
- a team owner can invite another existing user into that team
- the invitee can accept or reject the invitation
- an active team member can later leave the team and still keep their individual user account

Session, profile, and internal credential responses now include additive team/group context so downstream services can consume it without a second identity lookup.
Profile and session responses also carry the validated `settings` block used by Refiner's Control Room so the public contract stays stable when auth/profile routes are proxied through Customers.

## Authorisation model

Customers is now the shared authorisation source of truth for the commercial stack as well as identity.

Built-in groups:

- `user`
- `admin`

Every account still has a top-level role (`user` or `admin`), and that role is treated as an implicit membership in the matching built-in group.
Additional explicit group memberships are stored separately and can use one of two membership roles:

- `member`
- `manager`

Service accounts are first-class principals for backend-to-backend calls.
They:

- are stored separately from human users
- can join explicit groups and inherit only those group grants
- can be issued normal Customers bearer tokens
- resolve through `/api/session` with `identity_type: service_account` and `role: service_account`

Service accounts do not inherit the built-in `user` group or any human fallback grants.

Internal service identities are reserved:

- A service account is trusted as an internal actor on `/api/internal/*` routes only when it carries the explicit `internal_service: true` claim **and** its `service_key` names one of `CUSTOMERS_APP_TOKENS`. The name alone is never trusted, and Billing applies the same rule.
- Only platform admins can set `internal_service` (`POST /api/service-accounts` with `"internal_service": true`). A non-admin who sends it gets `403`.
- Only platform admins can bind a service account to a reserved internal `service_key`: the app-token names plus `CUSTOMERS_RESERVED_SERVICE_KEYS`. A delegated manager gets `403 reserved_service_key`.
- Internal service accounts can be managed (tokens issued, disabled, re-enabled) only by platform admins.
- Accounts declared in `CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS` are operator-controlled, so they are internal by default. Add `"internal_service": false` to an entry to opt out.
- `/api/session` for a service-account token includes `internal_service` (boolean).

Service access is managed through a service catalog plus group-scoped grants.
Each service has a public visibility level:

- `none`
- `request`
- `observe`
- `use`
- `control`

Delegation rules:

- platform admins can manage the entire group tree
- group managers can manage the group they manage plus descendant groups
- built-in system groups (`user`, `admin`) stay reserved for platform admins
- child group direct grants are bounded by the parent group's effective grant for the same service
- child groups do not inherit new services automatically; they must be granted explicitly, and those grants cannot exceed the parent

This lets NeuralMimicry delegate billing/admin/customer capabilities hierarchically without letting a lower level exceed the one above it.

Session/profile/internal identity payloads now include:

- `group_memberships`
- `manageable_groups`
- `visible_groups`
- `service_access`
- `visible_services`

Downstream services consume those resolved fields directly instead of reimplementing group and service policy.

## API surface

HTML routes:

- `GET /login`
- `GET /register`
- `GET /setup`
- `GET /logout`
- `GET /oidc/login`
- `GET /oidc/callback`
- `GET /sso`

Public JSON routes:

- `GET /api/health`
- `GET /api/version`
- `GET /api/auth/config`
- `POST /api/setup`
- `POST /api/register`
- `POST /api/login`
- `POST /api/login/mfa/totp`
- `POST /api/logout`
- `GET /api/session`
- `GET|POST /api/profile`
- `POST /api/profile/password`
- `POST /api/profile/mfa/totp/start`
- `POST /api/profile/mfa/totp/verify`
- `POST /api/profile/mfa/totp/disable`
- `POST /api/profile/passkeys/register/options`
- `POST /api/profile/passkeys/register/verify`
- `DELETE /api/profile/passkeys/<credential_id>`
- `POST /api/passkeys/authenticate/options`
- `POST /api/passkeys/authenticate/verify`
- `GET|POST /api/users`
- `POST /api/users/<username>/password`
- `GET /api/services`
- `GET|POST /api/groups`
- `GET /api/groups/<group_key>`
- `POST /api/groups/<group_key>/members`
- `DELETE /api/groups/<group_key>/members/<username>`
- `POST /api/groups/<group_key>/grants`
- `DELETE /api/groups/<group_key>/grants/<service_key>`
- `GET|POST /api/service-accounts`
- `GET /api/service-accounts/<service_account_id>`
- `POST /api/service-accounts/<service_account_id>/tokens`
- `DELETE /api/service-accounts/<service_account_id>/tokens/<token_id>`
- `POST /api/service-accounts/<service_account_id>/tokens/<token_id>/rotate`
- `POST /api/service-accounts/<service_account_id>/disable`
- `GET|POST /api/profile/orchestrator-tokens`
- `PATCH|DELETE /api/profile/orchestrator-tokens/<token_id>`
- `POST /api/profile/orchestrator-tokens/<token_id>/rotate`
- `GET /api/admin/token-audit` (platform admins)
- `GET|POST /api/teams`
- `GET /api/teams/<team_id>`
- `POST /api/teams/<team_id>/invite`
- `POST /api/teams/<team_id>/leave`
- `POST /api/team-invitations/<invitation_id>/accept`
- `POST /api/team-invitations/<invitation_id>/reject`
- `POST /api/sso/issue`
- `POST /api/oidc/exchange`
- `GET /api/authz/nginx`
- `GET|POST /api/voice/tokens`
- `DELETE /api/voice/tokens/<token_id>`

Internal JSON routes protected by trusted internal bearer tokens:

- `POST /api/internal/voice/resolve`
- `POST /api/internal/credentials/verify`
- `GET /api/internal/users/<username>`

## Storage model

Customers supports two backends:

- Postgres-backed central store for production
- file-backed store for fallback and local development

The production default in the Continuum deployment is the shared tenant Postgres service:

- host: `postgres.postgres.svc.cluster.local`
- port: `5432`
- database: `continuum` by default unless overridden through the shared auth host vars

That keeps user/session/voice-token records in the cluster relational store rather than per-pod local files.
The same user metadata record now also holds validated profile settings defaults, so Refiner and Customers can share one source of truth for profile-backed LLM, assistant, solver, and UI preferences.

Relevant tables created in Postgres include:

- `nm_users`
- `nm_teams`
- `nm_team_memberships`
- `nm_groups`
- `nm_group_memberships`
- `nm_service_catalog`
- `nm_group_service_grants`
- `nm_service_accounts`
- `nm_auth_tokens`
- `nm_token_accounts`
- `nm_token_ledger_entries`

The token-ledger tables remain present because the original shared store schema was extracted intact, but billing responsibility now lives in the Billing service. Customers should be treated as the source of truth for identity, not balances.

For pod-local fallback state and any file-backed development mode, the Continuum role also provisions an NFS-backed PVC on the `continuum-shared` storage class with `ReadWriteMany`.
That avoids tying stateful failover behavior to a single node-local filesystem.

## Session and sign-in security

**Browser sessions are revocable.** Every sign-in creates a `session` record in `nm_auth_tokens` (or `auth_tokens.json` on the file store). The signed cookie carries that record's token, and every request checks that the record is still active and belongs to the cookie's user.

- **Logout** revokes the record, so a copied cookie stops working.
- **Self-service password change** revokes every other browser session and every login-issued bearer token. The browser that made the change stays signed in and receives a new access token.
- **Admin password reset** revokes all of the user's sessions, login-issued bearer tokens and orchestrator (AARNN client) tokens. It is the recovery path for a compromised account.
- **Not revoked:**
  - Orchestrator tokens survive a self-service change. They are durable credentials the user manages on the account page.
  - Operator-declared bootstrap tokens are never revoked by a password change.
- **Session records are not bearer tokens.** They are rejected in `Authorization` headers.
- **Lifetime:** the record and the cookie signature share `CUSTOMERS_SESSION_TTL` (default 31 days).

**Sign-in throttling and client addresses.**

- `X-Forwarded-For` is believed only when the TCP peer is listed in `CUSTOMERS_TRUSTED_PROXIES`. The header is then read from the right, skipping trusted hops. With no proxies configured the header is ignored, and the TCP peer is the client address, both for throttling and for the `remote_addr` written to nmchain.
- Failed password and TOTP checks are limited in two ways:
  - per account and client address, by `CUSTOMERS_LOGIN_MAX_ATTEMPTS` (default 6);
  - per account whatever the address, by `CUSTOMERS_LOGIN_ACCOUNT_MAX_ATTEMPTS` (default 20).
  - Both use the window `CUSTOMERS_LOGIN_WINDOW_SEC` (default 600 s).
  - The per-account limit means an attacker can lock an account out for one window. That is the accepted trade-off against unlimited guessing.
- A pending TOTP sign-in accepts `CUSTOMERS_TOTP_CHALLENGE_MAX_ATTEMPTS` wrong codes (default 5) and is then discarded. Replaying the pending-challenge cookie does not restore the allowance, because the count is kept server-side against a random challenge id.
- **Known limit:** the counters are per process. With N replicas the effective limits are N times the configured values. A shared counter store (Postgres or Redis) is follow-up work.

**TOTP secrets at rest.**

- TOTP secrets are encrypted with the key ring from `CUSTOMERS_MFA_ENCRYPTION_KEY`: comma-separated Fernet keys, primary first.
- The ring also holds keys derived from `CUSTOMERS_MFA_LEGACY_SECRET_KEYS` and from the current `CUSTOMERS_SECRET_KEY`. Those decrypt enrolments made before the dedicated key existed. A secret read under a non-primary key is re-encrypted under the primary key on the user's next successful TOTP sign-in.
- **Sign-in fails closed.** If an enabled secret cannot be decrypted, sign-in returns `503 mfa_unavailable`, and the error is logged with the user name. The password alone is never enough.
- An unreadable secret is preserved, never erased, so restoring the key restores the factor.
- An invalid `CUSTOMERS_MFA_ENCRYPTION_KEY` stops the service at start-up.

## Auditing with nmchain

When `CUSTOMERS_CHAIN_API_BASE` and `CUSTOMERS_CHAIN_API_TOKEN` are set, Customers writes:

- identity upserts
- successful login observations

This creates an immutable link between account lifecycle events and the token/payment events written by Billing.

## Configuration

Core runtime variables:

- `CUSTOMERS_HOST`
- `CUSTOMERS_PORT`
- `CUSTOMERS_SECRET_KEY`
- `CUSTOMERS_APP_TOKENS`
- `CUSTOMERS_AUTH_MODE` = `local`, `oidc`, or `mixed`
- `CUSTOMERS_PASSWORD_MIN_LENGTH`
- `CUSTOMERS_ALLOW_SETUP`
- `CUSTOMERS_SELF_REGISTRATION_ENABLED`
- `CUSTOMERS_AUTH_CHALLENGE_TTL`
- `CUSTOMERS_TOTP_ISSUER`
- `CUSTOMERS_PASSKEY_RP_ID`
- `CUSTOMERS_PASSKEY_RP_NAME`
- `CUSTOMERS_PASSKEY_ALLOWED_ORIGINS`
- `CUSTOMERS_BOOTSTRAP_GROUPS`
- `CUSTOMERS_BOOTSTRAP_SERVICE_CATALOG`
- `CUSTOMERS_BOOTSTRAP_GROUP_SERVICE_GRANTS`
- `CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS`
- `CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS`
- `CUSTOMERS_SESSION_COOKIE_NAME`
- `CUSTOMERS_COOKIE_DOMAIN`
- `CUSTOMERS_COOKIE_SAMESITE`
- `CUSTOMERS_SECURE_COOKIES`
- `CUSTOMERS_ENFORCE_HTTPS`
- `CUSTOMERS_CORS_ORIGINS`
- `CUSTOMERS_STATE_DIR`
- `CUSTOMERS_SESSION_TTL`: browser session lifetime in seconds (default `2678400`, 31 days)
- Token policy (G3; durations take seconds or an `s`/`m`/`h`/`d` suffix; see "Token lifetimes, scopes and the Bearer prefix"):
  - `CUSTOMERS_SERVICE_ACCOUNT_TOKEN_DEFAULT_TTL` (default `90d`)
  - `CUSTOMERS_SERVICE_ACCOUNT_TOKEN_MAX_TTL` (default `365d`)
  - `CUSTOMERS_ORCHESTRATOR_TOKEN_DEFAULT_TTL` (default `24h`)
  - `CUSTOMERS_ORCHESTRATOR_TOKEN_MAX_TTL` (default `24h`)
  - `CUSTOMERS_TOKEN_ROTATION_MAX_OVERLAP` (default `7d`)
  - `CUSTOMERS_LEGACY_TOKEN_POLICY` = `warn` (default) or `deny`
  - `CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL`: ISO-8601 date or date-time after which legacy tokens are refused
  - `CUSTOMERS_REQUIRE_BEARER_PREFIX` (default `true`; `false` is a rollback switch only)
- `CUSTOMERS_TRUSTED_PROXIES`: comma-separated CIDRs of every proxy hop that appends `X-Forwarded-For`, such as the ingress pod network and the edge proxy's address as the ingress sees it. Empty means ignore the header.
- `CUSTOMERS_LOGIN_MAX_ATTEMPTS`: failed checks per account and client address (default `6`)
- `CUSTOMERS_LOGIN_ACCOUNT_MAX_ATTEMPTS`: failed checks per account across all addresses (default `20`)
- `CUSTOMERS_LOGIN_WINDOW_SEC`: throttle window in seconds (default `600`)
- `CUSTOMERS_TOTP_CHALLENGE_MAX_ATTEMPTS`: wrong codes per pending TOTP sign-in (default `5`)
- `CUSTOMERS_MFA_ENCRYPTION_KEY`: comma-separated Fernet keys for TOTP secrets, primary first. Generate one with `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`.
- `CUSTOMERS_MFA_LEGACY_SECRET_KEYS`: previous `CUSTOMERS_SECRET_KEY` values, decrypt-only, for enrolments made before the dedicated key
- `CUSTOMERS_RESERVED_SERVICE_KEYS`: service keys only admins may bind service accounts to (default `refiner,billing,customers,nmchain,aarnn,conductor,continuum,gail,tracey`, plus the app-token names)
- `CUSTOMERS_AUTHZ_ASSERTION_KEYS`: comma-separated `<key id>:<master secret>` pairs (ids of 1-32 letters, digits, `_` or `-`; secrets of 32 characters or more). When set, a service-scoped `/api/authz/nginx` answer (`?service=<key>`) also carries `X-Auth-Request-Assertion`, described below. Empty (the default) turns it off. A malformed value stops the service at start-up.
- `CUSTOMERS_AUTHZ_ASSERTION_ACTIVE_KEY_ID`: the key id that signs (default: the first listed)
- `CUSTOMERS_AUTHZ_ASSERTION_TTL`: assertion lifetime, 1-300 seconds (default `60`)

### Identity assertions for services behind an ingress

An ingress forwards `X-Auth-Request-User` from the auth-url answer, but a service that trusts that header alone also trusts anything that reaches it without passing the ingress. With `CUSTOMERS_AUTHZ_ASSERTION_KEYS` set, a successful service-scoped answer adds:

```
X-Auth-Request-Assertion: v1.<kid>.<payload>.<mac>
```

- `payload` is unpadded base64url JSON `{"sub", "aud", "lvl", "iat", "exp"}`: the user, the requested service key (the audience), the requested level, and the issue and expiry times in Unix seconds.
- `mac` is unpadded base64url HMAC-SHA256 over `v1.<kid>.<payload>`. Its key is the audience key, `derive_service_key(master, audience)`: unpadded base64url HMAC-SHA256 of `customers-authz-assertion/v1/<audience>` under the master secret of `<kid>`. Give each service only its own audience key, never the master, so a key read out of one service cannot mint assertions for another.
- A service lists the header in the ingress's `auth-response-headers`, so the ingress overwrites any value a client sends. It then checks the MAC in constant time, its own service key as `aud`, the level it needs, and the times within a clock-skew bound (30 s in the reference verifier). A captured assertion can be replayed only until it expires.
- `customers_service.identity_assertion.verify` is the reference verifier.
- To rotate without refusals: give every service the new audience key next to the old one, add the new id to `CUSTOMERS_AUTHZ_ASSERTION_KEYS`, make it `CUSTOMERS_AUTHZ_ASSERTION_ACTIVE_KEY_ID`, then remove the old id everywhere once the lifetime plus the skew has passed.

Database configuration:

- `CUSTOMERS_DB_DSN`
- `CUSTOMERS_DB_HOST`
- `CUSTOMERS_DB_PORT`
- `CUSTOMERS_DB_NAME`
- `CUSTOMERS_DB_USER`
- `CUSTOMERS_DB_PASSWORD`
- `CUSTOMERS_DB_SSLMODE`
- `CUSTOMERS_DB_CONNECT_TIMEOUT`
- `CUSTOMERS_DB_POOL_MIN`
- `CUSTOMERS_DB_POOL_MAX`
- `CUSTOMERS_DB_POOL_TIMEOUT`

OIDC and SSO:

- `CUSTOMERS_OIDC_ENABLED`
- `CUSTOMERS_OIDC_EXCHANGE_ENABLED`
- `CUSTOMERS_OIDC_ISSUER`
- `CUSTOMERS_OIDC_CLIENT_ID`
- `CUSTOMERS_OIDC_CLIENT_SECRET`
- `CUSTOMERS_OIDC_REDIRECT_URI`
- `CUSTOMERS_OIDC_SCOPE`
- `CUSTOMERS_OIDC_ALLOWED_AUDIENCES`
- `CUSTOMERS_OIDC_ALLOWED_REDIRECT_URIS`
- `CUSTOMERS_OIDC_ADMIN_DOMAINS`
- `CUSTOMERS_OIDC_ADMIN_GROUPS`
- `CUSTOMERS_SSO_TTL`
- `CUSTOMERS_SSO_STORE`
- `CUSTOMERS_SSO_REDIS_URL`
- `CUSTOMERS_SSO_REDIS_PREFIX`

The first OIDC sign-in creates the account. From then on the account belongs to
the issuer and subject it was created with. A sign-in with the same name and any
other identity changes nothing: the API answers 409 `account_conflict`, the
browser returns to the login page, and the service log gets an `audit:` line.

`CUSTOMERS_OIDC_ADMIN_DOMAINS` applies to the `email` claim, and only when the
provider also sends `email_verified`. For a provider that does not send it, use
`CUSTOMERS_OIDC_ADMIN_GROUPS`.

Audit integration:

- `CUSTOMERS_CHAIN_API_BASE`
- `CUSTOMERS_CHAIN_API_TOKEN`
- `CUSTOMERS_CHAIN_APP_ID`
- `CUSTOMERS_CHAIN_TIMEOUT`

## Local development

Customers targets Python 3.13.

Create a virtual environment and install the package:

```bash
python3.13 -m venv .venv
. .venv/bin/activate
pip install -e .[dev]
```

Run with the file-backed store:

```bash
export CUSTOMERS_SECRET_KEY='change-me'
export CUSTOMERS_APP_TOKENS='refiner=dev-refiner-token,billing=dev-billing-token'
export CUSTOMERS_BOOTSTRAP_GROUPS='[{"key":"user","name":"User","system":true},{"key":"admin","name":"Admin","system":true}]'
export CUSTOMERS_BOOTSTRAP_SERVICE_CATALOG='[{"service_key":"refiner","display_name":"Refiner","public_access_level":"request"},{"service_key":"billing","display_name":"Billing","public_access_level":"none"}]'
export CUSTOMERS_BOOTSTRAP_GROUP_SERVICE_GRANTS='[{"group_key":"user","service_key":"refiner","access_level":"use"},{"group_key":"user","service_key":"billing","access_level":"use"}]'
export CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS='[{"service_account_id":"conductor-sync","display_name":"Conductor Sync","service_key":"conductor","groups":["admin"]}]'
export CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS='[{"service_account_id":"conductor-sync","token":"dev-conductor-service-token","label":"bootstrap-conductor"}]'
python -m customers_service
```

Health check:

```bash
curl http://127.0.0.1:5010/api/health
```

Tests run against the file store by default. To run the same suite against PostgreSQL, start a disposable database. Every test wipes its `public` schema:

```bash
pytest -q
podman run --rm -d --name customers-test-pg -e POSTGRES_PASSWORD=test \
  -p 127.0.0.1:55432:5432 docker.io/library/postgres:17-alpine -c fsync=off
CUSTOMERS_TEST_POSTGRES_DSN=postgresql://postgres:test@127.0.0.1:55432/postgres pytest -q
podman stop customers-test-pg
```

## Container build

```bash
podman build -t ghcr.io/neuralmimicry/customers:latest -f Containerfile .
```

## Continuum deployment

Tenant playbook:

- `${SWARMHPC_ROOT}/swarmhpc/ansible/continuum_tenant_customers_site.yml`

Role:

- `roles/continuum_tenant_customers`

Deployment defaults assume:

- internal service URL `http://customers.customers.svc.cluster.local:5010`
- shared Postgres service `postgres.postgres.svc.cluster.local:5432`
- generated app tokens for `refiner` and `billing` remain available for compatibility allow-lists
- Customers bootstraps managed backend service accounts and writes their bearer tokens under `.secrets/customers/<inventory-host>/<service>_access_token`
- Customers uses its own Customers-issued service-account token for nmchain by default
- persistent NFS-backed state PVC for local-store fallback and SSO artifacts

## Upgrade notes: identity trust and session revocation

This release fixes IDPAY-G03, G05, G06, G07 and G08 from the 2026-11-29 estate audit. Before and after deploying:

1. **Deploy Customers before Billing's matching change.** Billing trusts a service-account token only when `/api/session` reports `internal_service: true`, and older Customers images do not send that field.
   - After deploying Customers, check that each internal service token resolves with `internal_service: true` before rolling out Billing:

     ```bash
     curl -s -H "Authorization: Bearer $TOKEN" http://customers.customers.svc.cluster.local:5010/api/session
     ```
2. **The PostgreSQL migration runs automatically.** On start-up the service runs `ALTER TABLE nm_service_accounts ADD COLUMN IF NOT EXISTS internal_service BOOLEAN NOT NULL DEFAULT FALSE`.
   - Accounts in `CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS` are marked internal on the same start.
   - Service accounts that an admin created through the API stay `internal_service: false`. If one of them must keep calling internal routes, recreate it as an admin with `"internal_service": true`.
3. **Users sign in again once.** Cookies issued before this release carry no server-side session id and are rejected. Bearer access tokens and orchestrator tokens are not affected.
4. **Set `CUSTOMERS_TRUSTED_PROXIES`** to the proxy hops in front of Customers: the ingress-nginx pod CIDR, and the edge proxy if the ingress appends its address. Until it is set, every request appears to come from the ingress pod. Per-address throttling then behaves as per account, which is safe but coarse.
5. **Set `CUSTOMERS_MFA_ENCRYPTION_KEY`** to a new Fernet key, generated and stored as a secret. Existing enrolments keep working through the legacy key and move to the new key as users sign in.
   - Before rotating `CUSTOMERS_SECRET_KEY`, add its old value to `CUSTOMERS_MFA_LEGACY_SECRET_KEYS`. Otherwise users who have not signed in since the MFA key was set will get `mfa_unavailable`.
6. **Bootstrap no longer re-enables anything:**
   - A service account disabled through the API stays disabled across restarts. Re-enable it with `POST /api/service-accounts/<id>/disable` and `{"disabled": false}`.
   - A revoked bootstrap token value stays revoked. Rotate a bootstrap token by changing its value.
   - On the file store, bootstrap changes (display name, groups, flags) now apply on every start, as they do on PostgreSQL. Before this release the file store skipped them after the first boot.

## Token lifetimes, scopes and the Bearer prefix (G3)

Estate MCP plan M0, gap G3. Every value below is configurable; the defaults are proposals for the owner.

| Token | Default lifetime | Maximum | Notes |
|---|---|---|---|
| Service-account token (`POST /api/service-accounts[/<id>/tokens]`) | 90 days | 365 days | `ttl_seconds` / `token_ttl_seconds` above the maximum → `400 token_ttl_exceeds_maximum`; `0` or negative → `400`. A token can no longer be issued without an expiry. |
| Orchestrator (personal, AARNN client) token | 24 h | 24 h | Scoped; see below. |
| Login access token | `CUSTOMERS_ACCESS_TOKEN_TTL` (12 h) | — | Unchanged. |

**Rotation.** `POST /api/service-accounts/<id>/tokens/<token_id>/rotate` with optional `ttl_seconds`, `label` and `overlap_seconds`. It issues a new token and revokes the old one immediately. With `overlap_seconds` (up to `CUSTOMERS_TOKEN_ROTATION_MAX_OVERLAP`), the old token keeps working that long, so a service can roll to the new value without an outage. Only a manager of the account can rotate.

**Scoped orchestrator tokens.** `POST /api/profile/orchestrator-tokens` takes `scopes`, either as `"aarnn:use gail:observe"`, `["aarnn:use"]` or `{"aarnn": "use"}`, with levels `observe`, `use` or `control`.
- Every scope must be at or below what the user holds at issue time (`400 scope_exceeds_grant`). Without `scopes`, the token gets the user's current AARNN grant only; a user without AARNN access gets `400 scopes_required`.
- On every request the token's identity is clamped to the lower of its scope and the user's current grant. Revoking a grant also narrows existing tokens.
- A scoped token has no admin role and no group memberships. It is meant for other services through `/api/session` and `/api/authz/nginx`, and it cannot use Customers' own account, user or admin API.

Expiry:
- `expires_in_seconds` is strict: above the maximum → `400`.
- The account page's older `expires_in_days` is clamped to the maximum, and its `0` gets the default; both return a `warnings` entry.
- An edit (`PATCH`) may only bring an expiry forward. Extending a token means rotating it.

**Bearer prefix.** Only `Authorization: Bearer <token>` is read (the scheme is case-insensitive). A bare value or another scheme is ignored, including for `CUSTOMERS_APP_TOKENS` on internal routes. `CUSTOMERS_REQUIRE_BEARER_PREFIX=false` restores bare values with a warning, as a rollback switch.

**Legacy tokens and the grace mechanism.** A token issued before this release that breaks a rule is *legacy*. That means:
- an access or service-account token with no expiry (every operator bootstrap token today);
- an orchestrator token with no expiry or no scopes;
- a service-account or orchestrator token whose remaining lifetime exceeds the maximum.

How legacy tokens are treated:
- `CUSTOMERS_LEGACY_TOKEN_POLICY=warn` (default): they keep working. Each one is logged once an hour with its id, kind, owner, label and reasons, never its value. `/api/session` shows the reasons in `credential.policy_warnings`.
- `deny`: they are refused.
- After `CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL` they are refused whatever the policy.

`GET /api/admin/token-audit` lists every active non-compliant token (`?all=1` lists all) with id, owner, kind, label, bootstrap flag, dates and reasons. It never returns token values or hints.

Every bearer identity in `/api/session` now carries `credential`: `kind`, `token_id`, `expires_at`, `policy_warnings` and, for orchestrator tokens, `scopes`/`scope`.

**Bootstrap tokens** (`CUSTOMERS_BOOTSTRAP_ACCESS_TOKENS`, `CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS`):
- An item may set an absolute `expires_at` (ISO-8601). It always applies and is the recommended form.
- `ttl_seconds` now counts from the first declaration and no longer slides forward on every restart.
- Removing a token from the list does not revoke it. Revoke it through the API, or let the grace deadline end it.

## Upgrade notes: token policy (G3)

1. **Deploy as-is: nothing breaks.** Existing bootstrap and orchestrator tokens are legacy and keep working under the default `warn` policy. Every estate client already sends `Bearer `.
2. **Find the legacy tokens.** Read the `legacy bearer token` log lines, or call `GET /api/admin/token-audit` as an admin.
3. **Re-issue them with an expiry.** For each bootstrap service-account token, generate a new value, declare it with `expires_at`, roll the consuming service, then revoke the old row. Users rotate their AARNN tokens from the account page.
4. **Set `CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL`**, then `CUSTOMERS_LEGACY_TOKEN_POLICY=deny` once the audit is empty.

Rollback: revert the image. Tokens issued by this release keep working on older images, which ignore their scopes; so revert only together with revoking scoped tokens if their narrowing matters.

## Interoperability contract

For the split platform to be fully functional:

- Refiner should point `REFINER_CUSTOMERS_API_BASE` at Customers
- Billing should point `BILLING_CUSTOMERS_API_BASE` at Customers
- Refiner and Billing should use their own Customers-issued service-account tokens for protected internal routes
- nmchain should use Customers for session resolution, not Refiner

See also:

- `${NM_LOCAL_REPO_ROOT}/rag_demo/SERVICE_SPLIT_ARCHITECTURE.md`
