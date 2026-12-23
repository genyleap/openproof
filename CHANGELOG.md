# Changelog

Notable user-facing changes to OpenProof are recorded here.

## 1.2.1 — Native runtime reliability

- Continue migrating account, authentication, OAuth, evidence and PostgreSQL
  request paths to native C++26 coroutine and module ownership.
- Write pre-rendered console log records directly as bytes, preserving the
  per-record flush and reporting output failures without a formatting step.
- Bind the E2E process-start metric to the selected executable's version,
  including pinned historical benchmark binaries; reject stale labels and
  incorrect counters.
- Tighten source ownership and focused regression coverage. Official release
  qualification and native package publication remain separate gates.

## 1.2.0 — Post-quantum cryptography

- Introduce opt-in Pure ML-DSA-65 (FIPS 204) OIDC ID-token signing, with
  RFC 9964 AKP public JWKs and discovery metadata. Explicitly allowlisted
  clients fail closed on signing errors; RS256 remains the default.
- Support retention of retiring ML-DSA public verification keys and key
  rotation without exposing private material.
- JavaScript SDK supports explicit ML-DSA-65 verification, pins the expected
  algorithm and rejects malformed/ambiguous keys, tampering and downgrade.
- Build release packages against isolated OpenSSL 3.5.9 LTS and include its
  runtime libraries; do not replace the host's system OpenSSL.
- Document independent hybrid X25519MLKEM768 TLS termination, operator-owned
  key management and migration requirements in [PQC](docs/PQC.md).
- Dedicated native and SDK qualification covers classical compatibility,
  genuine issuer interoperability, key rollover and negative tests.
  PQC signing remains opt-in; JARM, DPoP, other SDKs and certificate
  signatures are not converted to post-quantum cryptography.

## 1.1.0 — 2026-12-01

- Consolidated native coroutine HTTP, PostgreSQL I/O, gateway and authentication
  paths with bounded execution, cancellation and tenant-bound persistence.
- Preserve published migration checksums and consolidate the migration baseline;
  add active-session recency and verification reservation generation.
- Native external login requires an existing active identity link. Explicit
  authenticated connections and independent signup remain separate ceremonies.
- Operator rehearsals validated RC7 restore, rollback, session and OAuth token
  continuity, registered public clients and EOA wallet linking.
- See [qualification](docs/RC7_COROUTINE_QUALIFICATION.md) and
  [benchmarks](docs/BENCHMARKS.md) for the deployed development artifact and
  the failed historical efficiency gate. No new published release is implied.
- Update Docs MCP cross-spawn lockfile dependency to fix GHSA-ghv9-86vm-4v8m
  without changing the C++ runtime.

### Federated registration hardening

- Added `OPENPROOF_EMAIL_CONVERGENCE_DISABLED_PROVIDERS` to reject unsolicited
  account linking by shared verified email without creating duplicate identities.
  Existing linked-provider sign-in and explicit authenticated connection work
  as before. Self-provisioning for new emails remains a separate policy decision.
  The historical default is preserved for compatibility.

- Added `OPENPROOF_SELF_PROVISIONING_DISABLED_PROVIDERS`, a deny-only list
  (or `*`) for first-login account creation across all configured external
  providers. Existing linked-provider sign-in and explicit authenticated
  account connection remain unaffected. Invalid lists and unknown provider
  names fail startup instead of silently weakening the policy.

## 1.1.0-rc7 — 2026-11-18

### Authentication and security fixes since RC6

- Added an opt-out for **automatic Ethereum wallet identity creation** through
  `OPENPROOF_ETHEREUM_WALLET_SELF_PROVISIONING=false`. Previously linked wallets
  continue to sign in and an authenticated user can still link a verified new
  wallet. The default remains `true` for backwards compatibility; deployers
  must opt out explicitly to block first-time wallet-only self-registration.
  Invalid setting values now fail startup. The generic core has no built-in
  Cloudflare or deployment-specific dependencies.
- Owner-only member-enumeration endpoints now verify an active tenant owner
  instead of accepting weaker administrative membership assumptions.
- Failed password-signup verification-delivery no longer leaves behind an
  incomplete canonical account.
- Improved GitHub OAuth callback parsing for large HTTP response headers.
- Updated the Docs MCP transitive HTTP dependencies and release security checks.

### Protocol independence hardening

- Removed publisher/product-specific branding and Farcaster/Genycaster
  assumptions from the built-in OAuth login, device authorization and
  account-security HTML surfaces. Device approval now uses the registered
  application's display name and requested scopes.
- Archived the original immutable customer-client SQL migrations 0020–0022
  without changing their historical checksums. These files no longer run
  on fresh installations or when a matching tenant later appears.
- Preserved old installation journal checksums, including in-place upgrades
  with legacy root-level SQL files, while preventing silent creation or
  replacement of product-specific OAuth clients.
- Added CI and release gates for customer-neutral protocol runtime source,
  executable schema migrations and the checksum-only historical archive.
- See `docs/PROTOCOL_INDEPENDENCE.md` for compatibility and deployment policy.

## 1.1.0-rc6 — 2026-10-24

### Browser session correctness

- Successful repeat sign-in now retires the previous **authenticated session cookie**
  presented by that same browser, after a replacement session has been issued.
  This applies to both JSON MFA login and OAuth browser form login.
- A failed password/MFA verification cannot create a browser session and cannot
  revoke a previously valid one. If revoking a previous session fails, the
  replacement is revoked and the request fails closed.
- Other sessions are never grouped or revoked by user-agent or IP address:
  two identical browser labels do not establish device identity. Existing
  historical duplicate sessions remain user-revocable from Account Security.
- Added login-level regression coverage for failed proof and successful
  same-cookie replacement while preserving account-session isolation.

### Identity and security maintenance

- Includes the Argon2id password-hash upgrade guidance and account-security
  improvements merged into `main` after the RC5 tag.
- Contains all previously merged RC5 OAuth/SDK hardening, documentation MCP
  error sanitization, and migration artifact integrity protections.
- Upgraded Docs MCP to `@modelcontextprotocol/sdk` 1.32.2 and Zod 4.6.7
  with patched transitive dependencies; `npm audit` now reports zero known
  vulnerabilities. CI and release validation now enforce the dependency audit
  and public MCP protocol transport smoke test on the published source.
- The Genyleap website's login retry and session-list UX fixes are deployed
  separately and are **not part of the OpenProof server binary archives**.

## 1.1.0-rc5 — 2026-10-05

### Browser authentication and account security

- Added the browser Account Security surface for TOTP enrollment, IAL2 status,
  recovery-code generation and owner-administration handoff without relying on
  developer-console flows.
- Added a first-party browser password-recovery experience backed by the existing
  enumeration-safe reset APIs, including one-time proof removal from the URL and
  consistent password validation before challenge consumption.
- Improved browser login and admin-console error handling so stale sessions are
  cleared and redirected back through sign-in instead of surfacing raw JSON
  authentication failures.
- Clarified TOTP replay behavior after enrollment: the setup code is consumed and
  the next authenticator timestep must be used for the following IAL2 sign-in.

### OAuth and native client flows

- Completed browser OAuth consent without unnecessary credential re-entry and
  fixed local-login subject forwarding during authorization.
- Refined Device Authorization presentation and approval routing, including
  hiding device codes from the final approval surface.
- Added the Genycaster native OAuth client and production-environment migrations.

### Owner bootstrap recovery

- Added the offline `repair-initial-owner` maintenance command for the narrowly
  defined incomplete-bootstrap case where one active organization and one active
  local Password+TOTP identity exist but no memberships, owner roles or prior
  successful initial-owner bootstrap record exist.
- The repair requires an active IAL2 session for the target identity, executes in
  a serializable transaction under the bootstrap advisory lock, and appends the
  administration audit/outbox records after creating the owner membership.

## 1.1.0-rc4 — 2026-09-24

### Farcaster profile bootstrap

- Farcaster SIWF presentation metadata now seeds missing canonical profile fields
  after the signed identity proof is verified, so first-time Farcaster users
  receive their display name, preferred username and avatar without having to
  edit the OpenProof profile manually.
- Provider presentation refreshes remain display-only: they never import email
  or phone ownership claims, and existing user-chosen canonical name, username
  and picture values are preserved.
- Added a data migration that backfills empty canonical profiles from already
  stored Farcaster connection metadata while leaving populated profile fields
  untouched.

## 1.1.0-rc3 — 2026-09-24

### Identity presentation and federation

- Federated identities that provide a preferred username but no display name now
  use that username as the initial canonical display name, avoiding empty-name
  profiles for providers that expose only a handle.
- Telegram OIDC keeps the standard `name`, `preferred_username` and `picture`
  claims authoritative while accepting Telegram-specific first/last-name and
  username aliases only as text-presentation fallbacks.
- Removed the legacy Telegram `photo_url` image fallback because those URLs can
  become stale or return 404 after linking. A Telegram presentation refresh now
  clears a stale stored picture when the provider no longer supplies a valid
  standard OIDC picture claim, without discarding the saved display name or
  username.

### Release metadata and documentation

- Synchronized the public release version across `VERSION`, OpenAPI, SDK
  metadata, the handbook, installation examples and release documentation.
- Release instructions and production qualification now derive the active
  release version from `VERSION` instead of embedding an RC number that can
  silently become stale.

## 1.1.0-rc2 — 2026-09-23

### Fixed

- Fixed duplicate canonical identities when a user first authenticated through a
  trusted federated provider and later enrolled local email/password with the
  same verified email. OpenProof now converges that enrollment onto the single
  active canonical identity instead of creating a second account.
- Verified-email convergence now fails closed when the same verified email is
  associated with multiple active identities, or with a suspended/non-authenticating
  identity, rather than guessing which identity should own the new sign-in method.
- Completing signup email verification now establishes an IAL1 browser session,
  so a user does not need to perform a second sign-in immediately after proving
  control of the email address. The OpenAPI response now exposes `session_id`
  and `assurance` consistently with that behavior.

### Documentation and developer tooling

- Added the end-to-end Deployment & Developer Handbook covering installation,
  production setup, OAuth/OIDC integration, Node.js, PHP, C++ and generic HTTP.
- Added machine-readable LLM documentation entry points plus the public,
  read-only OpenProof documentation MCP server and its reproducible source.

## 1.1.0-rc1 — 2026-09-22

### Identity and authentication

- Added public account enrollment, verified email/phone ownership, profile
  self-service, password recovery and passkeys.
- Added self-service connected accounts with explicit linking and protection
  against cross-account transfer.
- Added Google, GitHub, Microsoft, Apple, LinkedIn, Telegram and X federation.
- Added Ethereum SIWE and Farcaster SIWF authentication.
- Added SAML, LDAPS and SCIM enterprise integration.
- Verified-email convergence now reuses one active canonical identity across
  federated and local-email enrollment instead of creating a duplicate identity;
  ambiguous or suspended matches fail closed, and successful signup-email
  verification establishes an IAL1 browser session.

### OAuth, OIDC and access

- Added Authorization Code + PKCE, client credentials, Device Flow, Token
  Exchange, PAR, JAR/JARM, introspection and revocation.
- Added OIDC discovery, JWKS, UserInfo and signed ID tokens.
- Added application/client registration, resource/audience policy, consent and
  service identities.
- Added sender-constrained token support for DPoP and mTLS.
- Added route-level scope, audience, role and assurance enforcement.

### Platform and security

- Added PostgreSQL-backed durable state and checksummed migrations.
- Added versioned credential encryption, dedicated persistent keys, key-rotation
  workflows and hardened binary-safe secret references.
- Added authenticated metrics, health endpoints, backup/restore tooling and
  production qualification scripts.
- Added the OpenAPI 3.1 contract and interactive Developer Portal.
- Expanded the C++, JavaScript, Swift and Kotlin SDK foundations.

### Installation and operations

- Added verified prebuilt AMD64 and ARM64 runtime bundles; the production
  installer never compiles OpenProof or installs compiler/build dependencies on
  the target host.
- Added a color-aware guided installer and setup wizard with explicit self-hosted
  operation, data-responsibility, privacy and terms notices.
- Added PostgreSQL, optional local email delivery, provider, Nginx and TLS setup.
- Added the `openproof` management CLI for info, status, diagnostics, logs,
  service lifecycle, configuration, update/upgrade, backup/restore and uninstall.
- Made setup resilient when invoked through `curl | sudo sh`.
- Interactive validation now stays on the current field instead of restarting the
  wizard: invalid input gets red feedback, accepted input gets green feedback,
  each field gets three attempts, then the operator can retry that same field or
  exit setup while preserving completed system changes.
- Generates a runnable gateway configuration and collects the protected
  application upstream host, port and TLS mode instead of leaving the production
  gateway disabled.
- Fixes comma-separated provider processing so the final selected provider is
  validated and configured rather than being silently dropped.
- Provider, main and delivery configuration remain editable after installation;
  management edits are backed up and rolled back automatically when they prevent
  the affected service from becoming healthy.
- Setup reruns now reconcile the initialized organization and owner directly
  from PostgreSQL bootstrap state before regenerating configuration, so changing
  an Organization ID during recovery cannot disconnect the service configuration
  from the authoritative database tenant. Existing owner credentials are not
  requested or recreated during resume.
- Placeholder provider credentials such as `0`, `test`, `dummy` or
  `example` are treated as deferred configuration and leave that provider
  disabled instead of allowing a later runtime-startup failure.
- Failed readiness stops the service to avoid an uncontrolled systemd restart
  loop, and a resumed setup proactively pauses an incomplete OpenProof service
  before changing configuration.
- Local readiness probes now send the loopback `X-Forwarded-For` value required
  by deployments with trusted-proxy client-IP handling enabled; setup, status,
  doctor and configuration rollback no longer misclassify a healthy listener as
  unavailable.
- Reserved/test identity domains such as `*.example.com`, `*.test`,
  `*.invalid` and localhost no longer default into a doomed public Let's
  Encrypt flow; interactive setup defaults them to external/deferred TLS.
- Collects and validates SMTP relay settings before installing optional mail
  runtime packages, and keeps successful package provisioning output concise.
- Generated persistent security material is stored as hexadecimal and referenced
  with `hexfile:` so OpenProof receives the exact binary key lengths expected by
  the runtime.

## 1.0.0 — 2026-08-11

- Established the canonical identity, provider, session, policy, gateway,
  security and PostgreSQL module boundaries.
- Added the initial OAuth/OIDC authorization server and application/client
  registry.
- Added provider-neutral evidence and trust primitives.
- Added the first SDK surfaces and reference application integration.
