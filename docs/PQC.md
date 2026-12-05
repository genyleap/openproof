# Post-quantum cryptography in OpenProof 1.2.0

OpenProof supports opt-in Pure ML-DSA-65 (FIPS 204, RFC 9964) signatures for
OIDC ID tokens. HTTPS transport can independently use hybrid
X25519MLKEM768 key agreement. Neither feature makes every cryptographic
operation or certificate signature quantum-resistant.

## Scientific background and security model

### Why post-quantum cryptography matters

Post-quantum cryptography (PQC) denotes cryptographic constructions designed
to remain secure against both conventional and quantum adversaries. These
algorithms run on conventional computers; a quantum computer is not required
to generate keys, sign tokens or establish a TLS connection.

A sufficiently capable, fault-tolerant quantum computer would change the
security assumptions behind many deployed public-key algorithms:

| Construction | Computational assumption | Quantum threat |
|---|---|---|
| RSA / RS256 | Difficulty of integer factorization | Shor's algorithm undermines the assumption |
| ECDSA / EdDSA | Difficulty of elliptic-curve discrete logarithms | Shor's algorithm undermines the assumption |
| ECDHE / X25519 | Difficulty of elliptic-curve discrete logarithms | Recorded classical key exchanges may become recoverable |
| AES / HMAC / cryptographic hashes | Symmetric-key or hash security assumptions | Quantum search can reduce generic search complexity; effect depends on the security property and attack model |
| ML-KEM / ML-DSA | Module-lattice computational assumptions | Designed to resist known classical and quantum attacks |

Shor's algorithm gives a polynomial-time quantum approach to factoring and
discrete logarithms. Grover's algorithm gives a quadratic improvement in an
idealized unstructured search: roughly O(2^(n/2)) oracle queries for a
uniform n-bit secret. This is not a practical attack-cost estimate, nor
does it describe every hash, MAC or password-guessing attack. Password
entropy, memory-hard computation, available hardware, rate limits, and
implementation details remain important.

A particularly relevant threat for identity infrastructure is **harvest
now, decrypt later**: an adversary records encrypted traffic today and
attempts to recover its contents when quantum capabilities become
sufficient. Protecting long-lived identity and personal data therefore
requires migration before such attacks become feasible. A separate threat
is future signature forgery against classical public keys.

Neither the standards nor OpenProof establish an unconditional proof of
security against every future algorithm. They rely on studied
computational assumptions, correct implementation and operational controls.
See [NIST's PQC overview][nist-pqc] and [NIST IR 8547][nist-transition].

### Distinct cryptographic objectives

Three different questions must be answered independently:

| Objective | Question | OpenProof 1.2.0 |
|---|---|---|
| Channel confidentiality | Can a recorded exchange be decrypted later? | Hybrid TLS when negotiated on the relevant hop |
| End-user authentication | Can an attacker impersonate the user? | Depends on the enrolled authentication factor, recovery and session policy |
| Issuer authenticity | Can an attacker forge a relying party's ID token? | Pure ML-DSA-65 for explicitly opted-in clients |

A signature does not encrypt data. A KEM establishes shared key material
but does not authenticate a person. A successful TLS handshake does not
prove the identity-token signing algorithm, and a PQC-signed token does
not establish that the user's underlying authentication factor is PQC.

### Architecture and trust boundaries

The following is a logical view, not an assertion that every login issues
an ID token or every TLS hop negotiates a hybrid group.

```mermaid
flowchart TD
    U[User and authenticator] --> C[Client or browser]
    C -->|TLS: hybrid when negotiated| T[HTTPS terminator]
    T -->|Trusted loopback HTTP| A[OpenProof authentication]
    A --> S[Session and canonical identity]
    S -->|Direct account or wallet session| P[Session-based application]
    S -->|OIDC authorization code and openid scope| O[OIDC issuer]
    O --> D{Registered client allowlisted?}
    D -->|Yes| Q[ML-DSA-65 ID token]
    D -->|No| R[RS256 ID token]
    Q --> V[Relying party validates pinned algorithm and claims]
    R --> V
    J[Issuer JWKS: public keys only] --> V
```

A CDN or reverse proxy introduces a separate trust boundary. Hybrid
client-to-edge TLS does not automatically imply hybrid edge-to-origin TLS.
The loopback link is not TLS-encrypted in the standard architecture;
its security depends on host isolation and trusted proxy configuration.

## Cryptographic construction and wire representation

### ML-KEM-768 and hybrid TLS 1.3

ML-KEM is a module-lattice-based key-encapsulation mechanism standardized
by [FIPS 203][fips203]. Its interface consists of key generation,
encapsulation and decapsulation. Encapsulation returns a ciphertext and
a shared secret; decapsulation recovers the shared secret using the
corresponding private key. A KEM is not a bulk encryption algorithm.

The `X25519MLKEM768` TLS 1.3 group combines ephemeral X25519 and
ML-KEM-768 as specified in [RFC 10024][rfc10024], within the hybrid
construction of [RFC 9954][rfc9954]. The design aims to preserve
shared-secret confidentiality if at least one component remains secure,
subject to the protocol's assumptions and correct implementation.
TLS derives traffic keys through its key schedule, not by using either
raw secret directly.

| Parameter | ML-KEM-768 | X25519MLKEM768 |
|---|---:|---:|
| Encapsulation public key | 1184 bytes | — |
| Encapsulation ciphertext | 1088 bytes | — |
| Component shared secret | 32 bytes | — |
| Client TLS key share | — | 1216 bytes |
| Server TLS key share | — | 1120 bytes |

The hybrid values include a 32-byte X25519 share in each direction.
These sizes exclude TLS framing and extensions. Larger handshakes can
affect latency, fragmentation and intermediary interoperability. Classical
certificate authentication remains a separate concern: enabling this group
does not replace RSA or ECDSA certificate signatures with PQC signatures.

### ML-DSA-65 and OIDC issuer signatures

ML-DSA is the module-lattice-based signature standard specified by
[FIPS 204][fips204], derived from CRYSTALS-Dilithium. ML-DSA-65 corresponds
to NIST security category 3; that category is a comparative cryptanalytic
benchmark, not a measured application-security score or a FIPS module
certification. OpenProof uses the Pure ML-DSA variant (not HashML-DSA),
through the OpenSSL EVP interface. Its JOSE encoding follows
[RFC 9964][rfc9964].

| Parameter | ML-DSA-65 |
|---|---:|
| NIST security category | 3 |
| Raw public key | 1952 bytes |
| Expanded private key | 4032 bytes |
| Raw signature | 3309 bytes |
| JOSE algorithm identifier | `ML-DSA-65` |
| JWK key type | `AKP` |

Private-key file length depends on the encoding and may use a seed
representation instead of the expanded private key. The PEM is never
published. A compact signed JWT consists of a protected header, a payload
and a signature. For ordinary compact JWS, the signed input is the ASCII
concatenation of the base64url-encoded header, a dot and the base64url-encoded
payload. The signature is appended as an unpadded base64url value.
The payload is readable, not encrypted.

For ML-DSA-65, the signature segment alone occupies 4412 ASCII characters.
By comparison, a 2048-bit RSA signature occupies 342 and a 3072-bit RSA
signature occupies 512. The 1952-byte public key occupies 2603 unpadded
base64url characters. These are calculated wire-size examples, not latency
measurements; complete token size also depends on the header and claims.
Review token-response, proxy-header and cookie limits before deployment.
Do not assume that a larger ID token can be safely stored in a single
browser cookie.

### Key selection and verifier policy

In OpenProof, the registered client ID determines the issuer's configured
signing policy; a token request cannot choose a weaker algorithm. The
`kid` selects a public verification key and is not itself a secret or an
authorization grant. A verifier must establish the expected issuer and
algorithm from trusted configuration and validate the key, signature,
audience, expiry and transaction nonce. Discovery lists available
algorithms; it does not replace a per-client policy.

The following is a schematic public JWK (the placeholder is not a key):

```json
{
  "kty": "AKP",
  "alg": "ML-DSA-65",
  "use": "sig",
  "kid": "openproof-mldsa65-1",
  "pub": "<base64url-encoded 1952-byte public key>"
}
```

The SDK uses an explicitly pinned algorithm and rejects ambiguous keys,
unexpected algorithms, noncanonical encodings and invalid signatures.
If an allowlisted client's signer is unavailable, issuance fails rather
than falling back to RSA. This is **algorithm agility with explicit
policy**, not a composite signature: OpenProof emits either ML-DSA-65
or RS256 for a given ID token, not both signatures on the same token.

See [OIDC Core][oidc-core], [RFC 7515][rfc7515], [RFC 8725][rfc8725]
and [RFC 9700][rfc9700] for the surrounding token and authorization
security requirements.

## Authentication methods and assurance

### Independent security dimensions

An authenticator should be evaluated against a concrete threat model:
phishing and real-time relay, replay, credential theft, offline guessing,
endpoint compromise, recovery abuse and future public-key cryptanalysis.
No single numeric score captures these properties. In particular, a
phishing-resistant classical authenticator can be a better choice for
current attacks than a password-based factor that does not rely on
classical public-key signatures.

The matrix below is an engineering comparison of the **authentication
factor**, not a measured ranking or a certification of the entire
deployment. Values are qualitative and conditional on correct enrollment,
implementation and recovery controls.

| Authentication method | Phishing resistance | Replay resistance | Credential protection | Quantum consideration |
|---|---|---|---|---|
| Hardware-bound WebAuthn with user verification | Strong, origin-bound | Strong, fresh challenge | Strong when private key is actually non-exportable | ES256/P-256 is classical |
| Passkey / WebAuthn | Strong, origin-bound | Strong, fresh challenge | Depends on device, synchronization and recovery | ES256/P-256 is classical |
| Strong password + TOTP | Not phishing-resistant | TOTP time-step replay is limited; real-time relay remains possible | Password verifier and encrypted TOTP seed; depends on endpoint and entropy | No classical asymmetric user signature; symmetric and guessing risks remain |
| Hardware wallet / SIWE or SIWF | Depends on verified domain, message and user confirmation | Fresh, correctly bound challenge | Strong when key is non-exportable | ECDSA/secp256k1 remains classical |
| Software wallet / recovery phrase | Depends on message validation and client integrity | Fresh, correctly bound challenge | Seed secrecy and device security are critical | ECDSA/secp256k1 remains classical |
| Username and password | Not phishing-resistant | Password itself is reusable | Salted, memory-hard verifier; depends on entropy and rate limits | No classical asymmetric user signature; offline guessing remains possible |
| Federated OIDC or SAML | Depends on upstream authenticator and protocol | Depends on assertion and transaction controls | Depends on upstream identity provider | Upstream signing and TLS algorithms must be evaluated independently |
| Email or SMS verification | Not phishing-resistant | Depends on one-time-code enforcement | Depends on mailbox or telecommunications account | Not a substitute for PQC proof of possession |

Email/SMS may be used for contact verification or recovery rather than as
standalone login factors; this row describes the channel security, not a
claim that every deployment supports a standalone OTP login. Hardware-bound
credentials are deployment choices, not a separately enforced attestation
class in the current built-in WebAuthn relying party.

### Passwords and TOTP

OpenProof supports memory-hard password hashing with scrypt or Argon2id.
The latter is specified in [RFC 9106][rfc9106]; scrypt is described in
[RFC 7914][rfc7914]. A memory-hard verifier increases the cost of offline
guessing, but it cannot compensate for a predictable password. TOTP uses
a shared secret and time counter ([RFC 6238][rfc6238]); OpenProof encrypts
persisted seeds with AES-256-GCM and enforces one-time use of accepted
time steps. A password and TOTP can still be captured by a phishing relay.
These mechanisms do not acquire a FIPS 204 security category merely
because they avoid an elliptic-curve signature.

### WebAuthn and hardware-backed credentials

The built-in OpenProof relying party requires discoverable credentials and
user verification, validates RP ID, origin, challenge and authenticator
data, and accepts ES256/P-256 public keys. This gives strong protection
against phishing and replay when the browser and authenticator are
trustworthy. The registration profile uses none attestation; it does not
by itself establish that a credential is hardware-bound, non-exportable or
certified. Synchronizable passkeys and hardware-bound credentials have
different recovery and key-export properties.

A future quantum adversary capable of recovering a P-256 private key from
its public key would undermine that signature scheme even if the
authenticator never exported the original private key. Replacing the
issuer's ID-token signature cannot fix that user-authentication dependency.

### Wallet authentication and recovery phrases

A BIP-39 recovery phrase is a representation of seed material, not a
signature algorithm. A correctly generated 24-word BIP-39 mnemonic
encodes 256 bits of entropy plus an 8-bit checksum. Its secrecy matters
regardless of the network transport. The wallet derives keys locally and
proves possession through a signed challenge; the OpenProof server should
receive the proof, not the mnemonic.

For Ethereum-style wallet authentication, the relevant signature scheme
is normally ECDSA over secp256k1 (including SIWE/SIWF flows). A hardware
wallet protects private-key handling but does not alter this mathematical
assumption. Hybrid TLS can protect the channel, and ML-DSA-65 can protect
a subsequently issued OIDC ID token, but neither changes the wallet's
signature algorithm. Direct wallet sessions need not issue any ID token.
The current native Device Flow likewise returns access/refresh tokens
without an ID token; a production test of ID-token issuance should use
Authorization Code + PKCE with `openid`.

### Assurance policy and deployment recommendations

[NIST SP 800-63B-4][nist-auth] distinguishes authenticator assurance from
identity proofing. Its AAL3 criteria include phishing resistance and a
non-exportable cryptographic key; a product supporting WebAuthn alone
does not automatically satisfy all AAL3 requirements. OpenProof's internal
IAL/assurance policy and provider caps must not be equated with NIST AALs
without a separate conformance evaluation.

For high-risk human access, prefer phishing-resistant WebAuthn with
verified hardware policy where available, strong recovery controls,
short-lived sessions and reauthentication for sensitive actions. Where
password login is necessary, use high-entropy unique passwords, memory-hard
hashing and MFA. Avoid SMS as the sole privileged recovery mechanism.
Use hybrid TLS and pinned PQC issuer signatures for compatible clients
in either case. Enforce least privilege independently of authentication.

### Research direction: native post-quantum authentication

A future native PQC authenticator would prove possession of a
user-controlled PQC private key, rather than only changing the issuer's
signing key. The design would require origin/RP and transaction binding,
fresh challenges, explicit domain separation, replay prevention, key
enrollment and recovery, algorithm pinning and downgrade resistance,
and protection against malicious key registration and endpoint compromise.

A dual-proof design could require both an existing phishing-resistant
authenticator and a PQC proof, with both proofs bound to the same
transaction and neither accepted as a fallback for the other. This is a
research direction, not an implemented 1.2.0 feature or a guarantee that
an arbitrary PQC challenge-response protocol is phishing-resistant.
Interoperable PQC passkeys and wallet signatures also depend on ecosystem
standards and authenticator support.

## Algorithmic flows

### Algorithm A — Authentication, authorization and token issuance

The algorithm below separates user authentication from issuer signing.
It describes the native Authorization Code + PKCE path in 1.2.0;
the direct session and Device Flow paths do not automatically issue
an ID token. The signature decision is made by the issuer, not the user
or a requested JWT algorithm.

```mermaid
flowchart TD
    Start([Authentication request]) --> TLS["Establish HTTPS; hybrid KEX if negotiated"]
    TLS --> Auth["Authenticate user with enrolled factor"]
    Auth --> Valid{"Authentication successful?"}
    Valid -->|No| Reject([Reject authentication])
    Valid -->|Yes| Session["Establish or confirm canonical identity session"]
    Session --> Flow{"OIDC authorization-code flow?"}
    Flow -->|No| Direct["Continue applicable session or device flow"]
    Flow -->|Yes| Authorize["Validate client, redirect URI, scopes and authorization"]
    Authorize --> Granted{"Request authorized?"}
    Granted -->|No| Deny([Reject authorization])
    Granted -->|Yes| Code["Issue bound authorization code"]
    Code --> Redeem["Validate code, client, redirect URI and PKCE verifier"]
    Redeem --> RedeemOK{"Exchange valid?"}
    RedeemOK -->|No| Deny
    RedeemOK -->|Yes| Scope{"openid scope granted?"}
    Scope -->|No| OAuth["Commit OAuth token issuance"]
    Scope -->|Yes| Policy{"Client in PQC allowlist?"}
    Policy -->|Yes| PQ["Sign compact ID token with Pure ML-DSA-65"]
    Policy -->|No| RSA["Sign compact ID token with RS256"]
    PQ --> Signed{"Signing successful?"}
    RSA --> Signed
    Signed -->|No| Abort([Abort exchange; no algorithm fallback])
    Signed -->|Yes| Commit["Commit code consumption and token issuance"]
    Commit --> Committed{"Transaction committed?"}
    Committed -->|No| Abort
    Committed -->|Yes| Return([Return OAuth tokens and signed ID token])
    OAuth --> OAuthOK{"Transaction committed?"}
    OAuthOK -->|No| Abort
    OAuthOK -->|Yes| Access([Return OAuth tokens without ID token])
```

The native code-exchange transaction must not release a signed ID token
before code consumption and initial token-family insertion commit.
A failed PQC signing operation cannot fall back to RS256. The OAuth
and direct-session branches are not evidence of PQC ID-token issuance.

### Algorithm B — Relying-party verification

The released JavaScript SDK pins an expected algorithm in trusted client
configuration. It validates the authorization callback and stored PKCE
transaction before exchanging the code. The diagram below covers ID-token
validation for an `openid` exchange; all failed checks terminate without
returning verified claims.

```mermaid
flowchart TD
    Input([Authorization callback]) --> Callback{"Code, state and issuer valid?"}
    Callback -->|No| Reject([Reject; no verified claims])
    Callback -->|Yes| Exchange["Consume stored transaction and exchange code with PKCE"]
    Exchange --> Response{"Exchange succeeded; ID and access tokens present?"}
    Response -->|No| Reject
    Response -->|Yes| Parse["Parse compact JWS header and claims"]
    Parse --> Policy{"Expected algorithm, key ID and supported header?"}
    Policy -->|No| Reject
    Policy -->|Yes| Claims{"Issuer, audience, subject, nonce and times valid?"}
    Claims -->|No| Reject
    Claims -->|Yes| Hash{"Optional at_hash supported and valid?"}
    Hash -->|No| Reject
    Hash -->|Yes or absent| JWKS["Fetch public JWKS from configured issuer"]
    JWKS --> Unique{"Exactly one matching, compatible public key?"}
    Unique -->|No| Reject
    Unique -->|Yes| Alg{"Pinned signing algorithm"}
    Alg -->|ML-DSA-65| PQ["Check canonical encoding, 1952-byte key and 3309-byte signature"]
    Alg -->|RS256| RSA["Import RSA public JWK"]
    PQ --> VerifyPQ["Verify Pure ML-DSA-65 signature over JWS signing input"]
    RSA --> VerifyRSA["Verify RSASSA-PKCS1-v1_5 with SHA-256"]
    VerifyPQ --> Valid{"Cryptographic verification succeeded?"}
    VerifyRSA --> Valid
    Valid -->|No| Reject
    Valid -->|Yes| Accept([Return tokens with verified ID-token claims])
```

For ML-DSA-65 the signed message is the exact compact JWS signing input,
not a reserialized JSON payload. The current SDK rejects an ML-DSA ID token
containing `at_hash`. Claim checks before signature verification are
rejection filters only; claims are not trusted until verification succeeds.
The verified claims are not an authorization grant by themselves.

Implementation: [native token exchange](https://github.com/genyleap/openproof/blob/v1.2.0/src/oauth/http/coroutine_token_read_http.cpp),
[OIDC signer selection](https://github.com/genyleap/openproof/blob/v1.2.0/src/oidc/service.cpp)
and [JavaScript verifier](https://github.com/genyleap/openproof/blob/v1.2.0/sdk/javascript/openproof.js).

### Algorithm C — Cryptographic separation in a successful PQC login

```mermaid
sequenceDiagram
    participant U as User
    participant C as Client / relying party
    participant T as HTTPS terminator
    participant O as OpenProof
    participant J as Public JWKS
    Note over C,T: TLS 1.3 hybrid KEX when negotiated
    C->>T: X25519 and ML-KEM-768 client key share
    T-->>C: X25519 share and ML-KEM-768 ciphertext
    Note over C,T: TLS key schedule derives traffic keys
    C->>O: Authorization request with PKCE challenge, state, nonce (via TLS)
    U->>O: Authenticate and authorize via browser
    Note over U,O: User proof may still be classical
    O-->>C: Authorization code and transaction binding
    C->>O: Code exchange with PKCE verifier (via TLS)
    O->>O: Validate exchange and select allowlisted ML-DSA-65 signer
    O->>O: Sign ID token and commit exchange
    O-->>C: OAuth tokens and ML-DSA-65 ID token
    C->>J: Retrieve trusted issuer public JWKS (via TLS)
    J-->>C: RSA and AKP public verification keys
    C->>C: Validate pinned algorithm, signature and claims
    Note over C: Accept verified identity only after all checks pass
```

This is a logical successful-path sequence, not a packet capture. Browser
redirects, individual TLS handshakes and trusted loopback forwarding are
abstracted for readability. The JWKS participant represents an endpoint
of OpenProof, not an independent authority. Classical TLS certificate
authentication is still required in the depicted 1.2.0 deployment.

## What installation enables

| Capability | Official 1.2.0 packages |
|---|---|
| OpenSSL 3.5.9 runtime with ML-DSA-65 | Included (AMD64 and ARM64) |
| Classical OIDC ID-token signing (RS256) | Default; existing keys retained |
| ML-DSA-65 ID-token signing | Explicit configuration and client opt-in required |
| Hybrid TLS key agreement | Configure and qualify the HTTPS terminator separately |

The standard installer and upgrade command do not require building OpenSSL
or replacing the system libraries. An existing installation may be upgraded
with `sudo openproof upgrade --version 1.2.0`. Follow
[installation and backup guidance](INSTALLATION.md) first. The setup wizard
continues to generate RSA credentials; it does not select PQC clients or
generate their signing key automatically.

A source build with OpenSSL 3.0 remains compatible with classical signing
but cannot start with PQC signing configured unless the runtime provider
supports ML-DSA-65. Use OpenSSL 3.5+ for PQC-enabled source builds.

## Enable ML-DSA-65 for OIDC

These instructions use the standard Linux installation:
`/opt/openproof`, `/etc/openproof/openproof.toml`, and systemd
`openproof.service` running as `openproof`. For a custom installation,
substitute its actual paths, service account, service unit and runtime
library directory. Do not run the bootstrap installer over a custom
deployment merely to enable PQC.

### 1. Select a compatible relying party

Register or identify an actual OAuth client with the `openid` scope.
Qualify its full login/token-validation flow with ML-DSA-65 before allowing
production traffic. Use a dedicated test client first. Clients that only
understand RS256, or reject unknown JWK types in a mixed JWKS, require
compatibility testing before enabling the new key. Do not use wildcard or
placeholder client IDs in production.

RS256 remains the default for clients outside the allowlist. For an
allowlisted client, ID-token issuance uses ML-DSA-65 or fails; there is no
silent RSA fallback. Access and refresh tokens, JARM, DPoP, federated
provider verification and existing sessions are not converted by this setting.

### 2. Verify the installed crypto runtime

The commands below are for a root shell (`sudo -i`). Execute each section
only after the preceding section succeeds. Do not proceed after an error.

```bash
/opt/openproof/bin/opp --version
```

The standard tar bundle includes its own OpenSSL CLI wrapper. The DEB
includes the OpenSSL libraries but may not include the CLI; in that case
use the host CLI with the packaged library directory explicitly selected.
Do not replace the host OpenSSL installation.

```bash
if [ -x /opt/openproof/bin/openssl ]; then
    OSSL=/opt/openproof/bin/openssl
else
    OSSL=/usr/bin/openssl
fi
opp_ssl() {
    env -u LD_PRELOAD -u LD_AUDIT \
        LD_LIBRARY_PATH=/opt/openproof/lib "$OSSL" "$@"
}
opp_ssl version
opp_ssl list -signature-algorithms | grep ML-DSA-65
```

Require an OpenSSL runtime at least 3.5 and an ML-DSA-65 provider. The
system CLI alone may report OpenSSL 3.0 even when OpenProof uses 3.5.9.
If the DEB host CLI is incompatible with the bundled libraries, use a
separately installed, verified OpenSSL 3.5+ CLI instead.

### 3. Create and protect a new signing key

In the same root shell, use a unique filename and key ID. Never overwrite
an active key or put a private key in a public JWKS or the repository.

```bash
umask 077
install -d -o root -g openproof -m 0750 /etc/openproof/credentials
KEY=/etc/openproof/credentials/oidc-mldsa65-1.pem
test ! -e "$KEY" && test ! -L "$KEY" || {
    echo "Key already exists; choose a new name" >&2
    exit 1
}
tmp=$(mktemp /etc/openproof/credentials/.mldsa65-XXXXXX)
if ! opp_ssl genpkey -algorithm ML-DSA-65 -out "$tmp" ||
   ! opp_ssl pkey -in "$tmp" -check -noout ||
   ! chown root:openproof "$tmp" ||
   ! chmod 0640 "$tmp" ||
   ! ln "$tmp" "$KEY"; then
    rm -f "$tmp"
    exit 1
fi
rm -f "$tmp"
sudo -u openproof test -r "$KEY"
```

Protect the key in encrypted, access-controlled backups. The service needs
read access, not write access. Never print the private PEM in logs or copy
it into the previous-key directory.

### 4. Configure the allowlist

Before editing, keep a protected configuration backup, and retain the
existing RSA key and ID. Schedule a maintenance window for the restart.

```bash
backup=$(mktemp /etc/openproof/openproof.toml.pre-pqc.XXXXXX)
cp -p /etc/openproof/openproof.toml "$backup"
chmod 0600 "$backup"
printf 'Rollback configuration: %s\n' "$backup"
```

Edit `/etc/openproof/openproof.toml`. Add the following three fields to
the **existing enabled** `[oidc]` section; do not create a duplicate table.
Replace the example client ID with the verified registered ID and keep
the existing issuer, RSA signing key and previous-key directory unchanged.

```toml
pqc_key_id = "openproof-mldsa65-1"
pqc_signing_key = "file:/etc/openproof/credentials/oidc-mldsa65-1.pem"
pqc_clients = ["registered-pqc-client-id"]
```

All three PQC settings are required together. The key ID must be distinct
from active RSA and previous keys; use 1–128 ASCII letters, digits, dots,
underscores or hyphens. The explicit list must contain 1–4096 unique
nonempty client IDs, each at most 256 bytes. There is no environment
override for these three settings in 1.2.0.

### 5. Preflight, restart and verify

Use the same service identity and environment files as the installed unit.
The preflight validates configuration and secret references without starting
another listener or connecting to the database; it does not prove successful
signer initialization or a complete login flow.

```bash
systemd-run --wait --pipe --collect \
  --property=User=openproof --property=Group=openproof \
  --property=EnvironmentFile=-/etc/openproof/openproof.env \
  --property=EnvironmentFile=-/etc/openproof/providers.env \
  --property=ProtectSystem=strict --property=ProtectHome=true \
  --property=PrivateTmp=true --property=NoNewPrivileges=true \
  /opt/openproof/bin/opp check-config --config /etc/openproof/openproof.toml
```

Only after success:

```bash
systemctl restart openproof.service
systemctl is-active openproof.service
openproof doctor
```

Set the actual issuer URL and inspect the public endpoints over verified HTTPS:

```bash
ISSUER=https://identity.example.com
curl -fsS "$ISSUER/health/ready"
curl -fsS "$ISSUER/.well-known/openid-configuration"
curl -fsS "$ISSUER/.well-known/jwks.json"
```

Expected: health `{"status":"ok"}`; discovery advertises both
`RS256` and `ML-DSA-65` under `id_token_signing_alg_values_supported`;
JWKS retains the existing RSA public key and includes an AKP public JWK
with `alg: ML-DSA-65`, the configured `kid`, and a base64url `pub`
representing 1952 bytes. No private key material should be exposed.

Complete an authorized test login for the opted-in client and validate the
actual ID-token signature, issuer, audience, expiry and nonce as applicable.
Require the expected `alg` and `kid`; the decoded ML-DSA-65 signature
is 3309 bytes. Test a classical client too, including existing session
continuity. Metadata and readiness alone do not prove token issuance.
Do not log bearer tokens, ID tokens, credentials or device codes.

### 6. Rollback and rotation

If preflight fails, restore the backup before restarting. If startup or
qualification fails, restore the previous configuration and restart the
service. The backup variable below must refer to the exact backup created
above; do not select an arbitrary old configuration.

```bash
test -n "$backup" && test -s "$backup" || exit 1
cp -p "$backup" /etc/openproof/openproof.toml
chown root:openproof /etc/openproof/openproof.toml
chmod 0640 /etc/openproof/openproof.toml
systemctl restart openproof.service
openproof doctor
```

This restores RS256 issuance for the affected clients. Revert their pinned
algorithm configuration in coordination with the issuer. If ML-DSA-65
tokens have already been issued, preserve their public verification key
through the outstanding token lifetime, allowed clock skew and JWKS cache
interval, or explicitly invalidate/re-authenticate affected sessions.
A retained AKP key can still be visible in JWKS after signing is disabled.
Never delete active private keys or overwrite RSA keys as a rollback step.

For normal rotation, generate a new private key with a distinct ID, export
only the retiring public key with
`opp_ssl pkey -in old.pem -pubout -out old-kid.pem`, and place that
public PEM in the configured `previous_signing_keys_directory` with
service-readable permissions. Stage the configuration and public-key
changes together, then restart. Up to eight previous public keys are
supported; IDs must not duplicate either active signing key. Retain retired
public keys through the outstanding token lifetime, clock skew and JWKS
cache interval. Never store private PEMs in the previous-key directory.

## JavaScript SDK opt-in

Use the 1.2.0 SDK in a package-aware bundler with its verification
dependency installed. For an explicitly allowlisted client:

```js
import { OpenProofIdentity } from "@openproof/identity";

const identity = new OpenProofIdentity({
  issuer: "https://identity.example.com",
  clientId: "registered-pqc-client-id",
  redirectUri: "https://app.example.com/callback",
  idTokenSigningAlg: "ML-DSA-65",
});
```

The SDK pins the expected algorithm, rejects downgrade, malformed or
ambiguous keys and private AKP fields. It rejects ML-DSA tokens with
`at_hash` until a corresponding OIDC hash profile is supported; the
current issuer does not emit that claim. RS256 remains the default.
Other SDKs and external OIDC libraries must be qualified independently.
Use the repository SDK from the `v1.2.0` tag if your package registry
does not carry this version.

## Enable hybrid TLS separately

The built-in OPP listener remains plaintext loopback behind a trusted
HTTPS terminator. Installing 1.2.0 does not upgrade the host's Nginx,
load balancer, or CDN. The packaged OpenSSL is for OpenProof, not an
instruction to replace system OpenSSL or globally set LD_LIBRARY_PATH.

Use a supported TLS terminator with an actual OpenSSL 3.5+ runtime or
equivalent hybrid-group support. Back up ingress configuration; qualify
an isolated staging listener before changing shared production ingress.
For Nginx, verify its loaded runtime with `nginx -V` and `nginx -t`.
The optional [strict staging configuration](../deploy/nginx-pqc.conf.example)
requires TLS 1.3 and X25519MLKEM768. It rejects classical-only handshakes;
do not apply it globally to production without compatibility validation.

A compatibility policy may allow both TLS 1.2 and TLS 1.3, hybrid and
classical groups. OpenSSL 3.5 supports a same-tuple group preference that
avoids unnecessary HelloRetryRequest when a supported classical share is
already offered. For an OpenSSL 3.5-based Nginx HTTPS server, an example
compatibility configuration is:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_conf_command Groups *X25519MLKEM768:*X25519:P-256:X448:P-384:P-521;
```

This is an example, not a universal drop-in. Preserve the deployment's
required curves and existing settings, test inheritance and shared virtual
hosts, and qualify CDN-to-origin interoperability before activation.
Classical-only sessions are intentionally permitted by this policy.

From a client with hybrid support, verify certificate, hostname, negotiated
group and actual HTTP response:

```bash
printf 'GET /health/ready HTTP/1.1\r\nHost: identity.example.com\r\nConnection: close\r\n\r\n' |
  openssl s_client -connect identity.example.com:443 \
    -servername identity.example.com -verify_hostname identity.example.com \
    -verify_return_error -tls1_3 -groups X25519MLKEM768 -no_ticket -brief -ign_eof
```

Require verification success, X25519MLKEM768 negotiation and HTTP 200.
Repeat with X25519 only (success for compatibility, failure for strict
staging), and with an incorrect verification hostname (must fail).
For a CDN or proxy, qualify both client-to-edge and edge-to-origin TLS;
a public handshake does not establish the origin's negotiated group.
Hybrid key exchange does not change classical certificate signatures.

## Qualification and evidence

A deployment should distinguish algorithm availability, advertised
metadata, cryptographic verification, and production end-to-end
qualification. Only the last establishes that a real login produced a
token accepted by the intended verifier.

| Qualification item | Evidence and scope |
|---|---|
| Native and JavaScript interoperability | Dedicated qualification [workflow run 47133108034](https://github.com/genyleap/openproof/actions/runs/47133108034): issuer, SDK verification, rollover, negative cases and legacy runtime behavior |
| Release packaging | [v1.2.0 release](https://github.com/genyleap/openproof/releases/tag/v1.2.0) and [release workflow run 47151910730](https://github.com/genyleap/openproof/actions/runs/47151910730): AMD64 and ARM64 package qualification |
| Public hybrid TLS | [Live validation run 47137846470](https://github.com/genyleap/openproof/actions/runs/47137846470): public endpoint hybrid handshake and readiness; classical compatibility retained |
| Production ID token | Operator-observed authorized Authorization Code + PKCE test, 2026-12-03: actual ML-DSA-65 ID token for an opted-in GenyCaster client, verified by the released 1.2.0 JavaScript SDK; 3309-byte signature; issuer, audience, nonce and expiry verified; test access/refresh revocation succeeded |
| Production wallet regression | Operator-observed successful wallet login; this does not establish PQC wallet signatures or an ID token in the direct wallet path |

The production login observation is a deployment test, not a published
independent audit or certification. The standalone SDK test used the
registered client identifier; it did not establish that the GenyCaster
desktop application itself validates ML-DSA ID tokens. No bearer tokens,
personal identity data, signing secrets or recovery phrases are needed
to document these results. A public edge handshake alone does not establish
which group a CDN negotiates to the origin. Each operator must independently
qualify their own deployment.

### Reproducible operator acceptance criteria

Record the release, OpenSSL and SDK versions, environment and relevant
policy (without secrets); verify a real authorized code exchange and a
classical-client regression. Require signature and claim validation,
negative tests for tampered signatures, wrong audience, wrong issuer,
expired token, nonce mismatch and algorithm downgrade. Inspect key
rotation and previous-key behavior. Test each TLS hop in the applicable
strict or compatibility mode, including certificate validation, hybrid
group negotiation and expected handling of classical-only peers.

Measure signing and verification latency separately from TLS handshake
latency and full login latency. Report sample count, workload, hardware,
runtime, p50/p95/p99, errors, token size and peak resource use. Compare
with RS256 under the same conditions; do not extrapolate a microbenchmark
to total authentication throughput. See [BENCHMARKS.md](BENCHMARKS.md)
for repository performance methodology.

Run `npm ci && npm test` from sdk/javascript. Test both algorithms,
tamper rejection, audience mismatch, downgrade, ambiguous keys and
private-key fields. The dedicated PQC qualification workflow exercises
native issuer and SDK interoperability, key rollover, signing latency
and a strict TLS fixture. Production activation additionally requires
actual client login and verification at each deployed TLS hop.

## References

Normative standards and primary technical references:

- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism][fips203].
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard][fips204].
- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards][nist-transition].
- [NIST SP 800-63B-4 — Authentication and Authenticator Management][nist-auth].
- [RFC 10024 — PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3][rfc10024].
- [RFC 9954 — Hybrid Key Exchange in TLS 1.3][rfc9954].
- [RFC 9964 — ML-DSA for JOSE and COSE][rfc9964].
- [RFC 7515 — JSON Web Signature][rfc7515]; [RFC 8725 — JWT Best Current Practices][rfc8725].
- [OpenID Connect Core 1.0][oidc-core]; [RFC 9700 — OAuth 2.0 Security Best Current Practice][rfc9700].
- [RFC 9106 — Argon2][rfc9106]; [RFC 7914 — scrypt][rfc7914]; [RFC 6238 — TOTP][rfc6238].
- [OpenSSL 3.5 group selection and key-share configuration][openssl-groups].
- [W3C Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/).
- [BIP-39 — Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki).
- [EIP-4361 — Sign-In with Ethereum](https://eips.ethereum.org/EIPS/eip-4361).

Implementation references at the released version:
[native JOSE](https://github.com/genyleap/openproof/blob/v1.2.0/src/security/jose.cpp),
[OIDC signer selection](https://github.com/genyleap/openproof/blob/v1.2.0/src/oidc/service.cpp),
[configuration validation](https://github.com/genyleap/openproof/blob/v1.2.0/src/config/config.cpp),
[native token exchange](https://github.com/genyleap/openproof/blob/v1.2.0/src/oauth/http/coroutine_token_read_http.cpp),
[WebAuthn provider](https://github.com/genyleap/openproof/blob/v1.2.0/src/providers/passkey/passkey.cpp),
[JavaScript SDK](https://github.com/genyleap/openproof/blob/v1.2.0/sdk/javascript/openproof.js),
[threat model](THREAT_MODEL.md), [security invariants](SECURITY_INVARIANTS.md),
[configuration](CONFIGURATION.md) and [operations](OPERATIONS.md).

[nist-pqc]: https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography
[nist-transition]: https://csrc.nist.gov/pubs/ir/8547/final
[nist-auth]: https://pages.nist.gov/800-63-4/sp800-63b.html
[fips203]: https://csrc.nist.gov/pubs/fips/203/final
[fips204]: https://csrc.nist.gov/pubs/fips/204/final
[rfc10024]: https://www.rfc-editor.org/rfc/rfc10024.html
[rfc9954]: https://www.rfc-editor.org/rfc/rfc9954.html
[rfc9964]: https://www.rfc-editor.org/rfc/rfc9964.html
[rfc7515]: https://www.rfc-editor.org/rfc/rfc7515.html
[rfc8725]: https://www.rfc-editor.org/rfc/rfc8725.html
[rfc9700]: https://www.rfc-editor.org/rfc/rfc9700.html
[oidc-core]: https://openid.net/specs/openid-connect-core-1_0.html
[rfc9106]: https://www.rfc-editor.org/rfc/rfc9106.html
[rfc7914]: https://www.rfc-editor.org/rfc/rfc7914.html
[rfc6238]: https://www.rfc-editor.org/rfc/rfc6238.html
[openssl-groups]: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
