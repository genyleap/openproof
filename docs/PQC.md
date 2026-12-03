# Post-quantum cryptography in OpenProof 1.2.0

OpenProof supports opt-in Pure ML-DSA-65 (FIPS 204, RFC 9964) signatures for
OIDC ID tokens. HTTPS transport can independently use hybrid
X25519MLKEM768 key agreement. Neither feature makes every cryptographic
operation or certificate signature quantum-resistant.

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

## Qualification

Run `npm ci && npm test` from sdk/javascript. Test both algorithms,
tamper rejection, audience mismatch, downgrade, ambiguous keys and
private-key fields. The dedicated PQC qualification workflow exercises
native issuer and SDK interoperability, key rollover, signing latency
and a strict TLS fixture. Production activation additionally requires
actual client login and verification at each deployed TLS hop.
