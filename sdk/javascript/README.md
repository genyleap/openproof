# OpenProof JavaScript SDK

Browser-focused Authorization Code + PKCE client. It generates state, nonce and
PKCE material using WebCrypto and validates callback state/issuer before
producing a token request. For `openid` flows it then verifies the RS256 ID
Token against the issuer JWKS and fails closed on signature, key ambiguity,
issuer, audience/authorized-party, expiry, issued-at, not-before, nonce or
optional access-token-hash mismatch. Verified claims are returned as
`id_token_claims`. Public browser clients do not use a client secret.

In 1.2.0, explicitly allowlisted clients can set
`idTokenSigningAlg: "ML-DSA-65"` in the constructor. The SDK pins that
algorithm, rejects downgrade to RS256, and verifies AKP public JWKs using
its lazy-loaded `@noble/post-quantum` dependency. Use a package-aware
bundler. RS256 remains the default. See the [PQC activation guide](../../docs/PQC.md)
for server configuration, client qualification and limitations.

Run the included tests with `npm ci && npm test`.
