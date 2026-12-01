# RC7 to coroutine: operator rehearsal evidence

Recorded 2026-12-01 from operator-supplied terminal transcripts. This is a
qualification record, not a CI attestation or production release approval.
No production database rows, credentials, signing keys, tokens, host paths,
or raw logs are included.

## Qualified artifacts

- Installed RC7 executable SHA-256:
  `73e6fe01609b7d4f31262538e96819b5c7dd8cf066d69ace61bfdd86543ab32c`.
- Candidate: PR #187, CI run 46460612714, tested merge
  `8cb95301cddf64bffc224cce6409f69fd5cb42ed`, tree
  `354972829b352314688dafc3c5496d5b431fed42`.
- Development bundle SHA-256:
  `81d397c1e9fb14b366a03d725b7476918286916d5e1e93ed4e014261b63e088b`.
- Candidate source head `d02373e32292543b12b6bb374ed5ab0c949ada86`.
- CI qualification PR #196 run 46523419527: successful correctness checks,
  including official RC7 release artifact and isolated historical schema
  checks; the historical performance gate was not exercised in that run.

The operator used a checksummed logical PostgreSQL backup, runtime/configuration
archive and OIDC key archive. A private PostgreSQL 16 UTF8 cluster was restored
with the production locale, peer authentication and no TCP listener. Transient
runtime services used separate network namespaces, copied credentials, private
database sockets and bounded CPU/memory. External delivery and upstream traffic
were disabled. RC7 used a private copy of its required GCC 16.2 libraries.

## Observed results

| Rehearsal | Operator-reported result | Scope |
| --- | --- | --- |
| Migration smoke | PASS | Readiness, liveness, discovery, JWKS, exact migration inventory and table row counts |
| RC7/candidate parity | PASS | Identical original-column row fingerprints, historical ledger timestamps, 22 preserved checksums, exactly two new migrations, anonymous denial and local login redirect |
| Rollback | PASS | Restore original backup into separate database and restart RC7; original fingerprints, ledger and OIDC metadata match |
| Session continuity | PASS | RC7-issued synthetic cookie authenticates the same identity after migration and restart; stored session identity, digest and state unchanged |
| OAuth continuity | PASS | Synthetic public client authorization code/PKCE, existing access token, refresh rotation, old refresh replay rejection |
| Registered Genycaster and Tegra clients | PASS | Restored real public client registrations with synthetic user; callback, scopes, ID-token RS256 verification, old and new tokens; Genycaster refresh rotation |
| Genyleap account API | PASS | Production-shaped provider registration with synthetic external credentials; seven authenticated account/consent reads, local login/logout, invalid/unknown login rejection, no identity/link growth |
| EOA wallet continuity | PASS | Real synthetic secp256k1/SIWE proofs; RC7 wallet opt-out, existing wallet login, incorrect signature rejection, unlinked wallet denial, callback without ceremony cookie rejection, explicit linking of one wallet with zero new identities |

The two added migrations are `0020_active_session_recency.sql` and
`0021_verification_reservation_generation.sql`. Existing table contents were
compared before deliberate synthetic mutations; the newly introduced nullable
column is excluded from historical row projection. Results do not establish
equivalence for untested routes or concurrent workloads.

## Outstanding general-release qualification

1. Native external login finalization requires an existing active canonical
   link; historical RC7 could self-provision or converge by verified email
   for allowed providers. Preserve the wallet opt-out and explicit connection
   boundary. Do not silently restore implicit linking. Verify external
   onboarding policy and real signed-provider callback/connection acceptance.
2. The operator rehearsals do not exercise live Google, GitHub, Telegram,
   LinkedIn, X or Farcaster callbacks, smart-account RPC verification, device
   authorization in the actual desktop client, complete browser/Nginx/abuse
   guard integration, delivery-backed signup/recovery or real passkey/TOTP
   ceremonies. CI coverage on disposable fixtures is complementary, not an
   operational acceptance substitute.
3. PR #187 run 46460612714 failed its mandatory historical efficiency gate.
   The historical reference is not official RC7. Throughput medians were
   +16.51%, +5.78%, +5.38%, +5.62% at concurrency 1/8/32/128; C8 p99
   increased 6.69%. The required per-pair improvement is at least 10%
   throughput and no more than 5% p99 regression, with CPU requirements also
   enforced. No threshold waiver or production approval is implied by CPU
   savings, gateway improvements or successful restore tests.
4. Validate the intended deployment runtime profile, including resource limits,
   separately from benchmark-specific profiles.
5. Confirm an encrypted off-host backup, database role/ACL recovery, fresh
   consistent pre-cutover snapshot and bounded write freeze. Rollback of a
   pre-cutover snapshot does not recover writes accepted after cutover.
6. Remove only verified stopped rehearsal clones after preserving sanitized
   evidence. They contain sensitive copies of real data and keys; never
   publish or transfer them to the repository.

## Operator-authorized production cutover

On 2026-12-01 at 09:16:32 UTC the operator replaced the canonical RC7
service with the exact tested development executable (SHA-256
953acf47fdbb0937fce948a1518c97c91bd1991a9f055bf3f1fe4a88339a1c8f).
A fresh pre-cutover dump, role inventory and configuration archive were
checksummed and verified. The previous executable and migration directory
remain preserved. The operator chose deployment despite the failed
historical efficiency gate; that gate has not passed or been waived for
general release.

Initial readiness, discovery, JWKS, provider catalog and account page
checks returned HTTP 200; anonymous profile returned the expected 401.
In the initial observed window, 84 logged protocol requests had zero 5xx
and zero related Nginx upstream errors. Authenticated profile and connection
reads, wallet completion and logout returned success; federation callbacks
returned redirects, which do not alone prove successful authentication.
One passkey deletion returned 412; its precise cause was not established.
These observations are not a long-duration load or full provider test.

Any change to the candidate executable or migration tree requires renewed
qualification. Retain the pre-cutover backup; do not restore it over
post-cutover user writes without reconciliation. Off-host backup verification
and general-release gates remain outstanding.
