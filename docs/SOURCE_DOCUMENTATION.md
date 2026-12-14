# OpenProof C++ source reference

The native identity runtime is implemented in C++26 named modules and
internal adapter headers. The Doxygen reference is generated from src/ and
apps/ only; SDKs, tests, fuzzers and examples are outside this reference.

## Documentation standard

Inspired by API-001 and API-002 in
[ai-for-modern-cpp](https://github.com/thecompez/ai-for-modern-cpp/blob/main/AGENTS.md).
Every exported class, function, enum, concept and public data structure must
have English Doxygen documentation at its declaration. Document public member
contracts too, especially non-owning views, optional values and errors.

Use @c brief for purpose; add parameters, return values, exceptions and
preconditions where they add information. For a coroutine explicitly state
which arguments are owned across suspension, which borrowed dependencies must
remain alive, the deadline/cancellation policy, and whether an executor can
perform blocking work. For security-sensitive APIs explain authorization and
tenant boundaries, secret handling, replay prevention and transaction
commit semantics. Do not copy implementation details into every declaration
or claim safety properties not verified in code.

## File header

Every tracked C++ source and header in src/ and apps/ begins with the same
Doxygen file block, using its repository-relative path and a file-specific
brief and details:

    /*!
     * @file        src/identity/core/identity.cppm
     * @brief       Canonical identity and lifecycle.
     *
     * @details
     * Defines opaque internal identity keys and subject lifecycle
     * independent of providers.
     *
     * @author      Kambiz Asadzadeh
     * @since       05 Aug 2026
     * @copyright   Copyright (c) 2026 Genyleap.
     * @license     See LICENSE in repository root (MIT).
     */

For existing files, the date is the earliest recorded Git addition of the
current path (not the last modification date). The project author is
Kambiz Asadzadeh. OpenProof is licensed under MIT; see the root LICENSE.
Preserve any separate third-party notices and individual Git attribution.

Run python3 scripts/verify-source-headers.py to check file header structure.

## Generate locally

Install Doxygen and Graphviz. From the repository root:

    mkdir -p build/doxygen
    doxygen Doxyfile

Open build/doxygen/html/index.html. XML output is under build/doxygen/xml.
The manually triggered Source documentation workflow uploads HTML, XML and warnings as an
Actions artifact. Generated output stays out of the Git repository.
No public website or production service is changed.

## Reading the contracts

For a borrowed view, keep its backing storage alive and stable for the
whole use of the view. For an asynchronous method, keep the receiver and
borrowed inputs alive until the awaitable finishes. A value parameter can
itself be a view. A successful outer result containing an empty optional
represents absence, distinct from a failed lookup.

- MetricRegistry counts samples emitted by a scrape. A new histogram reserves
  its family and derived sample names before another family may use them.
- GatewayForwardPlan owns a snapshot of the service destinations. It shares
  one deadline across upstream attempts. An open circuit can skip several
  destinations before a request is sent.
- AsyncConnectionPool leases represent exclusive slots. Return a lease by
  destroying it and keep borrowed connection references within its lifetime.
  A queued notification carries no ownership of the next permit.

## Coverage status

Review the warning log separately from generation success. Distinguish
public interface declarations from implementation-local types and parser
diagnostics for explicit template instantiations. Validate the XML index and
spot-check ownership, failures and parameter descriptions against the code.
A warning count alone cannot establish the accuracy of a contract.

- [Architecture](https://github.com/genyleap/openproof/blob/main/docs/ARCHITECTURE.md)
- [Security invariants](https://github.com/genyleap/openproof/blob/main/docs/SECURITY_INVARIANTS.md)
- [OpenAPI](https://github.com/genyleap/openproof/blob/main/docs/openapi.yaml)
