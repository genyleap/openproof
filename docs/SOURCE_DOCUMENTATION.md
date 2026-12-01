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
     * @author      OpenProof contributors
     * @since       05 Aug 2026
     * @copyright   Copyright (c) 2026 OpenProof contributors.
     * @license     No project-wide license is declared in this repository.
     */

For existing files, the date is the earliest recorded Git addition of the
current path (not the last modification date). Contributors are credited
collectively; Git history retains individual attribution. Do not copy a
license from another project or infer a license from repository visibility.
Update the license notice only after an explicit licensing decision.

Run python3 scripts/verify-source-headers.py to check file header structure.

## Generate locally

Install Doxygen and Graphviz. From the repository root:

    mkdir -p build/doxygen
    doxygen Doxyfile

Open build/doxygen/html/index.html. XML output is under build/doxygen/xml.
The Source documentation workflow uploads HTML, XML and warnings as an
Actions artifact. Generated output stays out of the Git repository.
No public website or production service is changed.

## Coverage status

Existing Doxygen comments are retained. Initial review focuses on native
PostgreSQL connections, pool leases, canonical finalization, session issuance
and authentication. The remaining exported members must be reviewed against
their implementations; generating HTML does not certify full documentation
coverage. Warnings remain visible in the build artifact until the existing
backlog is cleared; do not treat a successful generation as zero warnings.

See [Architecture](ARCHITECTURE.md), [Security invariants](SECURITY_INVARIANTS.md)
and [OpenAPI](openapi.yaml) for protocol-facing contracts.
