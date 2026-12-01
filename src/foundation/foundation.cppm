/*!
 * @file        src/foundation/foundation.cppm
 * @brief       Primary interface of openproof.foundation.
 *
 * @details
 * openproof.foundation is the platform's stable base layer. It depends on nothing
 * else in the project, and every other layer depends on it. It owns only
 * cross-cutting vocabulary: failure representation, identifiers, time, secret
 * handling, and the encodings used by the wire formats.
 *
 * It deliberately does not own domain concepts. There is no identity, session,
 * policy or transport type here, and there is no "utils" partition (ARC-005).
 *
 * The layer is expressed as one module with partitions rather than several
 * dotted modules so that the namespace mirrors the module identity exactly
 * (NAM-002) and callers write `openproof::foundation::Error` rather than a repeated
 * sub-namespace. Independently pluggable components -- authentication
 * providers, gateway subsystems -- are separate dotted modules instead, because
 * they are meant to be swapped, not merely organized.
 *
 * @author      OpenProof contributors
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

export module openproof.foundation;

export import :error;
export import :result;
export import :json;
export import :encoding;
export import :secret;
export import :id;
export import :time;
export import :invariant;
