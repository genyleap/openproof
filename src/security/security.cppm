/*!
 * @file        src/security/security.cppm
 * @brief       Primary interface of openproof.security.
 *
 * @details
 * Owns the platform's cryptographic boundary. The project does not implement
 * cryptographic primitives; this layer adapts an audited provider and exposes
 * it behind OpenProof types, so that no OpenSSL type ever appears in a domain
 * signature.
 *
 * What this layer is not: it is not a key-custody service. The platform accepts
 * signatures and verifies them. It never accepts, stores or transmits a private
 * key, and that is an architectural prohibition rather than a configuration
 * choice.
 *
 * @author      OpenProof contributors
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

export module openproof.security;

export import :random;
export import :hash;
export import :aead;
export import :jose;
