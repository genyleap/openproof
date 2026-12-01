/*!
 * @file        src/policy/policy.cppm
 * @brief       Primary interface of openproof.policy -- the authorization decision contract.
 *
 * @details
 * Authentication and authorization are separate subsystems and separate
 * questions. Authentication answers "who are you"; this module answers "may you
 * do this, under these conditions". Neither implies the other: a valid session
 * grants nothing by itself, and a policy that permits an action does not
 * establish who the subject is.
 *
 * This module owns the authorization contract: request, decision, and the
 * engine interface. RBAC, ABAC and entitlement evaluation remain implementations
 * of this interface rather than replacements for it.
 *
 * The dependency direction is:
 *
 * @verbatim
 *   the OpenProof gateway ──> openproof.policy ──> openproof.authentication
 *                            ├─> openproof.organization.membership
 *                            └─> openproof.identity.core
 * @endverbatim
 *
 * openproof.policy never depends on the OpenProof gateway, and never on a concrete provider.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Kambiz Asadzadeh.
 * @license     See LICENSE in repository root (MIT).
 */

export module openproof.policy;

export import :decision;
