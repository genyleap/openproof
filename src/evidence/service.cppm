/*!
 * @file        src/evidence/service.cppm
 * @brief       Evidence lifecycle service.
 *
 * @details
 * Coordinates evidence verification and record management.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <map>
#include <memory>
#include <vector>

export module openproof.evidence:service;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import :model;
import :repository;

export namespace openproof::evidence {

/** @brief Registry and persistence boundary for external evidence verifiers. */
class EvidenceService final {
public:
    /**
     * Initialize the evidence service with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    EvidenceService(EvidenceRepository& repository,
                    const foundation::ClockSource& clock);

    /**
     * @param verifier Verifier. Transfers ownership.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    registerVerifier(std::unique_ptr<EvidenceVerifier> verifier);

    /**
     * @brief Verifies provider material and atomically persists its evidence set.
     *
     * Returned evidence is accepted only when every record is bound to the
     * requested canonical identity and to the verifier's own provider id.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param publicInputs Public inputs.
     * @param secretInputs Secret inputs.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Evidence>> verify(
        const identity::core::IdentityId& identity,
        const identity::provider::ProviderId& provider,
        const identity::provider::AttributeMap& publicInputs,
        const identity::provider::SecretAttributeMap& secretInputs);

private:
    EvidenceRepository* m_repository;
    const foundation::ClockSource* m_clock;
    std::map<identity::provider::ProviderId, std::unique_ptr<EvidenceVerifier>> m_verifiers;
};

} // namespace openproof::evidence
