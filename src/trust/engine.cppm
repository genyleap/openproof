/*!
 * @file        src/trust/engine.cppm
 * @brief       Trust assessment engine.
 *
 * @details
 * Evaluates evidence through the trust assessment boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <map>
#include <string>
#include <string_view>
#include <vector>

export module openproof.trust:engine;

import openproof.evidence;
import openproof.foundation;
import openproof.identity.core;
import :model;

export namespace openproof::trust {

/** @brief Weight configuration for evidence kinds used by the trust engine. */
class TrustPolicy final {
public:
    /**
     * @param evidenceKind Evidence kind.
     * @param weight Relative weight used during selection.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    setWeight(std::string evidenceKind, unsigned int weight);

    /**
     * @param evidenceKind Evidence kind. Borrows the underlying storage.
     * @return Configured weight for this signal.
     */
    [[nodiscard]] unsigned int weight(std::string_view evidenceKind) const noexcept;

private:
    std::map<std::string, unsigned int, std::less<>> m_weights;
};

/**
 * @brief Computes current trust from active evidence and normalized risk input.
 *
 * No assessment is persisted by this component. Every call observes evidence
 * revocation and expiry against one clock snapshot.
 * @param identity Canonical identity to which the operation applies.
 * @param records Records.
 * @param policy Rules governing this operation.
 * @param now Reference time used for this decision.
 * @param risks Risks.
 * @return @c TrustAssessment on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<TrustAssessment> assessEvidence(
    const identity::core::IdentityId& identity,const std::vector<evidence::Evidence>& records,
    const TrustPolicy& policy,foundation::Instant now,std::vector<RiskSignal> risks={});

/** Combines weighted trust signals into a decision. */
class TrustEngine final {
public:
    /**
     * Initialize the trust engine with the supplied dependencies.
     * @param evidence Evidence. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param policy Rules governing this operation.
     */
    TrustEngine(evidence::EvidenceRepository& evidence,
                const foundation::ClockSource& clock, TrustPolicy policy);

    /**
     * @param identity Canonical identity to which the operation applies.
     * @param risks Risks.
     * @return @c TrustAssessment on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TrustAssessment>
    assess(const identity::core::IdentityId& identity,
           std::vector<RiskSignal> risks = {}) const;

private:
    evidence::EvidenceRepository* m_evidence;
    const foundation::ClockSource* m_clock;
    TrustPolicy m_policy;
};

} // namespace openproof::trust
