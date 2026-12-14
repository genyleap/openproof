/*!
 * @file        src/trust/model.cppm
 * @brief       Trust assessment model.
 *
 * @details
 * Represents trust inputs and assessment outcomes.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string>
#include <string_view>
#include <vector>

export module openproof.trust:model;

import openproof.foundation;
import openproof.identity.core;

export namespace openproof::trust {

/**
 * @brief A normalized risk signal that can reduce an identity trust score.
 *
 * Severity is expressed on a closed 0..100 scale. Kind and reason are
 * untrusted boundary data and are validated before the signal is accepted.
 */
class RiskSignal final {
public:
    /**
     * Validate the inputs and construct the risk signal.
     * @param kind Variant selecting the operation's interpretation.
     * @param severity Severity.
     * @param reason Reason.
     * @return @c RiskSignal on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RiskSignal>
    create(std::string kind, unsigned int severity, std::string reason);

    /** @return A non-owning view of the kind. Keep the backing storage valid. */
    [[nodiscard]] std::string_view kind() const noexcept;
    /** @return Severity associated with this risk signal. */
    [[nodiscard]] unsigned int severity() const noexcept;
    /** @return A non-owning view of the reason. Keep the backing storage valid. */
    [[nodiscard]] std::string_view reason() const noexcept;

private:
    RiskSignal(std::string kind, unsigned int severity, std::string reason);

    std::string m_kind;
    unsigned int m_severity{};
    std::string m_reason;
};

/**
 * @brief Derived trust state for one canonical OpenProof identity.
 *
 * Assessments are intentionally not durable truth. They are recomputed from
 * currently active evidence and the current trust/risk policy so revocation or
 * expiry is reflected immediately.
 */
class TrustAssessment final {
public:
    /**
     * Validate the inputs and construct the trust assessment.
     * @param identity Canonical identity to which the operation applies.
     * @param trustScore Trust score.
     * @param riskScore Risk score.
     * @param confidence Confidence.
     * @param evidenceIds Evidence IDs.
     * @param risks Risks.
     * @return @c TrustAssessment on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TrustAssessment>
    create(identity::core::IdentityId identity, unsigned int trustScore,
           unsigned int riskScore, unsigned int confidence,
           std::vector<std::string> evidenceIds,
           std::vector<RiskSignal> risks);

    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return Trust score associated with this trust assessment. */
    [[nodiscard]] unsigned int trustScore() const noexcept;
    /** @return Risk score associated with this trust assessment. */
    [[nodiscard]] unsigned int riskScore() const noexcept;
    /** @return Confidence associated with this trust assessment. */
    [[nodiscard]] unsigned int confidence() const noexcept;
    /** @return A reference to the evidence IDs. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& evidenceIds() const noexcept;
    /** @return A reference to the risks. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<RiskSignal>& risks() const noexcept;

private:
    TrustAssessment(identity::core::IdentityId identity,
                    unsigned int trustScore, unsigned int riskScore,
                    unsigned int confidence,
                    std::vector<std::string> evidenceIds,
                    std::vector<RiskSignal> risks);

    struct StateData;
    std::shared_ptr<const StateData> m_data;
};

} // namespace openproof::trust
