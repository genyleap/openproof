/*!
 * @file        src/evidence/model.cppm
 * @brief       Verified evidence model.
 *
 * @details
 * Represents evidence records separately from canonical identity and
 * authorization.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.evidence:model;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::evidence {

/** Distinguishes evidence ID values from other strongly typed identifiers. */
struct EvidenceIdTag {};

/** Strongly typed identifier for evidence records. */
using EvidenceId = foundation::StrongId<EvidenceIdTag>;

/** Selects the evidence status used by evidence. */
enum class EvidenceStatus {
    Verified,
    Revoked,
};

/** @brief Provider-verified fact attached to a canonical OpenProof identity. */
class Evidence final {
public:
    /**
     * Validate the inputs and construct the evidence.
     * @param id Identifier of the evidence.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param kind Variant selecting the operation's interpretation.
     * @param claim Claim.
     * @param value Input for evidence.
     * @param confidence Confidence.
     * @param verifiedAt Verified at.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c Evidence on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Evidence> create(
        EvidenceId id, identity::core::IdentityId identity,
        identity::provider::ProviderId provider, std::string kind,
        std::string claim, std::string value, unsigned int confidence,
        foundation::Instant verifiedAt,
        std::optional<foundation::Instant> expiresAt = std::nullopt);

    /** @brief Restores a previously validated durable evidence record.
     * @param id Identifier of the evidence.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param kind Variant selecting the operation's interpretation.
     * @param claim Claim.
     * @param value Input for restore.
     * @param confidence Confidence.
     * @param status Lifecycle or response status to apply.
     * @param verifiedAt Verified at.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c Evidence on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Evidence> restore(
        EvidenceId id, identity::core::IdentityId identity,
        identity::provider::ProviderId provider, std::string kind,
        std::string claim, std::string value, unsigned int confidence,
        EvidenceStatus status, foundation::Instant verifiedAt,
        std::optional<foundation::Instant> expiresAt = std::nullopt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const EvidenceId& id() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return A non-owning view of the kind. Keep the backing storage valid. */
    [[nodiscard]] std::string_view kind() const noexcept;
    /** @return A non-owning view of the claim. Keep the backing storage valid. */
    [[nodiscard]] std::string_view claim() const noexcept;
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
    /** @return Confidence associated with this evidence. */
    [[nodiscard]] unsigned int confidence() const noexcept;
    /** @return Status associated with this evidence. */
    [[nodiscard]] EvidenceStatus status() const noexcept;
    /** @return Verified at associated with this evidence. */
    [[nodiscard]] foundation::Instant verifiedAt() const noexcept;
    /** @return A reference to the expires at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& expiresAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the record is active at the supplied time.
     */
    [[nodiscard]] bool activeAt(foundation::Instant now) const noexcept;
    /**
     * Revoke evidence data.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke() noexcept;

private:
    Evidence(EvidenceId id, identity::core::IdentityId identity,
             identity::provider::ProviderId provider, std::string kind,
             std::string claim, std::string value, unsigned int confidence,
             EvidenceStatus status, foundation::Instant verifiedAt,
             std::optional<foundation::Instant> expiresAt);

    struct StateData;
    std::shared_ptr<StateData> m_data;
    void detach();
};

/** @brief Extension point that converts external proof material into verified evidence. */
class EvidenceVerifier {
public:
    EvidenceVerifier(const EvidenceVerifier&) = delete;
    EvidenceVerifier& operator=(const EvidenceVerifier&) = delete;
    /** Release the resources held by this evidence verifier. */
    virtual ~EvidenceVerifier() = default;

    /** @return Provider associated with this evidence verifier. */
    [[nodiscard]] virtual identity::provider::ProviderId provider() const = 0;
    /**
     * Verify evidence verifier data.
     * @param identity Canonical identity to which the operation applies.
     * @param publicInputs Public inputs.
     * @param secretInputs Secret inputs.
     * @param now Reference time used for this decision.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Evidence>> verify(
        const identity::core::IdentityId& identity,
        const identity::provider::AttributeMap& publicInputs,
        const identity::provider::SecretAttributeMap& secretInputs,
        foundation::Instant now) = 0;

protected:
    /** Construct the evidence verifier in its initial state. */
    EvidenceVerifier() = default;
};

} // namespace openproof::evidence
