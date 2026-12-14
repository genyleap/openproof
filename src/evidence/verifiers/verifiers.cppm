/*!
 * @file        src/evidence/verifiers/verifiers.cppm
 * @brief       Evidence verification adapters.
 *
 * @details
 * Defines proof verification and certificate-related evidence operations.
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

export module openproof.evidence.verifiers;

import openproof.evidence;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::evidence::verification {

/** Distinguishes challenge digest values from other strongly typed identifiers. */
struct ChallengeDigestTag {};

/** Challenge digest type used by the verification interface. */
using ChallengeDigest = foundation::StrongId<ChallengeDigestTag>;

/** Verification challenge and the context to which its proof is bound. */
class Challenge final {
public:
    /**
     * Validate the inputs and construct the challenge.
     * @param digest Digest used to identify or compare the stored value.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c Challenge on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Challenge> create(
        ChallengeDigest digest, identity::core::IdentityId identity,
        identity::provider::ProviderId provider, foundation::Instant issuedAt,
        foundation::Instant expiresAt);
    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const ChallengeDigest& digest() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
private:
    Challenge(ChallengeDigest digest, identity::core::IdentityId identity,
              identity::provider::ProviderId provider, foundation::Instant issuedAt,
              foundation::Instant expiresAt);
    ChallengeDigest m_digest;
    identity::core::IdentityId m_identity;
    identity::provider::ProviderId m_provider;
    foundation::Instant m_issuedAt{};
    foundation::Instant m_expiresAt{};
};

/** Persistence boundary for verification challenge state. */
class ChallengeStore {
public:
    ChallengeStore(const ChallengeStore&) = delete;
    ChallengeStore& operator=(const ChallengeStore&) = delete;
    /** Release the resources held by this challenge store. */
    virtual ~ChallengeStore() = default;
    /**
     * Add challenge data.
     * @param challenge Challenge.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(Challenge challenge) = 0;
    /**
     * Consume challenge data.
     * @param digest Digest used to identify or compare the stored value.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status consume(
        const ChallengeDigest& digest, const identity::core::IdentityId& identity,
        const identity::provider::ProviderId& provider, foundation::Instant now) = 0;
protected:
    /** Construct the challenge store in its initial state. */
    ChallengeStore() = default;
};

/** Selects the account operation used by verification. */
enum class AccountOperation { List, Issue, Consume, Persist };

/** Account action requested by the caller. */
struct AccountCommand final {
    /** Operation for this account command. */
    AccountOperation operation;
    /** Provider for this account command. */
    identity::provider::ProviderId provider;
    /** Digest for this account command. */
    ChallengeDigest digest;
    /** End of the validity interval. */
    foundation::Instant expiresAt{};
    /** Records for this account command. */
    std::vector<Evidence> records;
};

/** Challenge handle and presentation data returned at issuance. */
struct IssuedChallenge final {
    /** Token for this issued challenge. */
    foundation::SecretString token;
    /** End of the validity interval. */
    foundation::Instant expiresAt{};
};

/** @brief Durable one-time proof challenge service for evidence verification ceremonies. */
class ChallengeService final {
public:
    /**
     * Initialize the challenge service with the supplied dependencies.
     * @param store Store. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param lifetime Duration of the validity interval.
     */
    ChallengeService(ChallengeStore& store, const foundation::ClockSource& clock,
                     foundation::Duration lifetime);
    /**
     * Issue challenge data.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @return @c IssuedChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<IssuedChallenge> issue(
        const identity::core::IdentityId& identity,
        const identity::provider::ProviderId& provider);
    /**
     * Consume challenge data.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param token Token presented for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status consume(
        const identity::core::IdentityId& identity,
        const identity::provider::ProviderId& provider,
        const foundation::SecretString& token);
private:
    ChallengeStore* m_store;
    const foundation::ClockSource* m_clock;
    foundation::Duration m_lifetime{};
};

/** @brief Pinned-key RS256 external attestation verifier. */
class SignedJwtVerifier final : public evidence::EvidenceVerifier {
public:
    /**
     * Validate the inputs and construct the signed JWT verifier.
     * @param provider Identity provider involved in this exchange.
     * @param issuer Issuer.
     * @param audience Intended recipient of the grant or token.
     * @param publicKeyPem Public key pem.
     * @param maximumAge Maximum age.
     * @return A handle to @c SignedJwtVerifier on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<SignedJwtVerifier>> create(
        identity::provider::ProviderId provider, std::string issuer,
        std::string audience, std::string publicKeyPem,
        foundation::Duration maximumAge);

    /** @return Provider associated with this signed JWT verifier. */
    [[nodiscard]] identity::provider::ProviderId provider() const override;
    /**
     * Verify signed JWT verifier data.
     * @param identity Canonical identity to which the operation applies.
     * @param publicInputs Public inputs.
     * @param secretInputs Secret inputs.
     * @param now Reference time used for this decision.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<evidence::Evidence>> verify(
        const identity::core::IdentityId& identity,
        const identity::provider::AttributeMap& publicInputs,
        const identity::provider::SecretAttributeMap& secretInputs,
        foundation::Instant now) override;
private:
    SignedJwtVerifier(identity::provider::ProviderId provider, std::string issuer,
                      std::string audience, std::string publicKeyPem,
                      foundation::Duration maximumAge);
    identity::provider::ProviderId m_provider;
    std::string m_issuer;
    std::string m_audience;
    std::string m_publicKeyPem;
    foundation::Duration m_maximumAge{};
};

/** @brief CA-validated X.509 identity evidence with detached proof-of-possession. */
class X509Verifier final : public evidence::EvidenceVerifier {
public:
    /**
     * Validate the inputs and construct the x509 verifier.
     * @param provider Identity provider involved in this exchange.
     * @param caFile Ca file.
     * @param crlFile Crl file.
     * @return A handle to @c X509Verifier on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<X509Verifier>> create(
        identity::provider::ProviderId provider, std::string caFile,
        std::string crlFile = {});

    /** @return Provider associated with this x509 verifier. */
    [[nodiscard]] identity::provider::ProviderId provider() const override;
    /**
     * Verify x509 verifier data.
     * @param identity Canonical identity to which the operation applies.
     * @param publicInputs Public inputs.
     * @param secretInputs Secret inputs.
     * @param now Reference time used for this decision.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<evidence::Evidence>> verify(
        const identity::core::IdentityId& identity,
        const identity::provider::AttributeMap& publicInputs,
        const identity::provider::SecretAttributeMap& secretInputs,
        foundation::Instant now) override;
private:
    X509Verifier(identity::provider::ProviderId provider, std::string caFile,
                 std::string crlFile);
    identity::provider::ProviderId m_provider;
    std::string m_caFile;
    std::string m_crlFile;
};

} // namespace openproof::evidence::verification
