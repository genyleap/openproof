/*!
 * @file        src/providers/passkey/passkey.cppm
 * @brief       WebAuthn passkey provider.
 *
 * @details
 * Defines passkey registration, assertion verification and credential models.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.provider.passkey;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::provider::passkey {

/** @brief A durable WebAuthn credential owned by one canonical identity. */
struct PasskeyCredential final {
    /** Credential ID for this passkey credential. */
    std::string credentialId;
    /** Canonical identity associated with the record. */
    identity::core::IdentityId identity;
    /** Public key x for this passkey credential. */
    std::string publicKeyX;
    /** Public key y for this passkey credential. */
    std::string publicKeyY;
    /** Sign count for this passkey credential. */
    std::uint32_t signCount{};
    /** Time the record was created. */
    foundation::Instant createdAt{};
    /** Last used at for this passkey credential. */
    foundation::Instant lastUsedAt{};
};

/** @brief One-time registration ceremony state. */
struct RegistrationCeremony final {
    /** ID for this registration ceremony. */
    identity::provider::ChallengeId id;
    /** Canonical identity associated with the record. */
    identity::core::IdentityId identity;
    /** End of the validity interval. */
    foundation::Instant expiresAt{};
};

/** @brief Persistence port for WebAuthn registration state and credentials. */
class PasskeyRepository {
public:
    PasskeyRepository(const PasskeyRepository&) = delete;
    PasskeyRepository& operator=(const PasskeyRepository&) = delete;
    /** Release the resources held by this passkey repository. */
    virtual ~PasskeyRepository() = default;

    /**
     * @param ceremony Ceremony.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status addCeremony(RegistrationCeremony ceremony) = 0;
    /**
     * @param id Identifier of the passkey.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status consumeCeremony(
        const identity::provider::ChallengeId& id,
        const identity::core::IdentityId& identity,
        foundation::Instant now) = 0;
    /**
     * @param credential Credential.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status addCredential(PasskeyCredential credential) = 0;
    /**
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<PasskeyCredential>> findCredential(
        std::string_view credentialId) const = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c PasskeyCredential values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<PasskeyCredential>> listCredentials(
        const identity::core::IdentityId& identity) const = 0;
    /**
     * @brief Atomically records a successful credential use and advances a supported signature counter.
     *
     * Authenticators that do not implement a signature counter report zero on every use. For those
     * credentials, a 0 -> 0 update is valid and still persists @p usedAt. Non-zero counters must
     * advance strictly.
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @param expected Reference value for the comparison.
     * @param replacement New value to store in place of the old one.
     * @param usedAt Used at.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status advanceCounter(
        std::string_view credentialId, std::uint32_t expected,
        std::uint32_t replacement, foundation::Instant usedAt) = 0;
    /**
     * @brief Removes @p credentialId only when another passkey credential remains.
     *
     * Implementations must make the count-and-delete decision atomically per
     * identity. This prevents concurrent removals from deleting every passkey
     * while the passkey authentication connection is still attached.
     * @param identity Canonical identity to which the operation applies.
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removeCredentialIfAnotherExists(
        const identity::core::IdentityId& identity, std::string_view credentialId) = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removeCredential(
        const identity::core::IdentityId& identity, std::string_view credentialId) = 0;

protected:
    /** Construct the passkey repository in its initial state. */
    PasskeyRepository() = default;
};

/** @brief Thread-safe volatile WebAuthn repository intended for tests. */
class InMemoryPasskeyRepository final : public PasskeyRepository {
public:
    /**
     * @param ceremony Ceremony.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status addCeremony(RegistrationCeremony ceremony) override;
    /**
     * @param id Identifier of the in memory passkey.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status consumeCeremony(
        const identity::provider::ChallengeId& id,
        const identity::core::IdentityId& identity,
        foundation::Instant now) override;
    /**
     * @param credential Credential.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status addCredential(PasskeyCredential credential) override;
    /**
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<PasskeyCredential>> findCredential(
        std::string_view credentialId) const override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c PasskeyCredential values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<PasskeyCredential>> listCredentials(
        const identity::core::IdentityId& identity) const override;
    [[nodiscard]] foundation::Status advanceCounter(
        std::string_view credentialId, std::uint32_t expected,
        std::uint32_t replacement, foundation::Instant usedAt) override;
    [[nodiscard]] foundation::Status removeCredentialIfAnotherExists(
        const identity::core::IdentityId& identity, std::string_view credentialId) override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status removeCredential(
        const identity::core::IdentityId& identity, std::string_view credentialId) override;

private:
    mutable std::mutex m_mutex;
    std::map<identity::provider::ChallengeId, RegistrationCeremony> m_ceremonies;
    std::map<std::string, PasskeyCredential, std::less<>> m_credentials;
};

/** @brief Validated WebAuthn relying-party configuration. */
class PasskeyConfig final {
public:
    /**
     * Validate the inputs and construct the passkey config.
     * @param relyingPartyId Relying party ID.
     * @param relyingPartyName Relying party name.
     * @param origin Origin.
     * @param derivationKey Derivation key.
     * @param ceremonyLifetime Ceremony lifetime.
     * @return @c PasskeyConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PasskeyConfig> create(
        std::string relyingPartyId, std::string relyingPartyName,
        std::string origin, foundation::SecretString derivationKey,
        foundation::Duration ceremonyLifetime);

    PasskeyConfig(const PasskeyConfig&) = delete;
    PasskeyConfig& operator=(const PasskeyConfig&) = delete;
    /** Transfer state from the source object. */
    PasskeyConfig(PasskeyConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    PasskeyConfig& operator=(PasskeyConfig&&) noexcept = default;

    /** @return A non-owning view of the relying party ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view relyingPartyId() const noexcept;
    /** @return A non-owning view of the relying party name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view relyingPartyName() const noexcept;
    /** @return A non-owning view of the origin. Keep the backing storage valid. */
    [[nodiscard]] std::string_view origin() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Ceremony lifetime associated with this passkey config. */
    [[nodiscard]] foundation::Duration ceremonyLifetime() const noexcept;

private:
    PasskeyConfig(std::string relyingPartyId, std::string relyingPartyName,
                  std::string origin, foundation::SecretString derivationKey,
                  foundation::Duration ceremonyLifetime);
    std::string m_relyingPartyId;
    std::string m_relyingPartyName;
    std::string m_origin;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_ceremonyLifetime{};
};

/** @brief Browser registration response after base64url serialization. */
struct RegistrationResponse final {
    /** Credential ID for this registration response. */
    std::string credentialId;
    /** Client data JSON for this registration response. */
    std::string clientDataJson;
    /** Attestation object for this registration response. */
    std::string attestationObject;
};

/** @brief Browser assertion response after base64url serialization. */
struct AssertionResponse final {
    /** Credential ID for this assertion response. */
    std::string credentialId;
    /** Client data JSON for this assertion response. */
    std::string clientDataJson;
    /** Authenticator data for this assertion response. */
    std::string authenticatorData;
    /** Signature for this assertion response. */
    std::string signature;
    /** User handle for this assertion response. */
    std::optional<std::string> userHandle;
};

/** @brief Result returned when an authenticated user starts passkey registration. */
struct RegistrationStart final {
    /** Ceremony ID for this registration start. */
    identity::provider::ChallengeId ceremonyId;
    /** Public key options JSON for this registration start. */
    std::string publicKeyOptionsJson;
};

// Public metadata only; the administrative account listing never reads key coordinates.

/** Presentation data for a registered credential. */
struct CredentialSummary final {
    /** Credential ID for this credential summary. */
    std::string credentialId;
    /** Sign count for this credential summary. */
    std::uint32_t signCount{};
    /** Time the record was created. */
    foundation::Instant createdAt{};
    /** Last used at for this credential summary. */
    foundation::Instant lastUsedAt{};
};

/**
 * @param config Configuration used to initialize this component.
 * @param identity Canonical identity to which the operation applies.
 * @param ceremony Ceremony.
 * @param excludedCredentialIds Excluded credential IDs.
 * @return @c RegistrationStart on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<RegistrationStart> registrationOptions(
    const PasskeyConfig& config,const identity::core::IdentityId& identity,
    const identity::provider::ChallengeId& ceremony,
    const std::vector<std::string>& excludedCredentialIds);

// Shared, storage-independent WebAuthn assertion verifier. The caller must
// compare-and-update the counter against the exact verified credential.

/**
 * Verify assertion proof.
 * @param config Configuration used to initialize this component.
 * @param ceremony Ceremony.
 * @param response Response received for the current exchange.
 * @param credential Credential.
 * @return The value on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<std::uint32_t> verifyAssertionProof(
    const PasskeyConfig& config,const identity::provider::ChallengeId& ceremony,
    const AssertionResponse& response,const PasskeyCredential& credential);

/**
 * @param config Configuration used to initialize this component.
 * @param now Reference time used for this decision.
 * @return @c AuthenticationChallenge on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
assertionOptions(const PasskeyConfig& config,foundation::Instant now);

// Pure verification shared by the native and compatibility registration paths.

/**
 * @param config Configuration used to initialize this component.
 * @param identity Canonical identity to which the operation applies.
 * @param ceremony Ceremony.
 * @param response Response received for the current exchange.
 * @param now Reference time used for this decision.
 * @return @c PasskeyCredential on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<PasskeyCredential> verifyRegistration(
    const PasskeyConfig& config,const identity::core::IdentityId& identity,
    const identity::provider::ChallengeId& ceremony,const RegistrationResponse& response,
    foundation::Instant now);

/** @brief Authenticated self-service WebAuthn registration/removal service. */
class PasskeyService final {
public:
    /**
     * Initialize the passkey service with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param externalIdentities External identities. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component. Keep the referenced object alive while in use.
     */
    PasskeyService(PasskeyRepository& repository,
                   identity::core::ExternalIdentityDirectory& externalIdentities,
                   const foundation::ClockSource& clock, const PasskeyConfig& config);

    /**
     * @param identity Canonical identity to which the operation applies.
     * @return @c RegistrationStart on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<RegistrationStart> beginRegistration(
        const identity::core::IdentityId& identity);
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param ceremonyId Ceremony ID.
     * @param response Response received for the current exchange.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status completeRegistration(
        const identity::core::IdentityId& identity,
        const identity::provider::ChallengeId& ceremonyId,
        const RegistrationResponse& response);
    /**
     * List passkey data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c PasskeyCredential values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<PasskeyCredential>> list(
        const identity::core::IdentityId& identity) const;
    /**
     * Remove passkey data.
     * @param identity Canonical identity to which the operation applies.
     * @param credentialId Credential ID. Borrows the underlying storage.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status remove(
        const identity::core::IdentityId& identity, std::string_view credentialId);

private:
    PasskeyRepository* m_repository;
    identity::core::ExternalIdentityDirectory* m_externalIdentities;
    const foundation::ClockSource* m_clock;
    const PasskeyConfig* m_config;
};

/** @brief WebAuthn assertion provider used by the authentication broker. */
class PasskeyAuthenticationProvider final : public identity::provider::AuthenticationProvider {
public:
    /**
     * Initialize the passkey authentication provider with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component. Keep the referenced object alive while in use.
     */
    PasskeyAuthenticationProvider(PasskeyRepository& repository,
                                  const foundation::ClockSource& clock,
                                  const PasskeyConfig& config);

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

private:
    PasskeyRepository* m_repository;
    const foundation::ClockSource* m_clock;
    const PasskeyConfig* m_config;
};

} // namespace openproof::provider::passkey
