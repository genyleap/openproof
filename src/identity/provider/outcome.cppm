/*!
 * @file        src/identity/provider/outcome.cppm
 * @brief       Provider authentication outcome.
 *
 * @details
 * Represents verified provider results for trusted coordination.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>

export module openproof.identity.provider:outcome;

import openproof.foundation;

import :assurance;

export namespace openproof::identity::provider {

/** @brief Tag for the stable identifier of a registered provider. */
struct ProviderIdTag {};

/** @brief Identifies a registered authentication provider, for example "google". */
using ProviderId = foundation::StrongId<ProviderIdTag>;

/** @brief Tag for a subject identifier scoped to one provider. */
struct ExternalSubjectTag {};

/**
 * @brief A subject identifier as the provider knows it.
 *
 * Scoped to its issuing provider and never globally unique: a Google `sub`, a
 * wallet address and a Farcaster id may all be present for one person. This is
 * emphatically not a OpenProof identity key. External subjects are *linked* to a
 * canonical OpenProof Identity; they never become one, because a provider that is
 * compromised, retired, or that recycles identifiers would otherwise take the
 * account with it.
 */
using ExternalSubject = foundation::StrongId<ExternalSubjectTag>;

/** @brief Generic string attributes exchanged with a provider. */
using AttributeMap = std::map<std::string, std::string, std::less<>>;

/**
 * @brief One credential-bearing value received from an untrusted client.
 *
 * This purpose-specific wrapper is deliberately not convertible, formattable,
 * comparable or copyable. Its buffer is wiped on destruction. It mirrors the
 * platform Secret contract while keeping a concrete, non-template type at the
 * provider ABI boundary.
 */
class CredentialValue final {
public:
    /**
     * Construct the credential value from the supplied values.
     * @param value Input for credential value. May be moved from.
     */
    explicit CredentialValue(std::string&& value) noexcept;
    /**
     * Initialize the credential value with the supplied dependencies.
     * @param value Input for credential value.
     */
    explicit CredentialValue(const std::string& value);

    CredentialValue(const CredentialValue&) = delete;
    CredentialValue& operator=(const CredentialValue&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    CredentialValue(CredentialValue&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    CredentialValue& operator=(CredentialValue&& other) noexcept;
    /** Release the resources held by this credential value. */
    ~CredentialValue();

    /** @return A reference to the underlying value. Keep its owner alive while using it. */
    [[nodiscard]] const std::string& expose() const noexcept;
    /** @return True if the value is empty. */
    [[nodiscard]] bool empty() const noexcept;

private:
    void wipe() noexcept;

    std::string m_value;
};

/** @brief Move-only credential parameters keyed by protocol field name. */
using SecretAttributeMap = std::map<std::string, CredentialValue, std::less<>>;

/**
 * @brief Claims that mean the same thing regardless of which provider asserted them.
 *
 * The enumeration is intentionally small and cross-protocol: every entry means
 * the same thing no matter which provider asserted it. Anything specific to one
 * provider or one ecosystem goes in an extension entry instead.
 *
 * A wallet address and a chain id were briefly members of this list. They were
 * removed: they are Web3 vocabulary, meaningless to an OIDC or telecom provider,
 * and their presence here made the "provider-neutral" claim set a place where
 * one ecosystem's concepts accumulate. A wallet provider records them with
 * @c VerifiedClaims::setExtension, which is exactly what extensions are for.
 */
enum class ClaimName {
    Email,
    EmailVerified,
    PhoneNumber,
    PhoneNumberVerified,
    DisplayName,
    PreferredUsername,
    Locale,
    PictureUrl,
};

/** @brief Returns the stable wire key of @p name, for example "email_verified".
 * @param name Name identifying this entry.
 * @return A non-owning view of the claim name key. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view claimNameKey(ClaimName name) noexcept;

/**
 * @brief Normalized claims a provider has actually verified.
 *
 * "Verified" is a load-bearing word. A provider must place a claim here only if
 * it checked the claim, not merely if it received it. An unverified email
 * address that is treated as verified is a direct account-takeover path when
 * account linking later matches on it.
 */
class VerifiedClaims final {
public:
    /** Construct the verified claims in its initial state. */
    VerifiedClaims() = default;

    /** @brief Sets a normalized claim.
     * @param name Name identifying this entry.
     * @param value Input for set.
     */
    void set(ClaimName name, std::string value);

    /** @brief Sets a provider-specific claim that has no normalized equivalent.
     * @param key Key selected by the caller for this operation.
     * @param value Input for set extension.
     */
    void setExtension(std::string key, std::string value);

    /**
     * @param name Name identifying this entry.
     * @return A borrowed view of the stored value. Keep the backing storage valid.
     */
    [[nodiscard]] std::optional<std::string_view> get(ClaimName name) const;
    /**
     * @param key Key selected by the caller for this operation. Borrows the underlying storage.
     * @return A view of the requested extension. Keep the backing storage valid.
     */
    [[nodiscard]] std::optional<std::string_view> getExtension(std::string_view key) const;

    /** @brief Convenience accessor for a boolean-valued claim such as EmailVerified.
     * @param name Name identifying this entry.
     * @return True when the represented value is true.
     */
    [[nodiscard]] bool isTrue(ClaimName name) const;

    /** @return True if the value is empty. */
    [[nodiscard]] bool empty() const noexcept;
    /** @return Number of elements currently stored. */
    [[nodiscard]] std::size_t size() const noexcept;
    /** @return A reference to the all. Keep its owner alive while using it. */
    [[nodiscard]] const AttributeMap& all() const noexcept;

private:
    AttributeMap m_claims;
};

/**
 * @brief Audit-grade description of how an authentication was verified.
 *
 * Recorded so that an incident can be investigated afterwards: which issuer was
 * validated, which key identifier signed the assertion, which chain a signature
 * was bound to, which authenticator was used.
 *
 * It must never contain credential material. The entry points accept only
 * strings, and openproof::foundation::Secret has no conversion to a string and no
 * formatter, so a credential cannot be placed here without an explicit and
 * conspicuous call to expose().
 */
class ProviderEvidence final {
public:
    /** Construct the provider evidence in its initial state. */
    ProviderEvidence() = default;

    /** @brief Records one audit attribute. Must not carry credential material.
     * @param key Key selected by the caller for this operation.
     * @param value Input for add.
     */
    void add(std::string key, std::string value);

    /**
     * @param key Key selected by the caller for this operation. Borrows the underlying storage.
     * @return A borrowed view of the stored value. Keep the backing storage valid.
     */
    [[nodiscard]] std::optional<std::string_view> get(std::string_view key) const;
    /** @return True if the value is empty. */
    [[nodiscard]] bool empty() const noexcept;
    /** @return A reference to the all. Keep its owner alive while using it. */
    [[nodiscard]] const AttributeMap& all() const noexcept;

private:
    AttributeMap m_attributes;
};

/**
 * @brief The single normalized result every authentication provider produces.
 *
 * This type is the reason the identity core has no provider-specific code. OIDC,
 * WebAuthn, a wallet signature, a Farcaster proof, an enterprise SAML assertion,
 * a USSD exchange and a protocol that does not exist yet all reduce to this
 * value. Adding a provider therefore adds a module; it does not change the
 * domain model.
 *
 * @note The assurance recorded here is what the provider *claims*. It is not the
 *       platform's conclusion. openproof.authentication adjudicates whether a
 *       given provider is trusted to claim a given level, which is why the accessor is named
 *       @ref claimedAssurance() rather than `assurance()`.
 */
class AuthenticationOutcome final {
public:
    /**
     * @brief Validates and constructs an outcome.
     * @return ErrorCode::InvalidArgument when the provider or subject is empty.
     *         An outcome without a subject would authenticate nobody, and
     *         accepting one would let a misbehaving provider produce a session
     *         bound to an empty identifier.
     * @param provider Identity provider involved in this exchange.
     * @param subject Subject for which the operation is requested.
     * @param claims Claims.
     * @param claimedAssurance Claimed assurance.
     * @param strength Strength.
     * @param evidence Evidence.
     * @param verifiedAt Verified at.
     * @param requiredCanonicalOwner Optional required canonical owner.
     * @param passwordGeneration Optional password generation.
     */
    [[nodiscard]] static foundation::Result<AuthenticationOutcome>
    create(ProviderId provider, ExternalSubject subject, VerifiedClaims claims,
           AssuranceLevel claimedAssurance, AuthenticationStrength strength,
           ProviderEvidence evidence, foundation::Instant verifiedAt,
           std::optional<std::string> requiredCanonicalOwner = std::nullopt,
           std::optional<foundation::Instant> passwordGeneration = std::nullopt);

    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const ProviderId& provider() const noexcept;
    /** @return A reference to the subject. Keep its owner alive while using it. */
    [[nodiscard]] const ExternalSubject& subject() const noexcept;
    /** @return A reference to the claims. Keep its owner alive while using it. */
    [[nodiscard]] const VerifiedClaims& claims() const noexcept;

    /** @brief The assurance level the provider asserts. Adjudicated by policy.
     * @return Claimed assurance associated with this authentication outcome.
     */
    [[nodiscard]] AssuranceLevel claimedAssurance() const noexcept;

    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const AuthenticationStrength& strength() const noexcept;
    /** @return A reference to the evidence. Keep its owner alive while using it. */
    [[nodiscard]] const ProviderEvidence& evidence() const noexcept;
    /** @return Verified at associated with this authentication outcome. */
    [[nodiscard]] foundation::Instant verifiedAt() const noexcept;
    // Optional internal constraint, not a claim or authority to provision.
    // Trusted finalization must resolve the subject to this existing owner.
    /** @return A reference to the required canonical owner. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& requiredCanonicalOwner() const noexcept;
    // Internal proof constraint. Not a claim, not serialized to clients.
    /** @return The password generation when available, otherwise an empty optional. */
    [[nodiscard]] std::optional<foundation::Instant> passwordGeneration() const noexcept;

private:
    AuthenticationOutcome(ProviderId provider, ExternalSubject subject, VerifiedClaims claims,
                          AssuranceLevel claimedAssurance, AuthenticationStrength strength,
                          ProviderEvidence evidence, foundation::Instant verifiedAt,
                          std::optional<std::string> requiredCanonicalOwner,
                          std::optional<foundation::Instant> passwordGeneration);

    ProviderId m_provider;
    ExternalSubject m_subject;
    VerifiedClaims m_claims;
    AssuranceLevel m_claimedAssurance{AssuranceLevel::Ial0};
    AuthenticationStrength m_strength;
    ProviderEvidence m_evidence;
    foundation::Instant m_verifiedAt{};
    std::optional<std::string> m_requiredCanonicalOwner;
    std::optional<foundation::Instant> m_passwordGeneration;
};

}
