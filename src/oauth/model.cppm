/*!
 * @file        src/oauth/model.cppm
 * @brief       OAuth authorization request and code models.
 *
 * @details
 * Represents authorization parameters, code grants and PKCE-related state.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <array>
#include <cstddef>

#include <compare>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.oauth:model;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::oauth {

/** Stored verifier for an authorization code. */
class CodeDigest final {
public:
    /**
     * Construct the code digest from the supplied values.
     * @param digest Digest used to identify or compare the stored value.
     */
    explicit CodeDigest(std::array<std::byte, 32> digest) noexcept
        : m_digest(digest)
    {
    }

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept
    {
        return m_digest;
    }

    /**
     * Compare the two values for equality.
     * @param left First operand.
     * @param right Second operand.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const CodeDigest& left, const CodeDigest& right) noexcept
    {
        return left.m_digest == right.m_digest;
    }

    /**
     * Order the two values for sorted lookup.
     * @param left First operand.
     * @param right Second operand.
     * @return Relative ordering of the operands.
     */
    friend std::strong_ordering
    operator<=>(const CodeDigest& left, const CodeDigest& right) noexcept
    {
        return left.m_digest <=> right.m_digest;
    }

private:
    std::array<std::byte, 32> m_digest{};
};

/** @brief Validated S256 PKCE challenge. */
class PkceChallenge final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    PkceChallenge(const PkceChallenge& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    PkceChallenge(PkceChallenge&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    PkceChallenge& operator=(const PkceChallenge& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    PkceChallenge& operator=(PkceChallenge&& other);
    /** Release the resources held by this PKCE challenge. */
    ~PkceChallenge();

    /**
     * Validate the inputs and construct the PKCE challenge.
     * @param value Input for PKCE challenge.
     * @return @c PkceChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PkceChallenge> create(std::string value);
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
private:
    explicit PkceChallenge(std::string value);
    std::string m_value;
};

/** Transport used to return the authorization response to the client. */
enum class AuthorizationResponseMode {
    Query,
    Jwt,
};

/** Client request and redirect parameters carried through authorization. */
class AuthorizationRequest final {
public:
    /**
     * Validate the inputs and construct the authorization request.
     * @param clientId Identifier assigned to the registered client.
     * @param redirectUri Client callback URI for this exchange.
     * @param scopes Scope names participating in this operation.
     * @param codeChallenge Code challenge.
     * @param state State associated with the current exchange.
     * @param nonce Optional nonce.
     * @param maximumAuthenticationAge Optional maximum authentication age.
     * @param resource Resource addressed by this operation.
     * @param responseMode Response mode.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationRequest>
    create(client::ClientId clientId, std::string redirectUri,
           std::vector<client::Scope> scopes, PkceChallenge codeChallenge,
           std::optional<std::string> state, std::optional<std::string> nonce,
           std::optional<foundation::Duration> maximumAuthenticationAge = std::nullopt,
           std::optional<std::string> resource = std::nullopt,
           AuthorizationResponseMode responseMode = AuthorizationResponseMode::Query);

    /** @return A reference to the client ID. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& clientId() const noexcept;
    /** @return A non-owning view of the redirect URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view redirectUri() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<client::Scope>& scopes() const noexcept;
    /** @return A reference to the code challenge. Keep its owner alive while using it. */
    [[nodiscard]] const PkceChallenge& codeChallenge() const noexcept;
    /** @return A reference to the state. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& state() const noexcept;
    /** @return A reference to the nonce. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& nonce() const noexcept;
    /** @return A reference to the maximum authentication age. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Duration>& maximumAuthenticationAge() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& resource() const noexcept;
    /** @return Response mode associated with this authorization request. */
    [[nodiscard]] AuthorizationResponseMode responseMode() const noexcept;

private:
    AuthorizationRequest(client::ClientId clientId, std::string redirectUri,
                         std::vector<client::Scope> scopes,
                         PkceChallenge codeChallenge,
                         std::optional<std::string> state,
                         std::optional<std::string> nonce,
                         std::optional<foundation::Duration> maximumAuthenticationAge,
                         std::optional<std::string> resource,
                         AuthorizationResponseMode responseMode);

    struct StateData;
    std::shared_ptr<const StateData> m_data;
};

/** @brief Stored single-use authorization code state; the raw code is absent. */
class AuthorizationCode final {
public:
    /**
     * Validate the inputs and construct the authorization code.
     * @param digest Digest used to identify or compare the stored value.
     * @param clientId Identifier assigned to the registered client.
     * @param identity Canonical identity to which the operation applies.
     * @param redirectUri Client callback URI for this exchange.
     * @param scopes Scope names participating in this operation.
     * @param codeChallenge Code challenge.
     * @param nonce Optional nonce.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param authenticatedAt Authenticated at.
     * @param issuedAt Time at which the record was issued.
     * @param lifetime Duration of the validity interval.
     * @param resource Resource addressed by this operation.
     * @return @c AuthorizationCode on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationCode>
    create(CodeDigest digest, client::ClientId clientId,
           identity::core::IdentityId identity, std::string redirectUri,
           std::vector<client::Scope> scopes, PkceChallenge codeChallenge,
           std::optional<std::string> nonce,
           identity::provider::ProviderId provider,
           identity::provider::AssuranceLevel assurance,
           identity::provider::AuthenticationStrength strength,
           foundation::Instant authenticatedAt, foundation::Instant issuedAt,
           foundation::Duration lifetime,
           std::optional<std::string> resource = std::nullopt);

    /**
     * @param digest Digest used to identify or compare the stored value.
     * @param clientId Identifier assigned to the registered client.
     * @param identity Canonical identity to which the operation applies.
     * @param redirectUri Client callback URI for this exchange.
     * @param scopes Scope names participating in this operation.
     * @param codeChallenge Code challenge.
     * @param nonce Optional nonce.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param authenticatedAt Authenticated at.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param resource Resource addressed by this operation.
     * @return @c AuthorizationCode on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationCode>
    restore(CodeDigest digest, client::ClientId clientId,
            identity::core::IdentityId identity, std::string redirectUri,
            std::vector<client::Scope> scopes, PkceChallenge codeChallenge,
            std::optional<std::string> nonce,
            identity::provider::ProviderId provider,
            identity::provider::AssuranceLevel assurance,
            identity::provider::AuthenticationStrength strength,
            foundation::Instant authenticatedAt, foundation::Instant issuedAt,
            foundation::Instant expiresAt,
            std::optional<std::string> resource = std::nullopt);

    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const CodeDigest& digest() const noexcept;
    /** @return A reference to the client ID. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& clientId() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A non-owning view of the redirect URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view redirectUri() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<client::Scope>& scopes() const noexcept;
    /** @return A reference to the code challenge. Keep its owner alive while using it. */
    [[nodiscard]] const PkceChallenge& codeChallenge() const noexcept;
    /** @return A reference to the nonce. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& nonce() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& resource() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return Assurance associated with this authorization code. */
    [[nodiscard]] identity::provider::AssuranceLevel assurance() const noexcept;
    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::AuthenticationStrength& strength() const noexcept;
    /** @return Authenticated at associated with this authorization code. */
    [[nodiscard]] foundation::Instant authenticatedAt() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool expiredAt(foundation::Instant now) const noexcept;

private:
    AuthorizationCode(CodeDigest digest, client::ClientId clientId,
                      identity::core::IdentityId identity, std::string redirectUri,
                      std::vector<client::Scope> scopes, PkceChallenge codeChallenge,
                      std::optional<std::string> nonce,
                      identity::provider::ProviderId provider,
                      identity::provider::AssuranceLevel assurance,
                      identity::provider::AuthenticationStrength strength,
                      foundation::Instant authenticatedAt,
                      foundation::Instant issuedAt, foundation::Instant expiresAt,
                      std::optional<std::string> resource);

    struct StateData;
    std::shared_ptr<const StateData> m_data;
};

// Committed native authorization-code exchange result. Raw access and
// refresh credentials stay with the HTTP caller; persistence sees digests.

/** Selects the native authorization decision used by OAuth. */
enum class NativeAuthorizationDecision { ExistingConsent, Approve, Deny };

/** Outcome of evaluating a native authorization request. */
struct NativeAuthorizationResult final {
    /** Request for this native authorization result. */
    AuthorizationRequest request;
    /** Client name for this native authorization result. */
    std::string clientName;
    /** Consent required for this native authorization result. */
    bool consentRequired;
    /** Signed response for this native authorization result. */
    std::optional<foundation::SecretString> signedResponse;
};

/** Authorization parameters obtained from a signed request object. */
struct NativeJarAuthorization final {
    /** Request for this native jar authorization. */
    AuthorizationRequest request;
    /** JWT ID for this native jar authorization. */
    std::string jwtId;
    foundation::Instant issuedAt, ///< Issuance timestamp.
                        expiresAt; ///< End of the validity interval.
};

/** Decision supplied by the user for a pending device request. */
struct NativeDeviceApproval final {
    /** Client name for this native device approval. */
    std::string clientName;
    /** Resource for this native device approval. */
    std::optional<std::string> resource;
    /** Scopes for this native device approval. */
    std::vector<std::string> scopes;
};

/** Native device flow outcome, including pending and terminal states. */
enum class NativeDevicePollState { Pending, SlowDown, Denied, Expired, Issued };

/** Device grant state and any material issued by a successful poll. */
struct NativeDevicePollResult final {
    /** State for this native device poll result. */
    NativeDevicePollState state;
    /** Scopes for this native device poll result. */
    std::vector<std::string> scopes;
};

/** Result of a grant issued for a machine client. */
struct NativeMachineGrantResult final {
    /** Scopes for this native machine grant result. */
    std::vector<std::string> scopes;
    /** Expires in for this native machine grant result. */
    foundation::Duration expiresIn;
};

/** Outcome of redeeming a code through the native grant path. */
struct NativeCodeExchangeResult final {
    /** Scopes for this native code exchange result. */
    std::vector<std::string> scopes;
    /** ID token for this native code exchange result. */
    std::optional<foundation::SecretString> idToken;
};

/** Consent and subject context associated with an authorization decision. */
class AuthorizationGrant final {
public:
    /** Release the resources held by this authorization grant. */
    ~AuthorizationGrant();
    AuthorizationGrant(const AuthorizationGrant&) = delete;
    AuthorizationGrant& operator=(const AuthorizationGrant&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    AuthorizationGrant(AuthorizationGrant&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    AuthorizationGrant& operator=(AuthorizationGrant&& other) noexcept;

    /** @return A reference to the code. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& code() const noexcept;
    /** @return A non-owning view of the redirect URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view redirectUri() const noexcept;
    /** @return A reference to the state. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& state() const noexcept;
private:
    friend class AuthorizationService;
    AuthorizationGrant(foundation::SecretString code, std::string redirectUri,
                       std::optional<std::string> state);
    foundation::SecretString m_code;
    std::string m_redirectUri;
    std::optional<std::string> m_state;
};

}
