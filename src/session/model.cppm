/*!
 * @file        src/session/model.cppm
 * @brief       Revocable session model.
 *
 * @details
 * Represents session identity, bearer digests, strength and expiry state.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <compare>
#include <optional>
#include <string>
#include <string_view>

export module openproof.session:model;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

export namespace openproof::session {

/** Distinguishes session ID values from other strongly typed identifiers. */
struct SessionIdTag {};

/** Strongly typed identifier for session records. */
using SessionId = foundation::StrongId<SessionIdTag>;

/** @brief Server-keyed fingerprint of an opaque bearer token. */
class TokenDigest final {
public:
    /**
     * Construct the token digest from the supplied values.
     * @param bytes Bytes.
     */
    explicit TokenDigest(security::Sha256Digest bytes) noexcept;
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    TokenDigest(const TokenDigest& other) noexcept;
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    TokenDigest& operator=(const TokenDigest& other) noexcept;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    TokenDigest(TokenDigest&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    TokenDigest& operator=(TokenDigest&& other) noexcept;
    /** Release the resources held by this token digest. */
    ~TokenDigest() noexcept;

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const security::Sha256Digest& bytes() const noexcept;
    /**
     * Compare the two values for equality.
     * @param left First operand.
     * @param right Second operand.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const TokenDigest& left, const TokenDigest& right) noexcept;
    /**
     * Order the two values for sorted lookup.
     * @param left First operand.
     * @param right Second operand.
     * @return Relative ordering of the operands.
     */
    friend std::strong_ordering operator<=>(const TokenDigest& left, const TokenDigest& right) noexcept;

private:
    security::Sha256Digest m_bytes{};
};

/** Lifecycle state recorded for a session. */
enum class SessionState {
    Active,
    Revoked,
    Expired,
};

/**
 * Session state name.
 * @param state State associated with the current exchange.
 * @return A non-owning view of the session state name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view sessionStateName(SessionState state) noexcept;

/**
 * @brief One revocable login session bound to a canonical identity.
 *
 * The raw bearer token is never retained. Absolute and idle expiry are both
 * inclusive, so a token presented exactly at either deadline is rejected.
 */
class Session final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    Session(const Session& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    Session& operator=(const Session& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Session(Session&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Session& operator=(Session&& other) noexcept;
    /** Release the resources held by this session. */
    ~Session();

    /**
     * Validate the inputs and construct the session.
     * @param id Identifier of the session.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param authenticatedAt Authenticated at.
     * @param tokenDigest Token digest.
     * @param issuedAt Time at which the record was issued.
     * @param absoluteLifetime Absolute lifetime.
     * @param idleTimeout Idle timeout.
     * @param userAgent Optional user agent.
     * @param remoteAddress Optional remote address.
     * @return @c Session on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Session>
    create(SessionId id, identity::core::IdentityId identity,
           identity::provider::ProviderId provider,
           identity::provider::AssuranceLevel assurance,
           identity::provider::AuthenticationStrength strength,
           foundation::Instant authenticatedAt, TokenDigest tokenDigest,
           foundation::Instant issuedAt, foundation::Duration absoluteLifetime,
           foundation::Duration idleTimeout,
           std::optional<std::string> userAgent = std::nullopt,
           std::optional<std::string> remoteAddress = std::nullopt);

    /**
     * @param id Identifier of the session.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param state State associated with the current exchange.
     * @param authenticatedAt Authenticated at.
     * @param tokenDigest Token digest.
     * @param issuedAt Time at which the record was issued.
     * @param lastSeenAt Last seen at.
     * @param absoluteExpiresAt Absolute expires at.
     * @param idleTimeout Idle timeout.
     * @param revokedAt Optional revoked at.
     * @param userAgent Optional user agent.
     * @param remoteAddress Optional remote address.
     * @return @c Session on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Session>
    restore(SessionId id, identity::core::IdentityId identity,
            identity::provider::ProviderId provider,
            identity::provider::AssuranceLevel assurance,
            identity::provider::AuthenticationStrength strength,
            SessionState state, foundation::Instant authenticatedAt,
            TokenDigest tokenDigest, foundation::Instant issuedAt,
            foundation::Instant lastSeenAt,
            foundation::Instant absoluteExpiresAt,
            foundation::Duration idleTimeout,
            std::optional<foundation::Instant> revokedAt,
            std::optional<std::string> userAgent = std::nullopt,
            std::optional<std::string> remoteAddress = std::nullopt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const SessionId& id() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return Assurance associated with this session. */
    [[nodiscard]] identity::provider::AssuranceLevel assurance() const noexcept;
    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::AuthenticationStrength& strength() const noexcept;
    /** @return State associated with this session. */
    [[nodiscard]] SessionState state() const noexcept;
    /** @return Authenticated at associated with this session. */
    [[nodiscard]] foundation::Instant authenticatedAt() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Most recent recorded activity time. */
    [[nodiscard]] foundation::Instant lastSeenAt() const noexcept;
    /** @return Absolute expires at associated with this session. */
    [[nodiscard]] foundation::Instant absoluteExpiresAt() const noexcept;
    /** @return Idle expires at associated with this session. */
    [[nodiscard]] foundation::Instant idleExpiresAt() const noexcept;
    /** @return Idle timeout associated with this session. */
    [[nodiscard]] foundation::Duration idleTimeout() const noexcept;
    /** @return A reference to the token digest. Keep its owner alive while using it. */
    [[nodiscard]] const TokenDigest& tokenDigest() const noexcept;
    /** @return A reference to the revoked at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& revokedAt() const noexcept;
    /** @return A reference to the user agent. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& userAgent() const noexcept;
    /** @return A reference to the remote address. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& remoteAddress() const noexcept;

    /**
     * Is expired at.
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool isExpiredAt(foundation::Instant now) const noexcept;
    /**
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status use(const TokenDigest& presented, foundation::Instant now);
    /**
     * @param expected Reference value for the comparison.
     * @param replacement New value to store in place of the old one.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status rotateToken(const TokenDigest& expected, TokenDigest replacement, foundation::Instant now);
    /**
     * Revoke session data.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(foundation::Instant now);
    /** Move the session into the expired state. */
    void markExpired() noexcept;

private:
    Session(SessionId id, identity::core::IdentityId identity,
            identity::provider::ProviderId provider,
            identity::provider::AssuranceLevel assurance,
            identity::provider::AuthenticationStrength strength,
            foundation::Instant authenticatedAt, TokenDigest tokenDigest,
            foundation::Instant issuedAt, foundation::Instant absoluteExpiresAt,
            foundation::Duration idleTimeout,
            std::optional<std::string> userAgent,
            std::optional<std::string> remoteAddress);

    SessionId m_id;
    identity::core::IdentityId m_identity;
    identity::provider::ProviderId m_provider;
    identity::provider::AssuranceLevel m_assurance{identity::provider::AssuranceLevel::Ial0};
    identity::provider::AuthenticationStrength m_strength;
    SessionState m_state{SessionState::Active};
    foundation::Instant m_authenticatedAt{};
    TokenDigest m_tokenDigest{security::Sha256Digest{}};
    foundation::Instant m_issuedAt{};
    foundation::Instant m_lastSeenAt{};
    foundation::Instant m_absoluteExpiresAt{};
    foundation::Duration m_idleTimeout{};
    std::optional<foundation::Instant> m_revokedAt;
    std::optional<std::string> m_userAgent;
    std::optional<std::string> m_remoteAddress;
};

}
