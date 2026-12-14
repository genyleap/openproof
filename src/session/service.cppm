/*!
 * @file        src/session/service.cppm
 * @brief       Session lifecycle service.
 *
 * @details
 * Coordinates issuance, authentication, rotation and revocation.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.session:service;

import openproof.authentication;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

import :model;
import :repository;

export namespace openproof::session {

/** Key used to derive session token verifiers. */
class SessionKey final {
public:
    /**
     * Validate the inputs and construct the session key.
     * @param secret Sensitive input. Do not log its contents.
     * @return @c SessionKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<SessionKey>
    create(foundation::SecretString secret);

    SessionKey(const SessionKey&) = delete;
    SessionKey& operator=(const SessionKey&) = delete;
    /** Transfer state from the source object. */
    SessionKey(SessionKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    SessionKey& operator=(SessionKey&&) noexcept = default;

private:
    friend class SessionService;
    explicit SessionKey(foundation::SecretString secret);
    foundation::SecretString m_secret;
};

/** Absolute lifetime and inactivity limits for sessions. */
class SessionPolicy final {
public:
    /**
     * Validate the inputs and construct the session policy.
     * @param absoluteLifetime Absolute lifetime.
     * @param idleTimeout Idle timeout.
     * @return @c SessionPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<SessionPolicy>
    create(foundation::Duration absoluteLifetime, foundation::Duration idleTimeout);

    /** @return Absolute lifetime associated with this session policy. */
    [[nodiscard]] foundation::Duration absoluteLifetime() const noexcept;
    /** @return Idle timeout associated with this session policy. */
    [[nodiscard]] foundation::Duration idleTimeout() const noexcept;

private:
    SessionPolicy(foundation::Duration absoluteLifetime, foundation::Duration idleTimeout) noexcept;
    foundation::Duration m_absoluteLifetime{};
    foundation::Duration m_idleTimeout{};
};

/** Session and presentation material returned to the caller at issuance. */
class SessionGrant final {
public:
    SessionGrant(const SessionGrant&) = delete;
    SessionGrant& operator=(const SessionGrant&) = delete;
    /** Transfer state from the source object. */
    SessionGrant(SessionGrant&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    SessionGrant& operator=(SessionGrant&&) noexcept = default;

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const SessionId& id() const noexcept;
    /** @return A reference to the token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& token() const noexcept;

private:
    friend class SessionService;
    SessionGrant(SessionId id, foundation::SecretString token);
    SessionId m_id;
    foundation::SecretString m_token;
};

/** @brief Session accepted by the repository after expiry and revocation checks. */
class AuthenticatedSession final {
public:
    /**
     * From delegated access.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param authenticatedAt Authenticated at.
     * @param now Reference time used for this decision.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c AuthenticatedSession on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthenticatedSession>
    fromDelegatedAccess(identity::core::IdentityId identity,
                        identity::provider::ProviderId provider,
                        identity::provider::AssuranceLevel assurance,
                        identity::provider::AuthenticationStrength strength,
                        foundation::Instant authenticatedAt,
                        foundation::Instant now,
                        foundation::Instant expiresAt);

    /** @return A reference to the session. Keep its owner alive while using it. */
    [[nodiscard]] const Session& session() const noexcept;

private:
    friend class SessionService;
    friend class SessionVerificationSource;
    explicit AuthenticatedSession(Session session);
    Session m_session;
};

/** Trusted server-side adapter seam for native session repositories.
 * A derived implementation MUST validate the bearer against authoritative
 * storage before calling acceptVerifiedSession. Never expose this helper to
 * HTTP callers or use it to construct a session from request claims.
 */
class SessionVerificationSource {
protected:
    /** Construct the session verification source in its initial state. */
    SessionVerificationSource() = default;
    /**
     * Accept verified session.
     * @param verified Verified.
     * @param now Reference time used for this decision.
     * @return @c AuthenticatedSession on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthenticatedSession>
    acceptVerifiedSession(Session verified, foundation::Instant now);
};

/** @brief Sender-constraining mechanism carried by delegated OAuth access. */
enum class DelegatedSenderConstraintKind { Dpop, Mtls };

/** @brief Trusted proof-of-possession binding attached to a delegated token family. */
class DelegatedSenderConstraint final {
public:
    /**
     * Construct the delegated sender constraint from the supplied values.
     * @param kind Variant selecting the operation's interpretation.
     * @param value Input for delegated sender constraint.
     */
    DelegatedSenderConstraint(DelegatedSenderConstraintKind kind, std::string value);
    /** @return Kind associated with this delegated sender constraint. */
    [[nodiscard]] DelegatedSenderConstraintKind kind() const noexcept;
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
private:
    DelegatedSenderConstraintKind m_kind{DelegatedSenderConstraintKind::Dpop};
    std::string m_value;
};

/** @brief Trusted delegated OAuth access accepted by the gateway. */
class DelegatedAccess final {
public:
    /**
     * Construct the delegated access from the supplied values.
     * @param authenticated Authenticated.
     * @param clientId Identifier assigned to the registered client.
     * @param scopes Scope names participating in this operation.
     * @param audiences Audiences.
     * @param senderConstraint Optional sender constraint.
     */
    DelegatedAccess(AuthenticatedSession authenticated, std::string clientId,
                    std::vector<std::string> scopes,
                    std::vector<std::string> audiences = {},
                    std::optional<DelegatedSenderConstraint> senderConstraint = std::nullopt);

    /** @return A reference to the authenticated. Keep its owner alive while using it. */
    [[nodiscard]] const AuthenticatedSession& authenticated() const noexcept;
    /** @return A non-owning view of the client ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view clientId() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return A reference to the audiences. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& audiences() const noexcept;
    /** @return A reference to the sender constraint. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<DelegatedSenderConstraint>& senderConstraint() const noexcept;
    /**
     * @param scope Scope requested by the caller. Borrows the underlying storage.
     * @return True when the requested operation is permitted.
     */
    [[nodiscard]] bool permits(std::string_view scope) const noexcept;
    /**
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return True when the requested audience is allowed.
     */
    [[nodiscard]] bool permitsAudience(std::string_view audience) const noexcept;

private:
    AuthenticatedSession m_authenticated;
    std::string m_clientId;
    std::vector<std::string> m_scopes;
    std::vector<std::string> m_audiences;
    std::optional<DelegatedSenderConstraint> m_senderConstraint;
};

/** @brief Port implemented by token services that authenticate delegated bearer access. */
class DelegatedAccessAuthenticator {
public:
    DelegatedAccessAuthenticator(const DelegatedAccessAuthenticator&) = delete;
    DelegatedAccessAuthenticator& operator=(const DelegatedAccessAuthenticator&) = delete;
    /** Release the resources held by this delegated access authenticator. */
    virtual ~DelegatedAccessAuthenticator() = default;

    /**
     * @param token Token presented for this operation.
     * @return @c DelegatedAccess on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<DelegatedAccess>
    authenticateDelegated(const foundation::SecretString& token) = 0;

protected:
    /** Construct the delegated access authenticator in its initial state. */
    DelegatedAccessAuthenticator() = default;
};

/** Coordinates session issuance, lookup and termination with the configured store. */
class SessionService final {
public:
    /**
     * Initialize the session service with the supplied dependencies.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param policy Rules governing this operation.
     */
    SessionService(SessionRepository& sessions, const foundation::ClockSource& clock, SessionKey key, SessionPolicy policy);
    SessionService(const SessionService&) = delete;
    SessionService& operator=(const SessionService&) = delete;
    SessionService(SessionService&&) = delete;
    SessionService& operator=(SessionService&&) = delete;

    /**
     * Issue session data.
     * @param authentication Authentication.
     * @return @c SessionGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<SessionGrant>
    issue(const authentication::VerifiedAuthentication& authentication);
    /**
     * Issue session data.
     * @param authentication Authentication.
     * @param client Client context associated with the request.
     * @return @c SessionGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<SessionGrant>
    issue(const authentication::VerifiedAuthentication& authentication,
          const identity::provider::ClientContext& client);
    /**
     * @brief Starts a newly verified login and retires the session whose cookie
     * was presented by this browser (if the cookie is still valid).
     *
     * A bad credential never gets here. An invalid/stale previous cookie is
     * ignored; a valid previous session is revoked only after the new one is
     * persisted. Different browser sessions are not affected.
     * @param authentication Authentication.
     * @param client Client context associated with the request.
     * @param previousToken Previous token.
     * @return @c SessionGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<SessionGrant>
    issueReplacing(const authentication::VerifiedAuthentication& authentication,
                   const identity::provider::ClientContext& client,
                   const foundation::SecretString* previousToken);
    /**
     * @param token Token presented for this operation.
     * @return @c AuthenticatedSession on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AuthenticatedSession>
    authenticate(const foundation::SecretString& token);
    /**
     * @brief Accepts either an OpenProof session or delegated OAuth access.
     *
     * Native account APIs use this overload so a bearer is accepted only when
     * its token family carries the explicitly required scope. Session cookies
     * remain first-party and are not scope-limited.
     * @param token Token presented for this operation.
     * @param delegated Delegated.
     * @param requiredScope Scope required for access to the route. Borrows the underlying storage.
     * @return @c AuthenticatedSession on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AuthenticatedSession>
    authenticate(const foundation::SecretString& token,
                 DelegatedAccessAuthenticator* delegated,
                 std::string_view requiredScope);
    /**
     * @param token Token presented for this operation.
     * @return @c SessionGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<SessionGrant>
    rotate(const foundation::SecretString& token);
    /**
     * Revoke session data.
     * @param id Identifier of the session.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(const SessionId& id);
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return The value on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::size_t>
    revokeAll(const identity::core::IdentityId& identity);
    /**
     * List session data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Session>>
    list(const identity::core::IdentityId& identity) const;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param id Identifier of the session.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    revokeOwned(const identity::core::IdentityId& identity, const SessionId& id);

private:
    [[nodiscard]] foundation::Result<TokenDigest>
    digest(const foundation::SecretString& token) const;

    SessionRepository& m_sessions;
    const foundation::ClockSource& m_clock;
    SessionKey m_key;
    SessionPolicy m_policy;
};

}
