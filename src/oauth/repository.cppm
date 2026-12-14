/*!
 * @file        src/oauth/repository.cppm
 * @brief       OAuth grant persistence boundary.
 *
 * @details
 * Defines authorization-code and related grant storage contracts.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string_view>

export module openproof.oauth:repository;

import openproof.foundation;
import :model;

export namespace openproof::oauth {

/** Persistence boundary for issuing and redeeming authorization codes. */
class AuthorizationCodeStore {
public:
    AuthorizationCodeStore(const AuthorizationCodeStore&) = delete;
    AuthorizationCodeStore& operator=(const AuthorizationCodeStore&) = delete;
    /** Release the resources held by this authorization code store. */
    virtual ~AuthorizationCodeStore() = default;

    /**
     * Add authorization code data.
     * @param code Code.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(AuthorizationCode code) = 0;
    /**
     * @brief Atomically validates the grant binding, then consumes and returns the code.
     *
     * A client/redirect/PKCE mismatch does not consume an otherwise valid code. Expired
     * codes are removed. Unknown, expired, mismatched and replayed codes remain
     * indistinguishable to callers.
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @param expectedClientId Expected client ID. Borrows the underlying storage.
     * @param expectedRedirectUri Expected redirect URI. Borrows the underlying storage.
     * @param expectedCodeChallenge Expected code challenge. Borrows the underlying storage.
     * @return @c AuthorizationCode on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<AuthorizationCode>
    consumeBound(const CodeDigest& digest, foundation::Instant now,
                 std::string_view expectedClientId,
                 std::string_view expectedRedirectUri,
                 std::string_view expectedCodeChallenge) = 0;

protected:
    /** Construct the authorization code store in its initial state. */
    AuthorizationCodeStore() = default;
};

/** Process-local storage for authorization codes and their redemption state. */
class InMemoryAuthorizationCodeStore final : public AuthorizationCodeStore {
public:
    /** Construct the in memory authorization code store in its initial state. */
    InMemoryAuthorizationCodeStore();
    /** Release the resources held by this in memory authorization code store. */
    ~InMemoryAuthorizationCodeStore() override;
    InMemoryAuthorizationCodeStore(const InMemoryAuthorizationCodeStore&) = delete;
    InMemoryAuthorizationCodeStore& operator=(const InMemoryAuthorizationCodeStore&) = delete;
    InMemoryAuthorizationCodeStore(InMemoryAuthorizationCodeStore&&) = delete;
    InMemoryAuthorizationCodeStore& operator=(InMemoryAuthorizationCodeStore&&) = delete;

    /**
     * Add in memory authorization code data.
     * @param code Code.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(AuthorizationCode code) override;
    [[nodiscard]] foundation::Result<AuthorizationCode>
    consumeBound(const CodeDigest& digest, foundation::Instant now,
                 std::string_view expectedClientId,
                 std::string_view expectedRedirectUri,
                 std::string_view expectedCodeChallenge) override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
