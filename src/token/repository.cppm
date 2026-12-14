/*!
 * @file        src/token/repository.cppm
 * @brief       Token persistence boundary.
 *
 * @details
 * Defines storage operations for delegated token records.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string>

export module openproof.token:repository;

import openproof.foundation;
import :model;

export namespace openproof::token {

/** @brief Atomic persistence port for access and rotating refresh tokens. */
class TokenRepository {
public:
    TokenRepository(const TokenRepository&) = delete;
    TokenRepository& operator=(const TokenRepository&) = delete;
    /** Release the resources held by this token repository. */
    virtual ~TokenRepository() = default;

    /**
     * @param access Access.
     * @param refresh Refresh.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status storeInitial(
        AccessTokenRecord access, RefreshTokenRecord refresh) = 0;
    /**
     * Store access only.
     * @param access Access.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status storeAccessOnly(
        AccessTokenRecord access) = 0;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @return @c AccessTokenRecord on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<AccessTokenRecord>
    findAccess(const TokenDigest& digest) = 0;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @return @c RefreshTokenRecord on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<RefreshTokenRecord>
    findRefresh(const TokenDigest& digest) = 0;
    /**
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @param replacementAccess Replacement access.
     * @param replacementRefresh Replacement refresh.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status rotateRefresh(
        const TokenDigest& presented, foundation::Instant now,
        AccessTokenRecord replacementAccess, RefreshTokenRecord replacementRefresh) = 0;
    /**
     * @param family Family.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status revokeFamily(
        const TokenFamilyId& family, foundation::Instant now) = 0;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status revokeToken(
        const TokenDigest& digest, foundation::Instant now) = 0;
protected:
    /** Construct the token repository in its initial state. */
    TokenRepository() = default;
};

/** Keeps token records in memory for the lifetime of this instance. */
class InMemoryTokenRepository final : public TokenRepository {
public:
    /** Construct the in memory token repository in its initial state. */
    InMemoryTokenRepository();
    /** Release the resources held by this in memory token repository. */
    ~InMemoryTokenRepository() override;
    InMemoryTokenRepository(const InMemoryTokenRepository&) = delete;
    InMemoryTokenRepository& operator=(const InMemoryTokenRepository&) = delete;
    InMemoryTokenRepository(InMemoryTokenRepository&&) = delete;
    InMemoryTokenRepository& operator=(InMemoryTokenRepository&&) = delete;

    /**
     * @param access Access.
     * @param refresh Refresh.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status storeInitial(
        AccessTokenRecord access, RefreshTokenRecord refresh) override;
    /**
     * Store access only.
     * @param access Access.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status storeAccessOnly(
        AccessTokenRecord access) override;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @return @c AccessTokenRecord on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AccessTokenRecord>
    findAccess(const TokenDigest& digest) override;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @return @c RefreshTokenRecord on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<RefreshTokenRecord>
    findRefresh(const TokenDigest& digest) override;
    /**
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @param replacementAccess Replacement access.
     * @param replacementRefresh Replacement refresh.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status rotateRefresh(
        const TokenDigest& presented, foundation::Instant now,
        AccessTokenRecord replacementAccess, RefreshTokenRecord replacementRefresh) override;
    /**
     * @param family Family.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revokeFamily(
        const TokenFamilyId& family, foundation::Instant now) override;
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revokeToken(
        const TokenDigest& digest, foundation::Instant now) override;
private:
    [[nodiscard]] static std::string key(const TokenDigest& digest);
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
