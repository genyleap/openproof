/*!
 * @file        src/account/repository.cppm
 * @brief       Account persistence boundary.
 *
 * @details
 * Defines storage operations for account verification and lifecycle state.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>

export module openproof.account:repository;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import :model;

export namespace openproof::account {

/** @brief Persistence contract for verification challenges and unverified alias reservations. */
class AccountRepository {
public:
    AccountRepository(const AccountRepository&) = delete;
    AccountRepository& operator=(const AccountRepository&) = delete;
    /** Release the resources held by this account repository. */
    virtual ~AccountRepository() = default;

    /** Replaces any active challenge for the same identity/purpose.
     * @param challenge Challenge.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status replace(VerificationChallenge challenge) = 0;

    /**
     * Atomically consumes a matching challenge. Mismatches increment the attempt
     * counter; expiry or max-attempt exhaustion makes the challenge unusable.
     * @param id Identifier of the account.
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @param maximumAttempts Maximum attempts.
     * @param expectedIdentity Expected identity.
     * @return @c VerificationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<VerificationChallenge> consume(
        const VerificationId& id, const VerificationDigest& presented,
        foundation::Instant now, std::uint32_t maximumAttempts,
        const identity::core::IdentityId* expectedIdentity = nullptr) = 0;

    /** Atomic purpose-bound consumption. Unsupported external adapters
     * fail closed; the compatibility consume API never substitutes for
     * a purpose check performed under the repository lock.
     * @return @c VerificationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<VerificationChallenge> consumeForPurpose(
        const VerificationId&, const VerificationDigest&,
        foundation::Instant, std::uint32_t, VerificationPurpose,
        const identity::core::IdentityId* = nullptr)
    {
        return foundation::fail(foundation::ErrorCode::NotImplemented);
    }

    /** Reserves an unverified provider subject so two pending accounts cannot claim it.
     * @param external External identity reference scoped to its provider.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status reserveSubject(
        const identity::core::ExternalIdentityRef& external,
        const identity::core::IdentityId& identity,
        foundation::Instant now, foundation::Instant expiresAt) = 0;

    /**
     * @param external External identity reference scoped to its provider.
     * @param now Reference time used for this decision.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<identity::core::IdentityId>>
    reservedOwner(const identity::core::ExternalIdentityRef& external,
                  foundation::Instant now) const = 0;

    /**
     * @param external External identity reference scoped to its provider.
     * @param expectedOwner Expected owner.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status releaseSubject(
        const identity::core::ExternalIdentityRef& external,
        const identity::core::IdentityId& expectedOwner) = 0;

    /** Generation-aware reservation access for a consumed verification proof.
     * Untagged adapters retain their legacy behavior.
     * @param external External identity reference scoped to its provider.
     * @param now Reference time used for this decision.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<identity::core::IdentityId>>
    reservedOwnerForChallenge(const identity::core::ExternalIdentityRef& external,
                              foundation::Instant now, const VerificationId&) const
    {
        return reservedOwner(external, now);
    }
    /**
     * Release subject for challenge.
     * @param external External identity reference scoped to its provider.
     * @param expectedOwner Expected owner.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status releaseSubjectForChallenge(
        const identity::core::ExternalIdentityRef& external,
        const identity::core::IdentityId& expectedOwner, const VerificationId&)
    {
        return releaseSubject(external, expectedOwner);
    }

protected:
    /** Construct the account repository in its initial state. */
    AccountRepository() = default;
};

/** Keeps account records in memory for the lifetime of this instance. */
class InMemoryAccountRepository final : public AccountRepository {
public:
    /** Construct the in memory account repository in its initial state. */
    InMemoryAccountRepository();
    /** Release the resources held by this in memory account repository. */
    ~InMemoryAccountRepository() override;

    [[nodiscard]] foundation::Status replace(VerificationChallenge challenge) override;
    [[nodiscard]] foundation::Result<VerificationChallenge> consume(
        const VerificationId& id, const VerificationDigest& presented,
        foundation::Instant now, std::uint32_t maximumAttempts,
        const identity::core::IdentityId* expectedIdentity = nullptr) override;
    [[nodiscard]] foundation::Result<VerificationChallenge> consumeForPurpose(
        const VerificationId& id, const VerificationDigest& presented,
        foundation::Instant now, std::uint32_t maximumAttempts,
        VerificationPurpose expectedPurpose,
        const identity::core::IdentityId* expectedIdentity = nullptr) override;
    [[nodiscard]] foundation::Status reserveSubject(
        const identity::core::ExternalIdentityRef& external,
        const identity::core::IdentityId& identity,
        foundation::Instant now, foundation::Instant expiresAt) override;
    /**
     * @param external External identity reference scoped to its provider.
     * @param now Reference time used for this decision.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<identity::core::IdentityId>>
    reservedOwner(const identity::core::ExternalIdentityRef& external,
                  foundation::Instant now) const override;
    /**
     * @param external External identity reference scoped to its provider.
     * @param expectedOwner Expected owner.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status releaseSubject(
        const identity::core::ExternalIdentityRef& external,
        const identity::core::IdentityId& expectedOwner) override;

private:
    [[nodiscard]] foundation::Result<VerificationChallenge> consumeImpl(
        const VerificationId& id, const VerificationDigest& presented,
        foundation::Instant now, std::uint32_t maximumAttempts,
        const identity::core::IdentityId* expectedIdentity,
        std::optional<VerificationPurpose> expectedPurpose);
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
