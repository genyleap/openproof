/*!
 * @file        src/storage/postgres/coroutine_verification_challenge_store.hpp
 * @brief       Native verification challenge store.
 *
 * @details
 * Adapts contact verification state persistence to asynchronous PostgreSQL.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>

import openproof.account;
import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

namespace openproof::storage::postgres {

/** Tenant-bound native challenge persistence and pending signup provisioning.
 * No plaintext password or raw verification secret is supplied to SQL.
 */
class CoroutineVerificationChallengeStore final {
public:
    /**
     * Construct the coroutine verification challenge store from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param tenant Tenant.
     * @param capacity Capacity.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutineVerificationChallengeStore(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        identity::core::OrganizationId tenant, std::size_t capacity,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    /** Release the resources held by this coroutine verification challenge store. */
    ~CoroutineVerificationChallengeStore();
    CoroutineVerificationChallengeStore(const CoroutineVerificationChallengeStore&) = delete;
    CoroutineVerificationChallengeStore& operator=(const CoroutineVerificationChallengeStore&) = delete;

    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param challenge Challenge.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceAsync(account::VerificationChallenge challenge);

    /** Reserve the normalized external subject and persist its challenge in
     * one transaction. Provider must come from trusted configuration.
     * @param challenge Challenge.
     * @param provider Identity provider involved in this exchange.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    reserveAndReplaceAsync(account::VerificationChallenge challenge,
                           identity::provider::ProviderId provider);

    // Public email requests never provision a subject. Lookup and write
    // independently revalidate eligibility; the latter runs under the owner lock.
    /**
     * Find public email owner asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param purpose Purpose.
     * @param destination Destination.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<identity::core::IdentityId>>>
    findPublicEmailOwnerAsync(identity::provider::ProviderId provider,
        account::VerificationPurpose purpose,std::string destination,foundation::Instant now);

    /**
     * Replace public email asynchronously. Keep the receiver alive through completion.
     * @param challenge Challenge.
     * @param provider Identity provider involved in this exchange.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replacePublicEmailAsync(account::VerificationChallenge challenge,
        identity::provider::ProviderId provider);

    // Reap only untouched identities created by native signup, never an
    // existing canonical identity or an identity with other associations.
    /**
     * Reap expired signups asynchronously. Keep the receiver alive through completion.
     * @param now Reference time used for this decision.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    reapExpiredSignupsAsync(foundation::Instant now);

    /** Provisional registration retained until verification completes. */
    struct PendingSignup final {
        /** Dispatch for this pending signup. */
        account::VerificationDispatch dispatch;
        /** Created identity for this pending signup. */
        bool createdIdentity;
    };
    // The caller completes its bounded KDF before entering this method.
    // The verification key must outlive the awaited operation.
    /**
     * Provision signup asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param email Email.
     * @param passwordHash Password hash.
     * @param displayName Human-readable name for presentation.
     * @param key Key selected by the caller for this operation. Keep this reference valid through completion.
     * @param now Reference time used for this decision.
     * @param lifetime Duration of the validity interval.
     * @return An awaitable yielding @c PendingSignup or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<PendingSignup>>
    provisionSignupAsync(identity::provider::ProviderId provider,std::string email,
        credentials::PasswordHash passwordHash,std::optional<std::string> displayName,
        const account::VerificationKey& key,foundation::Instant now,foundation::Duration lifetime);

    // Consume only a signup proof; promote the pending identity and local
    // link in the same transaction. Does not issue an authentication grant.
    /** Activated signup type used by the coroutine verification challenge store interface. */
    using ActivatedSignup=std::pair<identity::core::ExternalIdentityRef,identity::core::IdentityId>;
    /**
     * Activate signup asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param id Identifier of the coroutine verification challenge.
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @param maximumAttempts Maximum attempts.
     * @return An awaitable yielding @c ActivatedSignup or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<ActivatedSignup>>
    activateSignupAsync(identity::provider::ProviderId provider,account::VerificationId id,
        account::VerificationDigest presented,foundation::Instant now,std::uint32_t maximumAttempts);

    // The new hash must be computed on the bounded KDF worker before
    // entering storage. Proof, password and existing session revocation
    // commit together. No authentication grant is issued.
    /**
     * Reset password asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param id Identifier of the coroutine verification challenge.
     * @param presented Caller-supplied value to check.
     * @param replacement New value to store in place of the old one.
     * @param now Reference time used for this decision.
     * @param maximumAttempts Maximum attempts.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    resetPasswordAsync(identity::provider::ProviderId provider,account::VerificationId id,
        account::VerificationDigest presented,credentials::PasswordHash replacement,
        foundation::Instant now,std::uint32_t maximumAttempts);

    // Owner comes from the authenticated account, never the request body.
    /**
     * Verify phone asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param owner Principal that owns the target record.
     * @param id Identifier of the coroutine verification challenge.
     * @param presented Caller-supplied value to check.
     * @param now Reference time used for this decision.
     * @param maximumAttempts Maximum attempts.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    verifyPhoneAsync(identity::provider::ProviderId provider,identity::core::IdentityId owner,
        account::VerificationId id,account::VerificationDigest presented,
        foundation::Instant now,std::uint32_t maximumAttempts);

    /**
     * Change email asynchronously. Keep the receiver alive through completion.
     * @param provider Identity provider involved in this exchange.
     * @param owner Principal that owns the target record.
     * @param id Identifier of the coroutine verification challenge.
     * @param presented Caller-supplied value to check.
     * @param enrollment Optional enrollment.
     * @param now Reference time used for this decision.
     * @param maximumAttempts Maximum attempts.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    changeEmailAsync(identity::provider::ProviderId provider,identity::core::IdentityId owner,
        account::VerificationId id,account::VerificationDigest presented,
        std::optional<credentials::PasswordHash> enrollment,
        foundation::Instant now,std::uint32_t maximumAttempts);

    /** Compensation only for the exact issued ID, owner and purpose.
     * Idempotent if consumed or superseded; never deletes a newer challenge.
     * Allowed even after the identity becomes inactive in the same tenant.
     * @param id Identifier of the coroutine verification challenge.
     * @param owner Principal that owns the target record.
     * @param purpose Purpose.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    discardAsync(account::VerificationId id, identity::core::IdentityId owner,
                 account::VerificationPurpose purpose);
private:
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceImpl(account::VerificationChallenge challenge,
                std::optional<identity::provider::ProviderId> provider,bool publicEmail=false);
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
