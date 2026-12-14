/*!
 * @file        src/identity/provider/transaction.cppm
 * @brief       Authentication transaction model.
 *
 * @details
 * Represents bound challenge state and proof transaction lifecycle.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

export module openproof.identity.provider:transaction;

import openproof.foundation;
import openproof.security;

import :assurance;
import :authenticator;
import :outcome;

export namespace openproof::identity::provider {

/** @brief Tag for the identifier of an authentication transaction. */
struct TransactionIdTag {};

/**
 * @brief Identifies one authentication transaction. Server-issued and single-use.
 */
using TransactionId = foundation::StrongId<TransactionIdTag>;

/**
 * @brief Ties a transaction to the agent that started it.
 *
 * A digest rather than the raw value, so the store never holds the binding
 * secret itself. Typically derived from the caller's pre-authentication session
 * cookie: whatever the deployment chooses, it must be something an attacker
 * cannot supply on the victim's behalf.
 */
using BindingDigest = security::Sha256Digest;

/**
 * @brief Lifecycle of an authentication transaction.
 *
 * The states are deliberately few and the transitions one-way. A transaction
 * leaves @c Pending exactly once and never returns to it, which is what makes
 * replay detectable rather than merely unlikely.
 */
enum class TransactionState {
    Pending,  ///< Issued, awaiting the subject's response.
    Consumed, ///< Successfully completed. Terminal; a second attempt is a replay.
    Failed,   ///< Verification failed. Terminal.
    Expired,  ///< Deadline passed before completion. Terminal.
};

/** @brief Returns the stable wire name of @p state, for example "consumed".
 * @param state State associated with the current exchange.
 * @return A non-owning view of the transaction state name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view transactionStateName(TransactionState state) noexcept;

/**
 * @brief A provider-neutral, server-side authentication transaction.
 *
 * Every protocol this platform must support has the same dangerous shape: the
 * server issues something, the subject goes away, and something comes back
 * claiming to answer it. OIDC calls the pieces `state` and `nonce`, WebAuthn
 * calls it a challenge, a wallet flow calls it a SIWE nonce, a magic link calls
 * it a token, USSD calls it a session. They share the same four failure modes,
 * so those are closed here once rather than in each provider:
 *
 *  - **Replay.** A completed transaction is terminal. Presenting it again fails
 *    because the state has already left @c Pending.
     *  - **Nonce reuse or substitution.** Only a digest of the issued nonce is
     *    retained. The presented nonce is digested and compared in constant time;
     *    a mismatch fails the transaction outright rather than being ignored.
 *  - **Expired acceptance.** Expiry is evaluated against an injected clock at
 *    the moment of consumption, not at issue time.
 *  - **Cross-session substitution.** The transaction is bound to the agent that
 *    started it. An attacker who steals a valid callback cannot redeem it in
 *    their own session, which is the classic OAuth login-CSRF.
 *
 * A failed attempt is terminal on purpose. Allowing a transaction to stay
 * @c Pending after a bad nonce would turn it into an oracle an attacker could
 * probe repeatedly.
 *
 * @note Not thread-safe by itself. Concurrency is the store's responsibility,
 *       because single-use enforcement is only meaningful if the check and the
 *       state change are atomic together -- see
 *       @ref AuthenticationTransactionStore.
 */
class AuthenticationTransaction final {
public:
    /**
     * @brief Validates and creates a pending transaction.
     *
     * @param id           Server-issued, unpredictable identifier.
     * @param provider     The provider that will complete this transaction.
     * @param model        The provider's interaction shape, recorded for audit.
     * @param nonce        Server-issued single-use value. Must be unpredictable;
     *                     generate it with openproof::security::randomTokenBase64Url.
     * @param binding      Digest tying the transaction to the initiating agent.
     * @param correlation  Correlates this transaction with the request that began it.
     * @param createdAt    Issue time, from the injected clock.
     * @param lifetime     How long the transaction may be redeemed. Must be positive.
     *
     * @return ErrorCode::InvalidArgument when the identifier, provider or nonce
     *         is empty, or the lifetime is not positive. An empty nonce would
     *         make every comparison below trivially satisfiable.
     */
    [[nodiscard]] static foundation::Result<AuthenticationTransaction>
    create(TransactionId id, ProviderId provider, InteractionModel model,
           foundation::SecretString nonce, BindingDigest binding,
           foundation::CorrelationId correlation,
           foundation::Instant createdAt, foundation::Duration lifetime);

    /** Validates and reconstructs a persisted transaction snapshot.
     * @param id Identifier of the authentication transaction.
     * @param provider Identity provider involved in this exchange.
     * @param model Model.
     * @param nonceDigest Nonce digest.
     * @param binding Context to which the proof or request is bound.
     * @param correlation Identifier linking events for the same request.
     * @param state State associated with the current exchange.
     * @param createdAt Original creation time.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param metadata Metadata.
     * @return @c AuthenticationTransaction on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthenticationTransaction>
    restore(TransactionId id, ProviderId provider, InteractionModel model,
            security::Sha256Digest nonceDigest, BindingDigest binding,
            foundation::CorrelationId correlation, TransactionState state,
            foundation::Instant createdAt, foundation::Instant expiresAt,
            AttributeMap metadata);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const TransactionId& id() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const ProviderId& provider() const noexcept;
    /** @return Interaction pattern expected by this provider. */
    [[nodiscard]] InteractionModel interactionModel() const noexcept;
    /** @return A reference to the correlation. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::CorrelationId& correlation() const noexcept;
    /** @return State associated with this authentication transaction. */
    [[nodiscard]] TransactionState state() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /** @return A reference to the nonce digest. Keep its owner alive while using it. */
    [[nodiscard]] const security::Sha256Digest& nonceDigest() const noexcept;
    /** @return A reference to the binding. Keep its owner alive while using it. */
    [[nodiscard]] const BindingDigest& binding() const noexcept;

    /** @brief Returns whether the deadline has passed at @p now. Inclusive.
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool isExpiredAt(foundation::Instant now) const noexcept;

    /** @brief Returns whether the transaction is still redeemable at @p now.
     * @param now Reference time used for this decision.
     * @return True when the request is pending at the supplied time.
     */
    [[nodiscard]] bool isPendingAt(foundation::Instant now) const noexcept;

    /**
     * @brief Provider-specific data carried alongside the transaction.
     *
     * Redirect URIs, PKCE challenges, RP identifiers, chain identifiers. Never
     * credential material: the store persists this verbatim.
     * @return A reference to the metadata. Keep its owner alive while using it.
     */
    [[nodiscard]] const AttributeMap& metadata() const noexcept;
    /**
     * @param key Key selected by the caller for this operation.
     * @param value Input for set metadata.
     */
    void setMetadata(std::string key, std::string value);

    /**
     * @brief Validates a presented answer and consumes the transaction.
     *
     * On success the transaction becomes @c Consumed. On any failure it becomes
     * @c Failed. Either way it is terminal, so this function can succeed at most
     * once for the lifetime of the object.
     *
     * @return ErrorCode::FailedPrecondition when the transaction is not pending
     *         or has expired; ErrorCode::AuthenticationFailed when the nonce or
     *         binding does not match. The two are distinguished for operators in
     *         the internal detail, never in the client-facing message.
     * @param presentedNonce Presented nonce.
     * @param presentedBinding Presented binding.
     * @param now Reference time used for this decision.
     */
    [[nodiscard]] foundation::Status consume(const foundation::SecretString& presentedNonce,
                                             const BindingDigest& presentedBinding,
                                             foundation::Instant now);

    /** @brief Marks the transaction failed without a redemption attempt. */
    void markFailed() noexcept;

    /** @brief Marks the transaction expired. */
    void markExpired() noexcept;

private:
    AuthenticationTransaction(TransactionId id, ProviderId provider, InteractionModel model,
                              security::Sha256Digest nonceDigest, BindingDigest binding,
                              foundation::CorrelationId correlation,
                              foundation::Instant createdAt, foundation::Instant expiresAt);

    TransactionId m_id;
    ProviderId m_provider;
    InteractionModel m_interactionModel{InteractionModel::ChallengeResponse};
    security::Sha256Digest m_nonceDigest{};
    BindingDigest m_binding{};
    foundation::CorrelationId m_correlation;
    TransactionState m_state{TransactionState::Pending};
    foundation::Instant m_createdAt{};
    foundation::Instant m_expiresAt{};
    AttributeMap m_metadata;
};

/**
 * @brief Server-side custody of in-flight authentication transactions.
 *
 * This interface exists because single-use enforcement cannot be implemented
 * correctly by a caller that reads a transaction, checks it, and writes it back:
 * two concurrent redemptions of the same transaction would both observe
 * @c Pending and both succeed. @ref consume therefore performs validation and
 * state change as one atomic operation, and is the only supported way to redeem
 * a transaction.
 *
 * @note Implementations must be safe to call concurrently.
 */
class AuthenticationTransactionStore {
public:
    AuthenticationTransactionStore(const AuthenticationTransactionStore&) = delete;
    AuthenticationTransactionStore& operator=(const AuthenticationTransactionStore&) = delete;
    AuthenticationTransactionStore(AuthenticationTransactionStore&&) = delete;
    AuthenticationTransactionStore& operator=(AuthenticationTransactionStore&&) = delete;

    /** Release the resources held by this authentication transaction store. */
    virtual ~AuthenticationTransactionStore() = default;

    /**
     * @brief Records a newly issued transaction.
     * @return ErrorCode::AlreadyExists when the identifier is already in flight.
     *         Reusing an identifier is either a generator defect or an attempt to
     *         overwrite someone else's transaction; neither may be accepted.
     * @param transaction Transaction whose state is being processed.
     */
    [[nodiscard]] virtual foundation::Status begin(AuthenticationTransaction transaction) = 0;

    /**
     * @brief Atomically validates and consumes the transaction named by @p id.
     *
     * @return The consumed transaction on success. ErrorCode::AuthenticationFailed
     *         when the identifier is unknown, and the same failures as
     *         @c AuthenticationTransaction::consume otherwise.
     * @param id Identifier of the authentication transaction.
     * @param presentedNonce Presented nonce.
     * @param presentedBinding Presented binding.
     * @param now Reference time used for this decision.
     */
    [[nodiscard]] virtual foundation::Result<AuthenticationTransaction>
    consume(const TransactionId& id, const foundation::SecretString& presentedNonce,
            const BindingDigest& presentedBinding, foundation::Instant now) = 0;

    /** @brief Returns a snapshot of a transaction, for diagnostics and audit.
     * @param id Identifier of the authentication transaction.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<AuthenticationTransaction>>
    find(const TransactionId& id) const = 0;

    /**
     * @brief Removes transactions whose deadline has passed.
     * @return How many were removed.
     * @param now Reference time used for this decision.
     */
    [[nodiscard]] virtual std::size_t purgeExpired(foundation::Instant now) = 0;

    /** @brief Number of transactions currently retained.
     * @return Number of elements currently stored.
     */
    [[nodiscard]] virtual std::size_t size() const = 0;

protected:
    /** Construct the authentication transaction store in its initial state. */
    AuthenticationTransactionStore() = default;
};

/**
 * @brief Native coroutine capability for single-use authentication state.
 *
 * Implementations must atomically redeem the nonce and binding, including
 * consuming incorrect/expired transactions, without blocking an Asio reactor.
 * The trusted authentication coordinator selects this optional interface only
 * after all provider trust and challenge checks. A missing capability must
 * fail closed rather than invoke synchronous database I/O.
 */
class CoroutineAuthenticationTransactionStore {
public:
    CoroutineAuthenticationTransactionStore(
        const CoroutineAuthenticationTransactionStore&) = delete;
    CoroutineAuthenticationTransactionStore& operator=(
        const CoroutineAuthenticationTransactionStore&) = delete;
    /** Release the resources held by this coroutine authentication transaction store. */
    virtual ~CoroutineAuthenticationTransactionStore() = default;

    /**
     * Begin asynchronously. Keep the receiver alive through completion.
     * @param transaction Transaction whose state is being processed.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    beginAsync(AuthenticationTransaction transaction) = 0;

    /**
     * Consume asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine authentication transaction.
     * @param nonce Nonce.
     * @param binding Context to which the proof or request is bound.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c AuthenticationTransaction or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<
        foundation::Result<AuthenticationTransaction>>
    consumeAsync(TransactionId id, foundation::SecretString nonce,
                 BindingDigest binding, foundation::Instant now) = 0;

protected:
    /** Construct the coroutine authentication transaction store in its initial state. */
    CoroutineAuthenticationTransactionStore() = default;
};

/**
 * @brief In-memory transaction store.
 *
 * Correct for a single process. A multi-node deployment needs a shared store,
 * because single-use enforcement that is local to one node is not enforcement at
 * all -- an attacker simply redeems the same transaction on a different node.
 * That adapter arrives with the cache backend; this class deliberately does not
 * pretend to be it.
 *
 * @note Thread-safe.
 */
class InMemoryAuthenticationTransactionStore final
    : public AuthenticationTransactionStore,
      public CoroutineAuthenticationTransactionStore {
public:
    /** Construct the in memory authentication transaction store in its initial state. */
    InMemoryAuthenticationTransactionStore() = default;

    [[nodiscard]] foundation::Status begin(AuthenticationTransaction transaction) override;

    [[nodiscard]] foundation::Result<AuthenticationTransaction>
    consume(const TransactionId& id, const foundation::SecretString& presentedNonce,
            const BindingDigest& presentedBinding, foundation::Instant now) override;

    [[nodiscard]] foundation::Result<std::optional<AuthenticationTransaction>>
    find(const TransactionId& id) const override;

    [[nodiscard]] std::size_t purgeExpired(foundation::Instant now) override;

    [[nodiscard]] std::size_t size() const override;

    /**
     * Begin asynchronously. Keep the receiver alive through completion.
     * @param transaction Transaction whose state is being processed.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    beginAsync(AuthenticationTransaction transaction) override;

    /**
     * Consume asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the in memory authentication transaction.
     * @param nonce Nonce.
     * @param binding Context to which the proof or request is bound.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c AuthenticationTransaction or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<AuthenticationTransaction>>
    consumeAsync(TransactionId id, foundation::SecretString nonce,
                 BindingDigest binding, foundation::Instant now) override;

private:
    mutable std::mutex m_mutex;
    std::map<TransactionId, AuthenticationTransaction> m_transactions;
};

}
