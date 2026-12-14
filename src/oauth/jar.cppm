/*!
 * @file        src/oauth/jar.cppm
 * @brief       JWT-secured authorization requests.
 *
 * @details
 * Represents client request-signing keys and signed authorization request
 * validation.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <string>
#include <string_view>

export module openproof.oauth:jar;

import openproof.client;
import openproof.foundation;
import openproof.security;

#ifndef OPENPROOF_OAUTH_MODULE_ABI_REV
#error "OPENPROOF_OAUTH_MODULE_ABI_REV must be defined by the openproof_oauth target."
#endif

static_assert(OPENPROOF_OAUTH_MODULE_ABI_REV == 3,
              "The OAuth JAR module interface and build graph are out of sync.");

export namespace openproof::oauth {

/** @brief Pinned RS256 public key registered for OAuth JWT-secured authorization requests. */
class ClientRequestSigningKey final {
public:
    /** Copy the source state. */
    ClientRequestSigningKey(const ClientRequestSigningKey&) = default;
    /**
     * Copy the source state into this instance.
     * @return Reference to the updated object.
     */
    ClientRequestSigningKey& operator=(const ClientRequestSigningKey&) = default;
    /** Transfer state from the source object. */
    ClientRequestSigningKey(ClientRequestSigningKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    ClientRequestSigningKey& operator=(ClientRequestSigningKey&&) noexcept = default;
    /** Release the resources held by this client request signing key. */
    ~ClientRequestSigningKey() = default;

    /**
     * Validate the inputs and construct the client request signing key.
     * @param clientId Identifier assigned to the registered client.
     * @param keyId Key ID.
     * @param publicKeyPem Public key pem.
     * @param updatedAt Time of the most recent change.
     * @return @c ClientRequestSigningKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ClientRequestSigningKey> create(
        client::ClientId clientId, std::string keyId, std::string publicKeyPem,
        foundation::Instant updatedAt);
    /** @return A reference to the client ID. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& clientId() const noexcept;
    /** @return A non-owning view of the key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyId() const noexcept;
    /** @return A non-owning view of the public key pem. Keep the backing storage valid. */
    [[nodiscard]] std::string_view publicKeyPem() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;

private:
    explicit ClientRequestSigningKey(std::shared_ptr<const void> state) noexcept;

    std::shared_ptr<const void> m_state;
};

/** Resolves request verification keys for a registered client. */
class ClientRequestSigningKeyStore {
public:
    ClientRequestSigningKeyStore(const ClientRequestSigningKeyStore&) = delete;
    ClientRequestSigningKeyStore& operator=(const ClientRequestSigningKeyStore&) = delete;
    /** Release the resources held by this client request signing key store. */
    virtual ~ClientRequestSigningKeyStore() = default;
    /**
     * Save client request signing key data.
     * @param key Key selected by the caller for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(ClientRequestSigningKey key) = 0;
    /**
     * Look up the requested client request signing key record.
     * @param clientId Identifier assigned to the registered client.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<ClientRequestSigningKey>> find(
        const client::ClientId& clientId) const = 0;
    /**
     * Remove client request signing key data.
     * @param clientId Identifier assigned to the registered client.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status remove(const client::ClientId& clientId) = 0;
protected:
    /** Construct the client request signing key store in its initial state. */
    ClientRequestSigningKeyStore() = default;
};

/** @brief Durable replay boundary for JWT authorization request jti values. */
class JarReplayStore {
public:
    JarReplayStore(const JarReplayStore&) = delete;
    JarReplayStore& operator=(const JarReplayStore&) = delete;
    /** Release the resources held by this jar replay store. */
    virtual ~JarReplayStore() = default;
    /**
     * Consume jar replay data.
     * @param clientId Identifier assigned to the registered client.
     * @param jwtId JWT ID. Borrows the underlying storage.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status consume(
        const client::ClientId& clientId, std::string_view jwtId,
        foundation::Instant expiresAt, foundation::Instant now) = 0;
protected:
    /** Construct the jar replay store in its initial state. */
    JarReplayStore() = default;
};

/** @brief Registered-key and replay orchestration for RFC 9101 request objects. */
class JarService final {
public:
    /**
     * Initialize the jar service with the supplied dependencies.
     * @param keys Keys. Keep the referenced object alive while in use.
     * @param replays Replays. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    JarService(ClientRequestSigningKeyStore& keys, JarReplayStore& replays,
               const foundation::ClockSource& clock);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param keyId Key ID.
     * @param publicKeyPem Public key pem.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status registerKey(
        const client::ClientId& clientId, std::string keyId, std::string publicKeyPem);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status removeKey(const client::ClientId& clientId);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @return @c ClientRequestSigningKey on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ClientRequestSigningKey> key(
        const client::ClientId& clientId) const;
    /**
     * Verify jar data.
     * @param clientId Identifier assigned to the registered client.
     * @param compactJwt Compact JWT. Borrows the underlying storage.
     * @return @c VerifiedCompactJws on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<security::VerifiedCompactJws> verify(
        const client::ClientId& clientId, std::string_view compactJwt) const;
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param jwtId JWT ID. Borrows the underlying storage.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status consumeReplay(
        const client::ClientId& clientId, std::string_view jwtId,
        foundation::Instant issuedAt, foundation::Instant expiresAt);
private:
    ClientRequestSigningKeyStore* m_keys;
    JarReplayStore* m_replays;
    const foundation::ClockSource* m_clock;
};

}
