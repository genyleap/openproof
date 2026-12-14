/*!
 * @file        src/oauth/device.cppm
 * @brief       OAuth device authorization flow.
 *
 * @details
 * Represents device and user codes, polling and approval lifecycle.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.oauth:device;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::oauth {

/** @brief Non-reversible fingerprint of a Device Authorization device code. */
class DeviceCodeDigest final {
public:
    /**
     * Construct the device code digest from the supplied values.
     * @param value Input for device code digest.
     */
    explicit DeviceCodeDigest(std::array<std::byte, 32> value) noexcept;
    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept;
    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const DeviceCodeDigest&, const DeviceCodeDigest&) noexcept = default;
private:
    std::array<std::byte, 32> m_value{};
};

/** @brief Non-reversible fingerprint of the human-entered device user code. */
class DeviceUserCodeDigest final {
public:
    /**
     * Construct the device user code digest from the supplied values.
     * @param value Input for device user code digest.
     */
    explicit DeviceUserCodeDigest(std::array<std::byte, 32> value) noexcept;
    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept;
    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const DeviceUserCodeDigest&, const DeviceUserCodeDigest&) noexcept = default;
private:
    std::array<std::byte, 32> m_value{};
};

/** Selects the device authorization status used by OAuth. */
enum class DeviceAuthorizationStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
};

/** @brief Durable state for one RFC 8628 device authorization ceremony. */
class DeviceAuthorization final {
public:
    /**
     * Validate the inputs and construct the device authorization.
     * @param deviceCode Device code.
     * @param userCode User code.
     * @param clientId Identifier assigned to the registered client.
     * @param scopes Scope names participating in this operation.
     * @param resource Resource addressed by this operation.
     * @param issuedAt Time at which the record was issued.
     * @param lifetime Duration of the validity interval.
     * @param pollInterval Poll interval.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<DeviceAuthorization> create(
        DeviceCodeDigest deviceCode, DeviceUserCodeDigest userCode,
        client::ClientId clientId, std::vector<client::Scope> scopes,
        std::optional<std::string> resource, foundation::Instant issuedAt,
        foundation::Duration lifetime, foundation::Duration pollInterval);

    /**
     * @param deviceCode Device code.
     * @param userCode User code.
     * @param clientId Identifier assigned to the registered client.
     * @param scopes Scope names participating in this operation.
     * @param resource Resource addressed by this operation.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param pollInterval Poll interval.
     * @param status Lifecycle or response status to apply.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Optional assurance.
     * @param strength Optional strength.
     * @param authenticatedAt Optional authenticated at.
     * @param lastPollAt Optional last poll at.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<DeviceAuthorization> restore(
        DeviceCodeDigest deviceCode, DeviceUserCodeDigest userCode,
        client::ClientId clientId, std::vector<client::Scope> scopes,
        std::optional<std::string> resource, foundation::Instant issuedAt,
        foundation::Instant expiresAt, foundation::Duration pollInterval,
        DeviceAuthorizationStatus status,
        std::optional<identity::core::IdentityId> identity,
        std::optional<identity::provider::ProviderId> provider,
        std::optional<identity::provider::AssuranceLevel> assurance,
        std::optional<identity::provider::AuthenticationStrength> strength,
        std::optional<foundation::Instant> authenticatedAt,
        std::optional<foundation::Instant> lastPollAt);

    /** @return A reference to the device code. Keep its owner alive while using it. */
    [[nodiscard]] const DeviceCodeDigest& deviceCode() const noexcept;
    /** @return A reference to the user code. Keep its owner alive while using it. */
    [[nodiscard]] const DeviceUserCodeDigest& userCode() const noexcept;
    /** @return A reference to the client ID. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& clientId() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<client::Scope>& scopes() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& resource() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /** @return Poll interval associated with this device authorization. */
    [[nodiscard]] foundation::Duration pollInterval() const noexcept;
    /** @return Status associated with this device authorization. */
    [[nodiscard]] DeviceAuthorizationStatus status() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::core::IdentityId>& identity() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::provider::ProviderId>& provider() const noexcept;
    /** @return A reference to the assurance. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::provider::AssuranceLevel>& assurance() const noexcept;
    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::provider::AuthenticationStrength>& strength() const noexcept;
    /** @return A reference to the authenticated at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& authenticatedAt() const noexcept;
    /** @return A reference to the last poll at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& lastPollAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool expiredAt(foundation::Instant now) const noexcept;

    /**
     * @param authenticated Authenticated.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status approve(
        const session::AuthenticatedSession& authenticated, foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status deny(foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status markPolled(foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status slowDown(foundation::Instant now);
    /**
     * Consume device authorization data.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status consume(foundation::Instant now);

private:
    struct State;
    explicit DeviceAuthorization(std::shared_ptr<State> state);
    void detach();
    std::shared_ptr<State> m_state;
};

/** Action to take after polling for a device grant. */
enum class DevicePollDisposition {
    Pending,
    SlowDown,
    Denied,
    Expired,
    Approved,
};

/** @brief Atomic result of polling a device code. */
class DevicePollResult final {
public:
    /**
     * Construct the device poll result from the supplied values.
     * @param disposition Disposition.
     * @param authorization Optional authorization.
     * @param retryAfter Retry after.
     */
    DevicePollResult(DevicePollDisposition disposition,
                     std::optional<DeviceAuthorization> authorization,
                     foundation::Duration retryAfter);
    /** @return Disposition associated with this device poll result. */
    [[nodiscard]] DevicePollDisposition disposition() const noexcept;
    /** @return A reference to the authorization. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<DeviceAuthorization>& authorization() const noexcept;
    /** @return Retry after associated with this device poll result. */
    [[nodiscard]] foundation::Duration retryAfter() const noexcept;
private:
    DevicePollDisposition m_disposition{DevicePollDisposition::Pending};
    std::optional<DeviceAuthorization> m_authorization;
    foundation::Duration m_retryAfter{};
};

/** @brief Atomic persistence boundary for RFC 8628 device authorization. */
class DeviceAuthorizationStore {
public:
    DeviceAuthorizationStore(const DeviceAuthorizationStore&) = delete;
    DeviceAuthorizationStore& operator=(const DeviceAuthorizationStore&) = delete;
    /** Release the resources held by this device authorization store. */
    virtual ~DeviceAuthorizationStore() = default;

    /**
     * Add device authorization data.
     * @param authorization Authorization.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(DeviceAuthorization authorization) = 0;
    /**
     * Find by user code.
     * @param userCode User code.
     * @param now Reference time used for this decision.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<DeviceAuthorization> findByUserCode(
        const DeviceUserCodeDigest& userCode, foundation::Instant now) = 0;
    /**
     * @param userCode User code.
     * @param authenticated Authenticated.
     * @param now Reference time used for this decision.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<DeviceAuthorization> approve(
        const DeviceUserCodeDigest& userCode,
        const session::AuthenticatedSession& authenticated,
        foundation::Instant now) = 0;
    /**
     * @param userCode User code.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status deny(
        const DeviceUserCodeDigest& userCode, foundation::Instant now) = 0;
    /**
     * @param deviceCode Device code.
     * @param expectedClient Expected client.
     * @param now Reference time used for this decision.
     * @return @c DevicePollResult on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<DevicePollResult> poll(
        const DeviceCodeDigest& deviceCode, const client::ClientId& expectedClient,
        foundation::Instant now) = 0;

protected:
    /** Construct the device authorization store in its initial state. */
    DeviceAuthorizationStore() = default;
};

/** @brief Thread-safe single-process Device Authorization store for tests. */
class InMemoryDeviceAuthorizationStore final : public DeviceAuthorizationStore {
public:
    /** Construct the in memory device authorization store in its initial state. */
    InMemoryDeviceAuthorizationStore();
    /** Release the resources held by this in memory device authorization store. */
    ~InMemoryDeviceAuthorizationStore() override;
    /**
     * Add in memory device authorization data.
     * @param authorization Authorization.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(DeviceAuthorization authorization) override;
    /**
     * Find by user code.
     * @param userCode User code.
     * @param now Reference time used for this decision.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DeviceAuthorization> findByUserCode(
        const DeviceUserCodeDigest& userCode, foundation::Instant now) override;
    /**
     * @param userCode User code.
     * @param authenticated Authenticated.
     * @param now Reference time used for this decision.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DeviceAuthorization> approve(
        const DeviceUserCodeDigest& userCode,
        const session::AuthenticatedSession& authenticated,
        foundation::Instant now) override;
    /**
     * @param userCode User code.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status deny(
        const DeviceUserCodeDigest& userCode, foundation::Instant now) override;
    /**
     * @param deviceCode Device code.
     * @param expectedClient Expected client.
     * @param now Reference time used for this decision.
     * @return @c DevicePollResult on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DevicePollResult> poll(
        const DeviceCodeDigest& deviceCode, const client::ClientId& expectedClient,
        foundation::Instant now) override;
private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

/** @brief HMAC key used to fingerprint raw device and user codes at rest. */
class DeviceAuthorizationKey final {
public:
    /**
     * Validate the inputs and construct the device authorization key.
     * @param secret Sensitive input. Do not log its contents.
     * @return @c DeviceAuthorizationKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<DeviceAuthorizationKey> create(
        foundation::SecretString secret);
    DeviceAuthorizationKey(const DeviceAuthorizationKey&) = delete;
    DeviceAuthorizationKey& operator=(const DeviceAuthorizationKey&) = delete;
    /** Transfer state from the source object. */
    DeviceAuthorizationKey(DeviceAuthorizationKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    DeviceAuthorizationKey& operator=(DeviceAuthorizationKey&&) noexcept = default;
private:
    friend class DeviceAuthorizationService;
    explicit DeviceAuthorizationKey(foundation::SecretString secret);
    foundation::SecretString m_secret;
};

/** @brief Raw codes returned once to the device during authorization initiation. */
class DeviceAuthorizationGrant final {
public:
    DeviceAuthorizationGrant(const DeviceAuthorizationGrant&) = delete;
    DeviceAuthorizationGrant& operator=(const DeviceAuthorizationGrant&) = delete;
    /** Transfer state from the source object. */
    DeviceAuthorizationGrant(DeviceAuthorizationGrant&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    DeviceAuthorizationGrant& operator=(DeviceAuthorizationGrant&&) noexcept = default;
    /** Release the resources held by this device authorization grant. */
    ~DeviceAuthorizationGrant() = default;

    /** @return A reference to the device code. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& deviceCode() const noexcept;
    /** @return A non-owning view of the user code. Keep the backing storage valid. */
    [[nodiscard]] std::string_view userCode() const noexcept;
    /** @return Expires in associated with this device authorization grant. */
    [[nodiscard]] foundation::Duration expiresIn() const noexcept;
    /** @return Interval associated with this device authorization grant. */
    [[nodiscard]] foundation::Duration interval() const noexcept;
private:
    friend class DeviceAuthorizationService;
    DeviceAuthorizationGrant(foundation::SecretString deviceCode, std::string userCode,
                             foundation::Duration expiresIn,
                             foundation::Duration interval);
    foundation::SecretString m_deviceCode;
    std::string m_userCode;
    foundation::Duration m_expiresIn{};
    foundation::Duration m_interval{};
};

/** @brief RFC 8628 orchestration with single-use codes and atomic polling. */
class DeviceAuthorizationService final {
public:
    /**
     * Initialize the device authorization service with the supplied dependencies.
     * @param store Store. Keep the referenced object alive while in use.
     * @param clients Clients. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param lifetime Duration of the validity interval.
     * @param pollInterval Poll interval.
     */
    DeviceAuthorizationService(DeviceAuthorizationStore& store,
                               client::ClientManager& clients,
                               const foundation::ClockSource& clock,
                               DeviceAuthorizationKey key,
                               foundation::Duration lifetime,
                               foundation::Duration pollInterval);

    /**
     * @param clientId Identifier assigned to the registered client.
     * @param scopes Scope names participating in this operation.
     * @param resource Resource addressed by this operation.
     * @return @c DeviceAuthorizationGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DeviceAuthorizationGrant> begin(
        const client::ClientId& clientId, std::vector<client::Scope> scopes,
        std::optional<std::string> resource);
    /**
     * Look up the requested device authorization service record.
     * @param userCode User code. Borrows the underlying storage.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DeviceAuthorization> find(
        std::string_view userCode);
    /**
     * @param userCode User code. Borrows the underlying storage.
     * @param authenticated Authenticated.
     * @return @c DeviceAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DeviceAuthorization> approve(
        std::string_view userCode,
        const session::AuthenticatedSession& authenticated);
    /**
     * @param userCode User code. Borrows the underlying storage.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status deny(std::string_view userCode);
    /**
     * @param deviceCode Device code.
     * @param expectedClient Expected client.
     * @return @c DevicePollResult on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<DevicePollResult> poll(
        const foundation::SecretString& deviceCode, const client::ClientId& expectedClient);

private:
    [[nodiscard]] foundation::Result<DeviceCodeDigest> digestDevice(
        const foundation::SecretString& code) const;
    [[nodiscard]] foundation::Result<DeviceUserCodeDigest> digestUser(
        std::string_view code) const;
    [[nodiscard]] static foundation::Result<std::string> generateUserCode();

    DeviceAuthorizationStore* m_store;
    client::ClientManager* m_clients;
    const foundation::ClockSource* m_clock;
    DeviceAuthorizationKey m_key;
    foundation::Duration m_lifetime{};
    foundation::Duration m_pollInterval{};
};

}
