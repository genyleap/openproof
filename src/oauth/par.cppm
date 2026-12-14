/*!
 * @file        src/oauth/par.cppm
 * @brief       Pushed Authorization Requests.
 *
 * @details
 * Represents stored authorization requests and their lifecycle.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <array>
#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <string_view>

export module openproof.oauth:par;

import openproof.client;
import openproof.foundation;
import :model;

export namespace openproof::oauth {

/** @brief SHA-256 fingerprint of a high-entropy PAR request URI. */
class PushedRequestDigest final {
public:
    /**
     * Construct the pushed request digest from the supplied values.
     * @param value Input for pushed request digest.
     */
    explicit PushedRequestDigest(std::array<std::byte, 32> value) noexcept;
    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept;
    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const PushedRequestDigest&, const PushedRequestDigest&) noexcept = default;
private:
    std::array<std::byte, 32> m_value{};
};

/** @brief Durable server-side authorization request referenced by a PAR request_uri. */
class PushedAuthorizationRequest final {
public:
    /**
     * Validate the inputs and construct the pushed authorization request.
     * @param digest Digest used to identify or compare the stored value.
     * @param request Request data supplied by the caller.
     * @param issuedAt Time at which the record was issued.
     * @param lifetime Duration of the validity interval.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PushedAuthorizationRequest> create(
        PushedRequestDigest digest, AuthorizationRequest request,
        foundation::Instant issuedAt, foundation::Duration lifetime);
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @param request Request data supplied by the caller.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PushedAuthorizationRequest> restore(
        PushedRequestDigest digest, AuthorizationRequest request,
        foundation::Instant issuedAt, foundation::Instant expiresAt);

    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const PushedRequestDigest& digest() const noexcept;
    /** @return A reference to the request. Keep its owner alive while using it. */
    [[nodiscard]] const AuthorizationRequest& request() const noexcept;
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
    struct State;
    explicit PushedAuthorizationRequest(std::shared_ptr<const State> state);
    std::shared_ptr<const State> m_state;
};

/** @brief Atomic persistence boundary for one-time PAR request URIs. */
class PushedAuthorizationRequestStore {
public:
    PushedAuthorizationRequestStore(const PushedAuthorizationRequestStore&) = delete;
    PushedAuthorizationRequestStore& operator=(const PushedAuthorizationRequestStore&) = delete;
    /** Release the resources held by this pushed authorization request store. */
    virtual ~PushedAuthorizationRequestStore() = default;
    /**
     * Add pushed authorization request data.
     * @param request Request data supplied by the caller.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(PushedAuthorizationRequest request) = 0;
    /**
     * Look up the requested pushed authorization request record.
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<PushedAuthorizationRequest> find(
        const PushedRequestDigest& digest, foundation::Instant now) const = 0;
    /**
     * Consume pushed authorization request data.
     * @param digest Digest used to identify or compare the stored value.
     * @param expectedClient Expected client.
     * @param now Reference time used for this decision.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<PushedAuthorizationRequest> consume(
        const PushedRequestDigest& digest, const client::ClientId& expectedClient,
        foundation::Instant now) = 0;
protected:
    /** Construct the pushed authorization request store in its initial state. */
    PushedAuthorizationRequestStore() = default;
};

/** @brief Thread-safe test implementation of PAR storage. */
class InMemoryPushedAuthorizationRequestStore final : public PushedAuthorizationRequestStore {
public:
    /** Construct the in memory pushed authorization request store in its initial state. */
    InMemoryPushedAuthorizationRequestStore();
    /** Release the resources held by this in memory pushed authorization request store. */
    ~InMemoryPushedAuthorizationRequestStore() override;
    /**
     * Add in memory pushed authorization request data.
     * @param request Request data supplied by the caller.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(PushedAuthorizationRequest request) override;
    /**
     * Look up the requested in memory pushed authorization request record.
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<PushedAuthorizationRequest> find(
        const PushedRequestDigest& digest, foundation::Instant now) const override;
    /**
     * Consume in memory pushed authorization request data.
     * @param digest Digest used to identify or compare the stored value.
     * @param expectedClient Expected client.
     * @param now Reference time used for this decision.
     * @return @c PushedAuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<PushedAuthorizationRequest> consume(
        const PushedRequestDigest& digest, const client::ClientId& expectedClient,
        foundation::Instant now) override;
private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

/** @brief Raw request_uri returned once by the PAR endpoint. */
class PushedAuthorizationGrant final {
public:
    /**
     * Construct the pushed authorization grant from the supplied values.
     * @param requestUri Request URI.
     * @param expiresIn Expires in.
     */
    PushedAuthorizationGrant(std::string requestUri, foundation::Duration expiresIn);
    /** @return A non-owning view of the request URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view requestUri() const noexcept;
    /** @return Expires in associated with this pushed authorization grant. */
    [[nodiscard]] foundation::Duration expiresIn() const noexcept;
private:
    std::string m_requestUri;
    foundation::Duration m_expiresIn{};
};

/** @brief RFC 9126 pushed authorization request orchestration. */
class PushedAuthorizationService final {
public:
    /**
     * Initialize the pushed authorization service with the supplied dependencies.
     * @param store Store. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param lifetime Duration of the validity interval.
     */
    PushedAuthorizationService(PushedAuthorizationRequestStore& store,
                               const foundation::ClockSource& clock,
                               foundation::Duration lifetime);
    /**
     * @param request Request data supplied by the caller.
     * @return @c PushedAuthorizationGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<PushedAuthorizationGrant> push(
        AuthorizationRequest request);
    /**
     * Look up the requested pushed authorization service record.
     * @param requestUri Request URI. Borrows the underlying storage.
     * @param expectedClient Expected client.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AuthorizationRequest> find(
        std::string_view requestUri, const client::ClientId& expectedClient) const;
    /**
     * Consume pushed authorization data.
     * @param requestUri Request URI. Borrows the underlying storage.
     * @param expectedClient Expected client.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AuthorizationRequest> consume(
        std::string_view requestUri, const client::ClientId& expectedClient);
private:
    [[nodiscard]] static foundation::Result<PushedRequestDigest> digest(std::string_view requestUri);
    PushedAuthorizationRequestStore* m_store;
    const foundation::ClockSource* m_clock;
    foundation::Duration m_lifetime{};
};

}
