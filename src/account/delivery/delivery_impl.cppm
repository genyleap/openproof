/*!
 * @file        src/account/delivery/delivery_impl.cppm
 * @brief       Webhook delivery implementation.
 *
 * @details
 * Validates webhook configuration and constructs authenticated verification
 * delivery requests.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

module openproof.account.delivery:implementation;

import :coroutine;

import openproof.account;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

namespace openproof::account::delivery {

namespace detail {

/** Destination and delivery settings shared by verification requests. */
class WebhookConfig final {
public:
    /**
     * Validate the inputs and construct the webhook config.
     * @param host Host.
     * @param port Destination or listener port number.
     * @param tls TLS.
     * @param path Path.
     * @param authorization Authorization.
     * @return @c WebhookConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<WebhookConfig> create(
        std::string host,
        std::uint16_t port,
        bool tls,
        std::string path,
        foundation::SecretString authorization)
    {
        if (host.empty() || port == 0U || path.empty() || !path.starts_with('/')
            || path.starts_with("//") || path.contains('?') || path.contains('#')
            || authorization.size() < 16U) {
            return foundation::fail(
                foundation::ErrorCode::InvalidArgument,
                "The verification webhook configuration is invalid.");
        }

        auto endpoint = gateway::Endpoint::create(
            gateway::EndpointId{"account-verification-delivery"},
            std::move(host), port, tls, 1U);
        if (!endpoint) {
            return foundation::fail(endpoint.error());
        }

        return WebhookConfig{
            std::move(endpoint).value(), std::move(path), std::move(authorization)};
    }

    /** @return A reference to the path. Keep its owner alive while using it. */
    [[nodiscard]] const std::string& path() const noexcept
    {
        return m_path;
    }

    /** @return A reference to the authorization. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& authorization() const noexcept
    {
        return m_authorization;
    }

    /** @return A reference to the endpoint. Keep its owner alive while using it. */
    [[nodiscard]] const gateway::Endpoint& endpoint() const noexcept
    {
        return m_endpoint;
    }

private:
    WebhookConfig(
        gateway::Endpoint endpoint,
        std::string path,
        foundation::SecretString authorization)
        : m_endpoint(std::move(endpoint)),
          m_path(std::move(path)),
          m_authorization(std::move(authorization))
    {
    }

    gateway::Endpoint m_endpoint;
    std::string m_path;
    foundation::SecretString m_authorization;
};

/**
 * Prepare delivery request.
 * @param config Configuration used to initialize this component.
 * @param dispatch Dispatch.
 * @return @c HttpRequest on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<gateway::HttpRequest>
prepareDeliveryRequest(const WebhookConfig& config, const VerificationDispatch& dispatch)
{
    auto correlation = security::randomTokenBase64Url(18U);
    if (!correlation) {
        return foundation::fail(correlation.error());
    }

    foundation::JsonObjectWriter payload;
    payload.add("verification_id", dispatch.id().value())
        .add("identity_id", dispatch.identity().value())
        .add("purpose", verificationPurposeName(dispatch.purpose()))
        .add("channel", verificationChannelName(dispatch.channel()))
        .add("destination", dispatch.destination())
        .add("secret", dispatch.secret().expose())
        .add("expires_at_ms", static_cast<std::int64_t>(
            dispatch.expiresAt().time_since_epoch().count()));

    std::vector<std::pair<std::string, std::string>> headers;
    headers.emplace_back("content-type", "application/json");
    headers.emplace_back("accept", "application/json");
    headers.emplace_back(
        "authorization",
        std::string{"Bearer "} + config.authorization().expose());

    return gateway::HttpRequest::create(
        gateway::HttpMethod::Post,
        config.path(),
        std::move(headers),
        payload.build(),
        "127.0.0.1",
        foundation::CorrelationId{"delivery-" + correlation.value()});
}

/**
 * @param response Response received for the current exchange.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status deliveryStatus(
    const foundation::Result<gateway::HttpResponse>& response)
{
    if (!response) {
        return foundation::fail(response.error());
    }
    if (response->status() < 200 || response->status() >= 300) {
        return foundation::fail(
            foundation::ErrorCode::Unavailable,
            "Verification delivery is temporarily unavailable.",
            "The configured verification webhook returned a non-success status.");
    }

    return foundation::ok();
}

/** Scope guard for clearing a delivery request after use. */
struct ScrubDeliveryRequest final {
    /** Request for this scrub delivery request. */
    gateway::HttpRequest& request;
    /** Release the resources held by this scrub delivery request. */
    ~ScrubDeliveryRequest()
    {
        request.wipeAuthorizationHeader();
        request.wipeCookieHeader();
        request.wipeBody();
        request.wipeTargetQuery();
    }
};

/** Forwards verification messages to the configured HTTP delivery service. */
class WebhookVerificationDelivery final : public VerificationDelivery {
public:
    /**
     * Initialize the webhook verification delivery with the supplied dependencies.
     * @param transport Transport. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component.
     * @param timeout Time budget for this operation.
     */
    WebhookVerificationDelivery(
        gateway::ProxyTransport& transport,
        WebhookConfig config,
        foundation::Duration timeout)
        : m_transport(&transport),
          m_config(std::move(config)),
          m_timeout(timeout)
    {
    }

    /**
     * @param dispatch Dispatch.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status deliver(
        const VerificationDispatch& dispatch) override
    {
        if (m_timeout <= foundation::Duration::zero()) {
            return foundation::fail(
                foundation::ErrorCode::FailedPrecondition,
                "The verification delivery timeout is invalid.");
        }

        auto request = prepareDeliveryRequest(m_config, dispatch);
        if (!request) return foundation::fail(request.error());
        const ScrubDeliveryRequest scrub{request.value()};
        return deliveryStatus(m_transport->send(
            m_config.endpoint(), request.value(), m_timeout));
    }

private:
    gateway::ProxyTransport* m_transport;
    WebhookConfig m_config;
    foundation::Duration m_timeout{};
};

/** Sends verification messages through the asynchronous delivery transport. */
class CoroutineWebhookVerificationDelivery final : public CoroutineVerificationDelivery {
public:
    /**
     * Initialize the coroutine webhook verification delivery with the supplied dependencies.
     * @param transport Transport. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component.
     * @param timeout Time budget for this operation.
     */
    CoroutineWebhookVerificationDelivery(gateway::http::BeastProxyTransport& transport,
        WebhookConfig config, foundation::Duration timeout)
        : m_transport(&transport), m_config(std::move(config)), m_timeout(timeout) {}

    /**
     * Deliver asynchronously. Keep the receiver alive through completion.
     * @param dispatch Dispatch. Keep this reference valid through completion.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    deliverAsync(const VerificationDispatch& dispatch) override
    {
        // Not a coroutine: no borrowed VerificationDispatch survives into
        // a suspended frame, even if execution starts later.
        return sendPrepared(prepareDeliveryRequest(m_config, dispatch));
    }

private:
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    sendPrepared(foundation::Result<gateway::HttpRequest> prepared)
    {
        if (!prepared) co_return foundation::fail(prepared.error());
        const ScrubDeliveryRequest scrub{prepared.value()};
        try {
            // Transport takes the request by value and owns it across I/O.
            co_return deliveryStatus(co_await m_transport->sendAsync(
                m_config.endpoint(), std::move(prepared).value(), m_timeout));
        } catch (...) {
            co_return foundation::fail(foundation::ErrorCode::Unavailable,
                "Verification delivery is temporarily unavailable.");
        }
    }

    gateway::http::BeastProxyTransport* m_transport;
    WebhookConfig m_config;
    foundation::Duration m_timeout;
};

} // namespace detail

foundation::Result<std::unique_ptr<VerificationDelivery>>
createWebhookVerificationDelivery(
    gateway::ProxyTransport& transport,
    std::string host,
    std::uint16_t port,
    bool tls,
    std::string path,
    foundation::SecretString authorization,
    foundation::Duration timeout)
{
    if (timeout <= foundation::Duration::zero()) {
        return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "The verification delivery timeout is invalid.");
    }

    auto config = detail::WebhookConfig::create(
        std::move(host), port, tls, std::move(path), std::move(authorization));
    if (!config) {
        return foundation::fail(config.error());
    }

    return std::unique_ptr<VerificationDelivery>{
        new detail::WebhookVerificationDelivery{
            transport, std::move(config).value(), timeout}};
}

/**
 * Create coroutine webhook verification delivery.
 * @param transport Transport.
 * @param host Host.
 * @param port Destination or listener port number.
 * @param tls TLS.
 * @param path Path.
 * @param authorization Authorization.
 * @param timeout Time budget for this operation.
 * @return A handle to @c CoroutineVerificationDelivery on success, or an error describing the failure.
 */
foundation::Result<std::unique_ptr<CoroutineVerificationDelivery>>
createCoroutineWebhookVerificationDelivery(
    gateway::http::BeastProxyTransport& transport,
    std::string host, std::uint16_t port, bool tls, std::string path,
    foundation::SecretString authorization, foundation::Duration timeout)
{
    if (timeout <= foundation::Duration::zero()) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
            "The verification delivery timeout is invalid.");
    }
    auto config = detail::WebhookConfig::create(
        std::move(host), port, tls, std::move(path), std::move(authorization));
    if (!config) return foundation::fail(config.error());
    return std::unique_ptr<CoroutineVerificationDelivery>{
        new detail::CoroutineWebhookVerificationDelivery{
            transport, std::move(config).value(), timeout}};
}

CoroutineContactVerificationIssuer::CoroutineContactVerificationIssuer(
    VerificationKey key, AccountPolicy policy, identity::provider::ProviderId localProvider,
    identity::provider::ProviderId phoneProvider, const foundation::ClockSource& clock,
    CoroutineVerificationDelivery& delivery, Reserve reserve, Discard discard)
    : m_key(std::move(key)), m_policy(policy), m_localProvider(std::move(localProvider)),
      m_phoneProvider(std::move(phoneProvider)), m_clock(&clock), m_delivery(&delivery),
      m_reserve(std::move(reserve)), m_discard(std::move(discard))
{
}

boost::asio::awaitable<foundation::Status> CoroutineContactVerificationIssuer::issueAsync(
    identity::core::IdentityId owner, VerificationPurpose purpose, std::string destination)
{
    if (!m_reserve || !m_discard || m_localProvider.empty() || m_phoneProvider.empty())
        co_return foundation::fail(foundation::ErrorCode::FailedPrecondition);
    auto prepared = VerificationPreparation::prepareContact(
        m_key, m_policy, owner, purpose, std::move(destination), m_clock->now());
    if (!prepared) co_return foundation::fail(prepared.error());
    co_return co_await deliverPrepared(std::move(prepared).value(),std::move(owner),purpose,
        m_reserve,purpose==VerificationPurpose::ChangeEmail?m_localProvider:m_phoneProvider);
}

void CoroutineContactVerificationIssuer::configurePublicEmail(FindPublicOwner find,Reserve replace)
{
    m_findPublicOwner=std::move(find);
    m_replacePublic=std::move(replace);
}

boost::asio::awaitable<foundation::Status> CoroutineContactVerificationIssuer::issuePublicEmailAsync(
    VerificationPurpose purpose,std::string destination)
{
    if (!m_findPublicOwner || !m_replacePublic || !m_discard || m_localProvider.empty()
        || (purpose!=VerificationPurpose::SignupEmail && purpose!=VerificationPurpose::PasswordReset))
        co_return foundation::fail(foundation::ErrorCode::FailedPrecondition);
    auto normalized=VerificationPreparation::normalizePublicEmail(std::move(destination));
    if (!normalized) {
        if (purpose==VerificationPurpose::PasswordReset) co_return foundation::ok();
        co_return foundation::fail(normalized.error());
    }
    auto owner=co_await m_findPublicOwner(m_localProvider,purpose,normalized.value(),m_clock->now());
    // Do not distinguish unknown identities, races or delivery outages on
    // public email endpoints. Operational failures remain internal.
    if (!owner || !owner->has_value()) co_return foundation::ok();
    auto prepared=VerificationPreparation::prepare(m_key,owner->value(),purpose,
        VerificationChannel::Email,std::move(normalized).value(),m_clock->now(),
        purpose==VerificationPurpose::SignupEmail?m_policy.emailVerificationLifetime():m_policy.passwordResetLifetime());
    if (!prepared) co_return foundation::ok();
    static_cast<void>(co_await deliverPrepared(std::move(prepared).value(),
        std::move(owner->value()),purpose,m_replacePublic,m_localProvider));
    co_return foundation::ok();
}

boost::asio::awaitable<foundation::Status> CoroutineContactVerificationIssuer::deliverPrepared(
    VerificationPreparation::Prepared prepared,identity::core::IdentityId owner,
    VerificationPurpose purpose,Reserve& persist,identity::provider::ProviderId provider)
{
    auto id = prepared.first.id();
    std::optional<VerificationDispatch> dispatch{std::move(prepared.second)};
    foundation::Status stored = foundation::fail(foundation::ErrorCode::Unavailable);
    try {
        stored = co_await persist(std::move(prepared.first),std::move(provider));
    } catch (...) {
        // The commit may have been ambiguous. Never send a secret in this case.
    }
    if (!stored) {
        dispatch.reset();
        co_return foundation::fail(stored.error());
    }
    foundation::Status delivered = foundation::fail(foundation::ErrorCode::Unavailable);
    try {
        auto pending = m_delivery->deliverAsync(*dispatch);
        // The delivery ABI owns its request before suspension.
        dispatch.reset();
        delivered = co_await std::move(pending);
    } catch (...) {
        dispatch.reset();
    }
    if (delivered) co_return foundation::ok();

    // Never implicitly retry a possibly delivered proof. Remove only the
    // specific challenge and its generation-bound reservation. The store
    // must not remove an untagged or newer reservation.
    foundation::Status compensated = foundation::fail(foundation::ErrorCode::Unavailable);
    try {
        compensated = co_await m_discard(std::move(id), std::move(owner), purpose);
    } catch (...) {
    }
    if (!compensated)
        co_return foundation::fail(foundation::ErrorCode::Unavailable,
            "Verification delivery failed.",
            "Exact challenge compensation could not be confirmed.");
    co_return foundation::fail(delivered.error());
}

} // namespace openproof::account::delivery
