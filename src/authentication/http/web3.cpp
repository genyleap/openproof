/*!
 * @file        src/authentication/http/web3.cpp
 * @brief       Web3 authentication HTTP interface (implementation).
 *
 * @details
 * Handles wallet proof ceremonies and first-party account connection flows.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>

#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <boost/json.hpp>


module openproof.authentication.web3.http;

import openproof.authentication.web3.presentation;

import openproof.foundation;
import openproof.security;

namespace openproof::authentication::http {

namespace {

namespace json = boost::json;

namespace presentation = openproof::authentication::web3::presentation;

namespace idp = identity::provider;

constexpr std::string_view kContinuationCookie{"__Host-openproof-web3-continuation"};

constexpr std::string_view kBindingCookie{"__Host-openproof-web3-binding"};

constexpr std::string_view kTransactionCookie{"__Host-openproof-web3-transaction"};

constexpr std::string_view kChallengeCookie{"__Host-openproof-web3-challenge"};

constexpr std::string_view kModeCookie{"__Host-openproof-web3-mode"};

constexpr std::string_view kAuthenticationHandoffCookie{
    "__Host-openproof-web3-auth-handoff"};

constexpr std::size_t kMaximumBody = 16U * 1024U;

// Native Web3 verification suspends for provider RPC and PostgreSQL. Neither
// a full Cookie header nor a raw SIWE signature should remain in the request
// buffer after credentials have acquired their own scoped owners.

class SensitiveWeb3RequestGuard final {
public:
    explicit SensitiveWeb3RequestGuard(gateway::HttpRequest& request) noexcept
        : m_request(request) {}
    SensitiveWeb3RequestGuard(const SensitiveWeb3RequestGuard&) = delete;
    SensitiveWeb3RequestGuard& operator=(const SensitiveWeb3RequestGuard&) = delete;
    ~SensitiveWeb3RequestGuard() { wipe(); }
    void wipe() noexcept {
        m_request.wipeBody();
        m_request.wipeAuthorizationHeader();
        m_request.wipeCookieHeader();
    }
private:
    gateway::HttpRequest& m_request;
};

// Owns a borrowed pointer only while the Result<json::object> owner is alive.
// Wipe parsed copies of one-time browser tickets and SIWE credentials before
// any coroutine suspension as well as on all exceptions and early returns.

class SensitiveWeb3ParsedGuard final {
public:
    explicit SensitiveWeb3ParsedGuard(json::object* body) noexcept : m_body(body) {}
    SensitiveWeb3ParsedGuard(const SensitiveWeb3ParsedGuard&) = delete;
    SensitiveWeb3ParsedGuard& operator=(const SensitiveWeb3ParsedGuard&) = delete;
    ~SensitiveWeb3ParsedGuard() { wipe(); }
    void wipe() noexcept {
        if (!m_body) return;
        for (std::string_view key : {"handoff_ticket", "redeem_ticket", "message", "signature"}) {
            if (auto* field=m_body->if_contains(key); field && field->is_string()) {
                auto& value=field->as_string();
                foundation::secureWipe(value.data(), value.size());
                value.clear();
            }
        }
    }
private:
    json::object* m_body;
};

class SensitiveWeb3CopyGuard final {
public:
    explicit SensitiveWeb3CopyGuard(std::optional<std::string>& value) noexcept
        : m_value(value) {}
    SensitiveWeb3CopyGuard(const SensitiveWeb3CopyGuard&) = delete;
    SensitiveWeb3CopyGuard& operator=(const SensitiveWeb3CopyGuard&) = delete;
    ~SensitiveWeb3CopyGuard() { wipe(); }
    void wipe() noexcept {
        if (!m_value) return;
        foundation::secureWipe(m_value->data(), m_value->size());
        m_value->clear();
    }
private:
    std::optional<std::string>& m_value;
};

[[nodiscard]] std::string cookie(std::string_view name, std::string_view value,
                                 std::int64_t maximumAge)
{
    return std::string{name} + "=" + std::string{value}
        + "; Path=/; Max-Age=" + std::to_string(maximumAge)
        + "; Secure; HttpOnly; SameSite=Strict";
}

[[nodiscard]] std::string sessionCookie(std::string_view value, std::int64_t maximumAge)
{
    return "__Host-openproof-session=" + std::string{value}
        + "; Path=/; Max-Age=" + std::to_string(maximumAge)
        + "; Secure; HttpOnly; SameSite=Strict";
}

[[nodiscard]] bool validSessionCredential(std::string_view value) noexcept
{
    // Native session issuers are an injected SPI. Never interpolate an
    // untrusted/invalid result into a Set-Cookie header.
    return !value.empty() && value.size() <= 128U
        && std::ranges::all_of(value, [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9') || c == '-' || c == '_';
        });
}

void secure(gateway::HttpResponse& response)
{
    response.setHeader("cache-control", "no-store");
    response.setHeader("pragma", "no-cache");
    response.setHeader("x-content-type-options", "nosniff");
    response.setHeader("referrer-policy", "no-referrer");
    response.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
}

void clearState(gateway::HttpResponse& response)
{
    response.addHeader("set-cookie", cookie(kContinuationCookie, "", 0));
    response.addHeader("set-cookie", cookie(kBindingCookie, "", 0));
    response.addHeader("set-cookie", cookie(kTransactionCookie, "", 0));
    response.addHeader("set-cookie", cookie(kChallengeCookie, "", 0));
    response.addHeader("set-cookie", cookie(kModeCookie, "", 0));
    response.addHeader("set-cookie", cookie(kAuthenticationHandoffCookie, "", 0));
}

[[nodiscard]] std::optional<std::string> cookieValue(
    const gateway::HttpRequest& request, std::string_view wanted, std::size_t maximum,
    bool* malformed = nullptr)
{
    const auto header = request.header("cookie");
    if (!header) return std::nullopt;
    // Keep a borrowed view until the entire header has been validated.
    // Duplicate/invalid cookies must never leave an extra plaintext copy.
    std::optional<std::string_view> found;
    std::size_t begin = 0U;
    while (begin <= header->size()) {
        const auto end = header->find(';', begin);
        auto item = header->substr(begin,
            end == std::string_view::npos ? header->size() - begin : end - begin);
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.remove_prefix(1U);
        const auto equals = item.find('=');
        if (equals != std::string_view::npos && item.substr(0U, equals) == wanted) {
            const auto value = item.substr(equals + 1U);
            const bool safe = !value.empty() && value.size() <= maximum
                && std::ranges::all_of(value, [](char symbol) {
                       return (symbol >= 'A' && symbol <= 'Z') || (symbol >= 'a' && symbol <= 'z')
                           || (symbol >= '0' && symbol <= '9') || symbol == '-' || symbol == '_' || symbol == '.';
                   });
            if (!safe || found) {
                if (malformed) *malformed=true;
                return std::nullopt;
            }
            found = value;
        }
        if (end == std::string_view::npos) break;
        begin = end + 1U;
    }
    return found ? std::optional<std::string>{std::string{*found}}
                 : std::nullopt;
}

[[nodiscard]] foundation::Result<json::object> parseObject(const gateway::HttpRequest& request)
{
    if (request.body().empty() || request.body().size() > kMaximumBody) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument);
    }
    const auto contentType = request.header("content-type");
    // Reject lookalike MIME types such as application/jsonp. Both the
    // compatibility handler and the coroutine handler use this parser.
    if (!contentType || (*contentType != "application/json"
        && !contentType->starts_with("application/json;"))) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument);
    }
    boost::system::error_code parseError;
    auto value = json::parse(request.body(), parseError);
    if (parseError || !value.is_object()) return foundation::fail(foundation::ErrorCode::InvalidArgument);
    return value.as_object();
}

[[nodiscard]] bool onlyFields(const json::object& object,
                              std::initializer_list<std::string_view> allowed)
{
    return std::ranges::all_of(object, [&](const auto& item) {
        return std::ranges::find(allowed, std::string_view{item.key()}) != allowed.end();
    });
}

[[nodiscard]] std::optional<std::string> stringField(
    const json::object& object, std::string_view name, std::size_t maximum)
{
    const auto* value = object.if_contains(name);
    if (value == nullptr || !value->is_string()) return std::nullopt;
    std::string text{value->as_string()};
    if (text.empty() || text.size() > maximum || text.contains('\0')) return std::nullopt;
    return text;
}

[[nodiscard]] bool validTicket(std::string_view value) noexcept
{
    if (value.empty() || value.size() > 256U) return false;
    const auto separator = value.find('.');
    if (separator == std::string_view::npos || separator == 0U
        || separator + 1U >= value.size()
        || value.find('.', separator + 1U) != std::string_view::npos) {
        return false;
    }
    return std::ranges::all_of(value, [](char symbol) {
        return (symbol >= 'A' && symbol <= 'Z')
            || (symbol >= 'a' && symbol <= 'z')
            || (symbol >= '0' && symbol <= '9')
            || symbol == '-' || symbol == '_' || symbol == '.';
    });
}

[[nodiscard]] idp::ClientContext clientContext(const gateway::HttpRequest& request)
{
    idp::ClientContext client;
    client.setRemoteAddress(std::string{request.remoteAddress()});
    if (const auto agent = request.header("user-agent")) {
        client.setUserAgent(std::string{agent->substr(0U, std::min<std::size_t>(agent->size(), 1024U))});
    }
    return client;
}

[[nodiscard]] std::optional<std::string_view> challengeParameter(
    const idp::AuthenticationChallenge& challenge, std::string_view name)
{
    const auto found = challenge.parameters().find(name);
    if (found == challenge.parameters().end()) return std::nullopt;
    return found->second;
}

[[nodiscard]] bool web3Provider(std::string_view provider) noexcept
{
    return provider == "ethereum-wallet" || provider == "farcaster";
}

} // namespace

Web3AuthenticationHttpApi::Web3AuthenticationHttpApi(
    AuthenticationService& authentication, idp::ProviderRegistry& providers,
    session::SessionService& sessions, gateway::TokenBucketRateLimiter& rateLimiter,
    gateway::HttpHandler& fallback,
    session::DelegatedAccessAuthenticator* delegated,
    session::CoroutineSessionIssuer* asyncSessions, Authenticate authenticate)
    : m_authentication(&authentication), m_providers(&providers), m_sessions(&sessions),
      m_delegated(delegated), m_asyncSessions(asyncSessions),
      m_authenticate(std::move(authenticate)),
      m_rateLimiter(&rateLimiter), m_fallback(&fallback) {}

Web3AuthenticationHttpApi::Web3AuthenticationHttpApi(
    AuthenticationService& authentication,idp::ProviderRegistry& providers,
    gateway::TokenBucketRateLimiter& rateLimiter,gateway::HttpHandler& fallback,
    session::CoroutineSessionIssuer& asyncSessions,Authenticate authenticate)
    :m_authentication(&authentication),m_providers(&providers),m_asyncSessions(&asyncSessions),
     m_authenticate(std::move(authenticate)),m_rateLimiter(&rateLimiter),m_fallback(&fallback) {}

gateway::HttpResponse Web3AuthenticationHttpApi::error(
    const foundation::Error& failure, const gateway::HttpRequest& request,
    bool shouldClearState) const
{
    gateway::HttpResponse response{foundation::errorHttpStatus(failure.code()),
        gateway::Headers{{"content-type", "application/json"}},
        foundation::toClientJson(failure, request.correlation().value())};
    secure(response);
    if (shouldClearState) clearState(response);
    return response;
}

gateway::HttpResponse Web3AuthenticationHttpApi::handle(gateway::HttpRequest request)
{
    if (!m_sessions) {
        request.wipeBody();
        request.wipeAuthorizationHeader();
        request.wipeCookieHeader();
        request.wipeTargetQuery();
        return error(foundation::Error{foundation::ErrorCode::Unavailable},request,true);
    }
    if (request.path() == "/auth/web3/handoff"
        && request.method() == gateway::HttpMethod::Post) {
        return issueAuthenticationHandoff(std::move(request));
    }
    if (request.path() == "/auth/web3/handoff/redeem"
        && request.method() == gateway::HttpMethod::Post) {
        return redeemAuthenticationHandoff(std::move(request));
    }
    if (request.path() == "/auth/web3/start" && request.method() == gateway::HttpMethod::Post) {
        return start(std::move(request), false);
    }
    if (request.path() == "/auth/web3/complete" && request.method() == gateway::HttpMethod::Post) {
        return complete(std::move(request), false);
    }
    if (request.path() == "/account/connections/web3/handoff"
        && request.method() == gateway::HttpMethod::Post) {
        return issueConnectionHandoff(std::move(request));
    }
    if (request.path() == "/account/connections/web3/start"
        && request.method() == gateway::HttpMethod::Post) {
        return start(std::move(request), true);
    }
    if (request.path() == "/account/connections/web3/complete"
        && request.method() == gateway::HttpMethod::Post) {
        return complete(std::move(request), true);
    }
    return m_fallback->handle(std::move(request));
}

gateway::HttpResponse Web3AuthenticationHttpApi::issueAuthenticationHandoff(
    gateway::HttpRequest request)
{
    if (!m_rateLimiter->allow("web3-auth-handoff-ip:" + std::string{request.remoteAddress()})) {
        return error(foundation::Error{foundation::ErrorCode::RateLimited}, request);
    }
    auto body = parseObject(request);
    if (!body || !onlyFields(body.value(), {"provider"})) {
        return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request);
    }
    auto providerName = stringField(body.value(), "provider", 64U);
    if (!providerName || *providerName != "ethereum-wallet") {
        return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request);
    }
    auto issued = m_authentication->issueBrowserAuthenticationHandoff(
        idp::ProviderId{*providerName}, request.correlation());
    if (!issued) return error(issued.error(), request);

    json::object payload;
    payload["publisher_ticket"] = issued->publisherTicket().expose();
    payload["redeem_ticket"] = issued->redeemTicket().expose();
    payload["expires_at"] = foundation::toIso8601(issued->expiresAt());
    gateway::HttpResponse response{
        201, gateway::Headers{{"content-type", "application/json"}},
        json::serialize(payload)};
    secure(response);
    return response;
}

gateway::HttpResponse Web3AuthenticationHttpApi::redeemAuthenticationHandoff(
    gateway::HttpRequest request)
{
    if (!m_rateLimiter->allow("web3-auth-redeem-ip:" + std::string{request.remoteAddress()})) {
        return error(foundation::Error{foundation::ErrorCode::RateLimited}, request);
    }
    auto body = parseObject(request);
    if (!body || !onlyFields(body.value(), {"redeem_ticket"})) {
        return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request);
    }
    auto redeemTicket = stringField(body.value(), "redeem_ticket", 256U);
    if (!redeemTicket || !validTicket(*redeemTicket)) {
        return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request);
    }
    auto verified = m_authentication->redeemBrowserAuthenticationHandoff(
        foundation::SecretString{*redeemTicket});
    if (!verified) {
        if (verified.error().code() == foundation::ErrorCode::AuthenticationFailed
            || verified.error().code() == foundation::ErrorCode::NotFound) {
            json::object payload;
            payload["pending"] = true;
            gateway::HttpResponse response{
                202, gateway::Headers{{"content-type", "application/json"}},
                json::serialize(payload)};
            secure(response);
            return response;
        }
        return error(verified.error(), request);
    }
    auto issued = m_sessions->issue(verified.value(), clientContext(request));
    if (!issued) return error(issued.error(), request);

    json::object payload;
    payload["authenticated"] = true;
    payload["identity_id"] = verified->identity().value();
    gateway::HttpResponse response{
        200, gateway::Headers{{"content-type", "application/json"}},
        json::serialize(payload)};
    secure(response);
    response.addHeader("set-cookie", sessionCookie(issued->token().expose(), 8 * 60 * 60));
    return response;
}

gateway::HttpResponse Web3AuthenticationHttpApi::issueConnectionHandoff(
    gateway::HttpRequest request)
{
    if (!m_rateLimiter->allow("web3-handoff-ip:" + std::string{request.remoteAddress()})) {
        return error(foundation::Error{foundation::ErrorCode::RateLimited}, request);
    }
    auto body = parseObject(request);
    if (!body || !onlyFields(body.value(), {"provider"})) {
        return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request);
    }
    auto providerName = stringField(body.value(), "provider", 64U);
    if (!providerName || *providerName != "ethereum-wallet") {
        return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request);
    }
    const idp::ProviderId providerId{*providerName};
    auto* implementation = m_providers->find(providerId);
    if (implementation == nullptr
        || implementation->interactionModel() != idp::InteractionModel::ChallengeResponse) {
        return error(foundation::Error{foundation::ErrorCode::NotFound}, request);
    }
    auto credential = gateway::takeSessionCredential(request);
    if (!credential || !credential->has_value()) {
        return error(foundation::Error{foundation::ErrorCode::AuthenticationRequired}, request);
    }
    auto authenticated = m_sessions->authenticate(
        credential->value(), m_delegated, "account");
    if (!authenticated) return error(authenticated.error(), request);

    auto handoff = m_authentication->issueBrowserConnectionHandoff(
        authenticated->session().identity(), providerId, "/account",
        request.correlation());
    if (!handoff) return error(handoff.error(), request);

    json::object payload;
    payload["handoff_ticket"] = handoff->ticket().expose();
    payload["expires_at"] = foundation::toIso8601(handoff->expiresAt());
    gateway::HttpResponse response{
        201, gateway::Headers{{"content-type", "application/json"}},
        json::serialize(payload)};
    secure(response);
    return response;
}

gateway::HttpResponse Web3AuthenticationHttpApi::start(
    gateway::HttpRequest request, bool connection)
{
    if (!m_rateLimiter->allow("web3-ip:" + std::string{request.remoteAddress()})) {
        return error(foundation::Error{foundation::ErrorCode::RateLimited}, request, true);
    }
    auto body = parseObject(request);
    if (!body || !onlyFields(body.value(),
                             {"provider", "address", "chain_id", "fid", "handoff_ticket"})) {
        return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request, true);
    }
    auto providerName = stringField(body.value(), "provider", 64U);
    auto address = stringField(body.value(), "address", 64U);
    auto chainId = stringField(body.value(), "chain_id", 32U);
    auto fid = stringField(body.value(), "fid", 32U);
    auto handoffTicket = stringField(body.value(), "handoff_ticket", 256U);
    // Present-but-malformed optional parameters are not absent parameters.
    // Never silently discard an invalid handoff ticket or wallet selector.
    if ((body->contains("address") && !address)
        || (body->contains("chain_id") && !chainId)
        || (body->contains("fid") && !fid)
        || (body->contains("handoff_ticket") && !handoffTicket)
        || !providerName || !web3Provider(*providerName)
        || (*providerName == "ethereum-wallet" && (!address || !chainId))
        || (*providerName == "farcaster" && (address.has_value() != fid.has_value() || chainId))
        || (handoffTicket && (*providerName != "ethereum-wallet"
                              || !validTicket(*handoffTicket)))) {
        return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request, true);
    }
    idp::ProviderId providerId{*providerName};
    auto* implementation = m_providers->find(providerId);
    if (implementation == nullptr
        || implementation->interactionModel() != idp::InteractionModel::ChallengeResponse) {
        return error(foundation::Error{foundation::ErrorCode::NotFound}, request, true);
    }
    std::optional<identity::core::IdentityId> connectionTarget;
    if (connection) {
        if (handoffTicket) {
            auto target = m_authentication->consumeBrowserConnectionHandoff(
                foundation::SecretString{*handoffTicket});
            if (!target || target->providerId != providerId || target->returnTarget != "/account") {
                return error(target
                    ? foundation::Error{foundation::ErrorCode::AuthenticationFailed}
                    : target.error(), request, true);
            }
            connectionTarget.emplace(std::move(target->identity));
        } else {
            auto credential = gateway::takeSessionCredential(request);
            if (!credential || !credential->has_value()) {
                return error(foundation::Error{foundation::ErrorCode::AuthenticationRequired},
                             request, true);
            }
            auto authenticated = m_sessions->authenticate(
                credential->value(), m_delegated, "account");
            if (!authenticated) return error(authenticated.error(), request, true);
            connectionTarget.emplace(authenticated->session().identity());
        }
    }
    auto bindingToken = security::randomTokenBase64Url(32U);
    if (!bindingToken) return error(bindingToken.error(), request, true);
    auto binding = security::sha256(bindingToken.value());
    if (!binding) return error(binding.error(), request, true);

    idp::AuthenticationRequest authenticationRequest{providerId, clientContext(request)};
    authenticationRequest.setRequestedAssurance(idp::AssuranceLevel::Ial1);
    if (address) authenticationRequest.setParameter("address", *address);
    if (chainId) authenticationRequest.setParameter("chain_id", *chainId);
    if (fid) {
        authenticationRequest.setParameter("fid", *fid);
    }
    auto started = connection
        ? m_authentication->beginConnection(authenticationRequest, binding.value(),
                                             request.correlation(), *connectionTarget)
        : m_authentication->begin(authenticationRequest, binding.value(), request.correlation());
    if (!started) return error(started.error(), request, true);
    const auto message = challengeParameter(started->challenge(), "message");
    if ((message && (message->empty() || message->size() > 8192U))
        || (!message && *providerName != "farcaster")) {
        return error(foundation::Error{foundation::ErrorCode::Internal}, request, true);
    }

    json::object payload;
    payload["provider"] = *providerName;
    payload["challenge_id"] = started->challenge().id().value();
    if (message) payload["message"] = *message;
    payload["expires_at"] = foundation::toIso8601(started->challenge().expiresAt());
    if (const auto value = challengeParameter(started->challenge(), "address")) payload["address"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "fid")) payload["fid"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "chain_id")) payload["chain_id"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "nonce")) payload["nonce"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "domain")) payload["domain"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "uri")) payload["uri"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "statement")) payload["statement"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "resource_prefix")) payload["resource_prefix"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "signer_kind")) payload["signer_kind"] = *value;
    gateway::HttpResponse response{200, gateway::Headers{{"content-type", "application/json"}},
                                   json::serialize(payload)};
    secure(response);
    response.addHeader("set-cookie", cookie(kContinuationCookie, started->continuationToken().expose(), 600));
    response.addHeader("set-cookie", cookie(kBindingCookie, bindingToken.value(), 600));
    response.addHeader("set-cookie", cookie(kTransactionCookie, started->transactionId().value(), 600));
    response.addHeader("set-cookie", cookie(kChallengeCookie, started->challenge().id().value(), 600));
    if (connection) {
        response.addHeader("set-cookie", cookie(kModeCookie, "link", 600));
    } else if (handoffTicket) {
        response.addHeader("set-cookie",
                           cookie(kAuthenticationHandoffCookie, *handoffTicket, 180));
    }
    return response;
}

gateway::HttpResponse Web3AuthenticationHttpApi::complete(
    gateway::HttpRequest request, bool connection)
{
    if (!m_rateLimiter->allow("web3-ip:" + std::string{request.remoteAddress()})) {
        return error(foundation::Error{foundation::ErrorCode::RateLimited}, request, true);
    }
    auto body = parseObject(request);
    if (!body || !onlyFields(body.value(), {"message", "signature", "display_name",
                                                  "preferred_username", "picture_url"})) {
        return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request, true);
    }
    auto message = stringField(body.value(), "message", 8192U);
    auto signature = stringField(body.value(), "signature", 8192U);
    auto displayName = presentation::presentationText(
        stringField(body.value(), "display_name", 256U), 256U);
    auto preferredUsername = presentation::presentationText(
        stringField(body.value(), "preferred_username", 128U), 128U);
    auto pictureUrl = presentation::presentationPictureUrl(
        stringField(body.value(), "picture_url", 2048U));
    const auto continuation = cookieValue(request, kContinuationCookie, 256U);
    const auto bindingToken = cookieValue(request, kBindingCookie, 256U);
    const auto transaction = cookieValue(request, kTransactionCookie, 256U);
    const auto challenge = cookieValue(request, kChallengeCookie, 512U);
    const auto mode = cookieValue(request, kModeCookie, 16U);
    const auto authenticationHandoff =
        cookieValue(request, kAuthenticationHandoffCookie, 256U);
    if (!message || !signature || !continuation || !bindingToken || !transaction || !challenge
        || (connection && (!mode || *mode != "link")) || (!connection && mode.has_value())) {
        return error(foundation::Error{foundation::ErrorCode::AuthenticationFailed}, request, true);
    }
    auto binding = security::sha256(*bindingToken);
    if (!binding) return error(binding.error(), request, true);
    idp::AuthenticationResponse authenticationResponse{idp::ChallengeId{*challenge}, clientContext(request)};
    authenticationResponse.setParameter("message", idp::CredentialValue{std::move(*message)});
    authenticationResponse.setParameter("signature", idp::CredentialValue{std::move(*signature)});
    if (connection) {
        auto connected = m_authentication->completeConnection(
            idp::TransactionId{*transaction}, foundation::SecretString{*continuation},
            binding.value(), authenticationResponse);
        if (!connected) return error(connected.error(), request, true);
        static_cast<void>(m_authentication->updateConnectionPresentation(
            connected.value(), displayName, preferredUsername, pictureUrl));
        json::object payload;
        payload["connected"] = true;
        payload["provider"] = connected->providerId().value();
        payload["subject"] = connected->subject().value();
        gateway::HttpResponse response{
            200, gateway::Headers{{"content-type", "application/json"}},
            json::serialize(payload)};
        secure(response);
        clearState(response);
        return response;
    }
    auto verified = m_authentication->complete(
        idp::TransactionId{*transaction}, foundation::SecretString{*continuation},
        binding.value(), authenticationResponse);
    if (!verified) return error(verified.error(), request, true);
    static_cast<void>(m_authentication->updateConnectionPresentation(
        identity::core::ExternalIdentityRef{
            verified->outcome().provider(), verified->outcome().subject()},
        displayName, preferredUsername, pictureUrl));
    if (authenticationHandoff) {
        auto published = m_authentication->publishBrowserAuthenticationHandoff(
            foundation::SecretString{*authenticationHandoff}, verified.value());
        if (!published) return error(published.error(), request, true);
        json::object payload;
        payload["published"] = true;
        payload["provider"] = verified->outcome().provider().value();
        gateway::HttpResponse response{
            200, gateway::Headers{{"content-type", "application/json"}},
            json::serialize(payload)};
        secure(response);
        clearState(response);
        return response;
    }
    auto issued = m_sessions->issue(verified.value(), clientContext(request));
    if (!issued) return error(issued.error(), request, true);
    json::object payload;
    payload["authenticated"] = true;
    payload["identity_id"] = verified->identity().value();
    gateway::HttpResponse response{200, gateway::Headers{{"content-type", "application/json"}},
                                   json::serialize(payload)};
    secure(response);
    clearState(response);
    response.addHeader("set-cookie", sessionCookie(issued->token().expose(), 8 * 60 * 60));
    return response;
}

// Request-scoped native capability covers wallet login and mobile login
// handoff; connection routes still require their native dependencies.
// An unrelated downstream request is native only when the next handler also
// explicitly advertises native support for that same request.

bool Web3AuthenticationHttpApi::nativeEnabledFor(
    const gateway::HttpRequest& request) const noexcept
{
    const auto path = request.path();
    if (path == "/auth/web3/start" || path == "/auth/web3/complete"
        || path == "/auth/web3/handoff" || path == "/auth/web3/handoff/redeem") {
        return request.method() == gateway::HttpMethod::Post
            && m_asyncSessions != nullptr
            && m_authentication->nativeCanonicalCompletionEnabled();
    }
    if (path=="/account/connections/web3/start" || path=="/account/connections/web3/handoff"
        || path=="/account/connections/web3/complete") {
        return request.method()==gateway::HttpMethod::Post
            && m_authentication->nativeConnectionCompletionEnabled()
            && static_cast<bool>(m_authenticate);
    }
    if (path.starts_with("/auth/web3/")
        || path.starts_with("/account/connections/web3/")) return false;
    auto* native = dynamic_cast<gateway::http::CoroutineHttpHandler*>(m_fallback);
    return native != nullptr && native->nativeEnabledFor(request);
}

boost::asio::awaitable<gateway::HttpResponse>
Web3AuthenticationHttpApi::handleAsync(gateway::HttpRequest request)
{
    const auto path = request.path();
    const auto method = request.method();
    if (path == "/auth/web3/handoff" && method == gateway::HttpMethod::Post)
        co_return co_await issueAuthenticationHandoffAsync(std::move(request));
    if (path == "/auth/web3/handoff/redeem" && method == gateway::HttpMethod::Post)
        co_return co_await redeemAuthenticationHandoffAsync(std::move(request));
    if (path == "/auth/web3/start" && method == gateway::HttpMethod::Post)
        co_return co_await startAsync(std::move(request), false);
    if (path == "/auth/web3/complete" && method == gateway::HttpMethod::Post)
        co_return co_await completeAsync(std::move(request), false);
    if (path=="/account/connections/web3/handoff" && method==gateway::HttpMethod::Post)
        co_return co_await issueConnectionHandoffAsync(std::move(request));
    if (path == "/account/connections/web3/start"
        && method == gateway::HttpMethod::Post)
        co_return co_await startAsync(std::move(request), true);
    if (path == "/account/connections/web3/complete"
        && method == gateway::HttpMethod::Post)
        co_return co_await completeAsync(std::move(request), true);
    // Unsupported connection handoff routes must never fall back on the reactor.
    if (path.starts_with("/auth/web3/")
        || path.starts_with("/account/connections/web3/")) {
        co_return error(
            foundation::Error{foundation::ErrorCode::Unavailable}, request, true);
    }
    // A coroutine-capable downstream handler may have disabled its native
    // path because its persistence dependencies are not yet asynchronous.
    // Do not bypass that capability guard when chaining HTTP middleware.
    if (auto* native = dynamic_cast<gateway::http::CoroutineHttpHandler*>(m_fallback);
        native != nullptr && native->nativeEnabledFor(request)) {
        co_return co_await native->handleAsync(std::move(request));
    }
    co_return error(foundation::Error{foundation::ErrorCode::Unavailable},
                    request);
}

boost::asio::awaitable<gateway::HttpResponse>
Web3AuthenticationHttpApi::issueAuthenticationHandoffAsync(
    gateway::HttpRequest request)
{
    SensitiveWeb3RequestGuard wipeRequestOnExit{request};
    if (!nativeEnabledFor(request)) co_return error(foundation::Error{foundation::ErrorCode::Unavailable},request);
    if (!m_rateLimiter->allow("web3-auth-handoff-ip:" + std::string{request.remoteAddress()})) {
        co_return error(foundation::Error{foundation::ErrorCode::RateLimited}, request);
    }
    auto body = parseObject(request);
    SensitiveWeb3ParsedGuard wipeParsedOnExit{body ? &body.value() : nullptr};
    if (!body || !onlyFields(body.value(), {"provider"})) {
        co_return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request);
    }
    auto providerName = stringField(body.value(), "provider", 64U);
    if (!providerName || *providerName != "ethereum-wallet") {
        co_return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request);
    }
    wipeParsedOnExit.wipe(); wipeRequestOnExit.wipe();
    auto issued = co_await m_authentication->issueBrowserAuthenticationHandoffAsync(
        idp::ProviderId{*providerName}, request.correlation());
    if (!issued) co_return error(issued.error(), request);

    json::object payload;
    payload["publisher_ticket"] = issued->publisherTicket().expose();
    payload["redeem_ticket"] = issued->redeemTicket().expose();
    payload["expires_at"] = foundation::toIso8601(issued->expiresAt());
    gateway::HttpResponse response{
        201, gateway::Headers{{"content-type", "application/json"}},
        json::serialize(payload)};
    secure(response);
    co_return response;
}

boost::asio::awaitable<gateway::HttpResponse>
Web3AuthenticationHttpApi::redeemAuthenticationHandoffAsync(
    gateway::HttpRequest request)
{
    SensitiveWeb3RequestGuard wipeRequestOnExit{request};
    if (!nativeEnabledFor(request)) co_return error(foundation::Error{foundation::ErrorCode::Unavailable},request);
    if (!m_rateLimiter->allow("web3-auth-redeem-ip:" + std::string{request.remoteAddress()})) {
        co_return error(foundation::Error{foundation::ErrorCode::RateLimited}, request);
    }
    auto body = parseObject(request);
    SensitiveWeb3ParsedGuard wipeParsedOnExit{body ? &body.value() : nullptr};
    if (!body || !onlyFields(body.value(), {"redeem_ticket"})) {
        co_return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request);
    }
    auto redeemTicket = stringField(body.value(), "redeem_ticket", 256U);
    SensitiveWeb3CopyGuard wipeTicketOnExit{redeemTicket};
    if (!redeemTicket || !validTicket(*redeemTicket)) {
        co_return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request);
    }
    foundation::SecretString ticket{std::move(*redeemTicket)};
    auto client=clientContext(request);
    wipeTicketOnExit.wipe(); wipeParsedOnExit.wipe(); wipeRequestOnExit.wipe();
    auto verified = co_await m_authentication->redeemBrowserAuthenticationHandoffAsync(std::move(ticket));
    if (!verified) {
        if (verified.error().code() == foundation::ErrorCode::AuthenticationFailed
            || verified.error().code() == foundation::ErrorCode::NotFound) {
            json::object payload;
            payload["pending"] = true;
            gateway::HttpResponse response{
                202, gateway::Headers{{"content-type", "application/json"}},
                json::serialize(payload)};
            secure(response);
            co_return response;
        }
        co_return error(verified.error(), request);
    }
    auto issued = co_await m_asyncSessions->issueAsync(verified.value(),std::move(client));
    if (!issued) co_return error(issued.error(), request);
    if (!validSessionCredential(issued->id.value()) || !validSessionCredential(issued->token.expose()))
        co_return error(foundation::Error{foundation::ErrorCode::Internal},request);

    json::object payload;
    payload["authenticated"] = true;
    payload["identity_id"] = verified->identity().value();
    gateway::HttpResponse response{
        200, gateway::Headers{{"content-type", "application/json"}},
        json::serialize(payload)};
    secure(response);
    response.addHeader("set-cookie", sessionCookie(issued->token.expose(), 8 * 60 * 60));
    co_return response;
}

boost::asio::awaitable<gateway::HttpResponse>
Web3AuthenticationHttpApi::issueConnectionHandoffAsync(gateway::HttpRequest request)
{
    SensitiveWeb3RequestGuard wipeRequestOnExit{request};
    if (!nativeEnabledFor(request))
        co_return error(foundation::Error{foundation::ErrorCode::Unavailable},request);
    if (!m_rateLimiter->allow("web3-handoff-ip:"+std::string{request.remoteAddress()}))
        co_return error(foundation::Error{foundation::ErrorCode::RateLimited},request);
    auto body=parseObject(request);
    SensitiveWeb3ParsedGuard wipeParsedOnExit{body ? &body.value() : nullptr};
    if (!body || !onlyFields(body.value(),{"provider"}))
        co_return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),request);
    auto providerName=stringField(body.value(),"provider",64U);
    if (!providerName || *providerName!="ethereum-wallet")
        co_return error(foundation::Error{foundation::ErrorCode::InvalidArgument},request);
    const idp::ProviderId providerId{*providerName};
    auto* implementation=m_providers->find(providerId);
    if (!implementation || implementation->interactionModel()!=idp::InteractionModel::ChallengeResponse)
        co_return error(foundation::Error{foundation::ErrorCode::NotFound},request);
    auto credential=gateway::takeSessionCredential(request);
    if (!credential || !credential->has_value())
        co_return error(foundation::Error{foundation::ErrorCode::AuthenticationRequired},request);
    wipeParsedOnExit.wipe(); wipeRequestOnExit.wipe();
    auto actor=co_await m_authenticate(std::move(credential->value()));
    if (!actor) co_return error(actor.error(),request);
    auto handoff=co_await m_authentication->issueBrowserConnectionHandoffAsync(
        actor->identity(),providerId,"/account",request.correlation(),idp::InteractionModel::ChallengeResponse);
    if (!handoff) co_return error(handoff.error(),request);
    json::object payload;
    payload["handoff_ticket"]=handoff->ticket().expose();
    payload["expires_at"]=foundation::toIso8601(handoff->expiresAt());
    gateway::HttpResponse response{201,gateway::Headers{{"content-type","application/json"}},json::serialize(payload)};
    secure(response);
    co_return response;
}

boost::asio::awaitable<gateway::HttpResponse> Web3AuthenticationHttpApi::startAsync(
    gateway::HttpRequest request, bool connection)
{
    SensitiveWeb3RequestGuard wipeRequestOnExit{request};
    // The native route must never call synchronous session authentication or
    // one-time browser-handoff storage on a handler executor. Connection
    // ceremonies remain on the legacy compatibility route until both have
    // native persistence capabilities.
    if (!m_rateLimiter->allow("web3-ip:" + std::string{request.remoteAddress()})) {
        co_return error(foundation::Error{foundation::ErrorCode::RateLimited}, request, true);
    }
    if (!nativeEnabledFor(request)) {
        co_return error(foundation::Error{foundation::ErrorCode::Unavailable},
                        request, true);
    }
    auto body = parseObject(request);
    SensitiveWeb3ParsedGuard wipeParsedOnExit{body ? &body.value() : nullptr};
    if (!body || !onlyFields(body.value(),
                             {"provider", "address", "chain_id", "fid", "handoff_ticket"})) {
        co_return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request, true);
    }
    auto providerName = stringField(body.value(), "provider", 64U);
    auto address = stringField(body.value(), "address", 64U);
    auto chainId = stringField(body.value(), "chain_id", 32U);
    auto fid = stringField(body.value(), "fid", 32U);
    auto handoffTicket = stringField(body.value(), "handoff_ticket", 256U);
    SensitiveWeb3CopyGuard wipeTicketOnExit{handoffTicket};
    // Present-but-malformed optional parameters are not absent parameters.
    // Never silently discard an invalid handoff ticket or wallet selector.
    if ((body->contains("address") && !address)
        || (body->contains("chain_id") && !chainId)
        || (body->contains("fid") && !fid)
        || (body->contains("handoff_ticket") && !handoffTicket)
        || !providerName || !web3Provider(*providerName)
        || (*providerName == "ethereum-wallet" && (!address || !chainId))
        || (*providerName == "farcaster" && (address.has_value() != fid.has_value() || chainId))
        || (handoffTicket && (*providerName != "ethereum-wallet"
                              || !validTicket(*handoffTicket)))) {
        co_return error(foundation::Error{foundation::ErrorCode::InvalidArgument}, request, true);
    }
    idp::ProviderId providerId{*providerName};
    auto* implementation = m_providers->find(providerId);
    if (implementation == nullptr
        || implementation->interactionModel() != idp::InteractionModel::ChallengeResponse) {
        co_return error(foundation::Error{foundation::ErrorCode::NotFound}, request, true);
    }
    // Connection tickets and login publisher tickets have different
    // purposes. Only the server's consumed transaction selects the owner.
    std::optional<foundation::SecretString> publisherTicket;
    if (handoffTicket) publisherTicket.emplace(std::move(*handoffTicket));
    std::optional<foundation::SecretString> actorToken;
    if (connection && !publisherTicket) {
        auto credential=gateway::takeSessionCredential(request);
        if (!credential || !credential->has_value())
            co_return error(foundation::Error{foundation::ErrorCode::AuthenticationRequired},request,true);
        actorToken.emplace(std::move(credential->value()));
    }
    wipeTicketOnExit.wipe();
    auto bindingToken = security::randomTokenBase64Url(32U);
    if (!bindingToken) co_return error(bindingToken.error(), request, true);
    foundation::SecretString bindingSecret{std::move(bindingToken).value()};
    auto binding = security::sha256(bindingSecret.expose());
    if (!binding) co_return error(binding.error(), request, true);

    idp::AuthenticationRequest authenticationRequest{providerId, clientContext(request)};
    authenticationRequest.setRequestedAssurance(idp::AssuranceLevel::Ial1);
    if (address) authenticationRequest.setParameter("address", *address);
    if (chainId) authenticationRequest.setParameter("chain_id", *chainId);
    if (fid) {
        authenticationRequest.setParameter("fid", *fid);
    }
    // The asynchronous coordinator now owns these parameters and context.
    // Scrub rejected browser tickets and raw cookies before suspending.
    wipeParsedOnExit.wipe();
    wipeRequestOnExit.wipe();
    std::optional<identity::core::IdentityId> connectionTarget;
    if (connection) {
        if (publisherTicket) {
            auto target=co_await m_authentication->consumeBrowserConnectionHandoffAsync(
                std::move(*publisherTicket),idp::InteractionModel::ChallengeResponse);
            publisherTicket.reset();
            if (!target || target->providerId!=providerId || target->returnTarget!="/account")
                co_return error(target ? foundation::Error{foundation::ErrorCode::AuthenticationFailed}
                    : target.error(),request,true);
            connectionTarget.emplace(std::move(target->identity));
        } else {
            auto actor=co_await m_authenticate(std::move(*actorToken));
            if (!actor) co_return error(actor.error(),request,true);
            connectionTarget.emplace(actor->identity());
        }
    }
    foundation::Result<AuthenticationStart> started=foundation::fail(foundation::ErrorCode::Unavailable);
    if (connectionTarget)
        started=co_await m_authentication->beginConnectionAsync(
            std::move(authenticationRequest),binding.value(),request.correlation(),std::move(*connectionTarget));
    else
        started=co_await m_authentication->beginAsync(
            std::move(authenticationRequest),binding.value(),request.correlation());
    if (!started) co_return error(started.error(), request, true);
    const auto message = challengeParameter(started->challenge(), "message");
    if ((message && (message->empty() || message->size() > 8192U))
        || (!message && *providerName != "farcaster")) {
        co_return error(foundation::Error{foundation::ErrorCode::Internal}, request, true);
    }

    json::object payload;
    payload["provider"] = *providerName;
    payload["challenge_id"] = started->challenge().id().value();
    if (message) payload["message"] = *message;
    payload["expires_at"] = foundation::toIso8601(started->challenge().expiresAt());
    if (const auto value = challengeParameter(started->challenge(), "address")) payload["address"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "fid")) payload["fid"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "chain_id")) payload["chain_id"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "nonce")) payload["nonce"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "domain")) payload["domain"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "uri")) payload["uri"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "statement")) payload["statement"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "resource_prefix")) payload["resource_prefix"] = *value;
    if (const auto value = challengeParameter(started->challenge(), "signer_kind")) payload["signer_kind"] = *value;
    gateway::HttpResponse response{200, gateway::Headers{{"content-type", "application/json"}},
                                   json::serialize(payload)};
    secure(response);
    response.addHeader("set-cookie", cookie(kContinuationCookie, started->continuationToken().expose(), 600));
    response.addHeader("set-cookie", cookie(kBindingCookie, bindingSecret.expose(), 600));
    response.addHeader("set-cookie", cookie(kTransactionCookie, started->transactionId().value(), 600));
    response.addHeader("set-cookie", cookie(kChallengeCookie, started->challenge().id().value(), 600));
    // Clear stale link and publisher cookies even for ordinary login.
    response.addHeader("set-cookie",connection ? cookie(kModeCookie,"link",600) : cookie(kModeCookie,"",0));
    response.addHeader("set-cookie",publisherTicket
        ? cookie(kAuthenticationHandoffCookie,publisherTicket->expose(),180)
        : cookie(kAuthenticationHandoffCookie,"",0));
    co_return response;
}

boost::asio::awaitable<gateway::HttpResponse> Web3AuthenticationHttpApi::completeAsync(
    gateway::HttpRequest request, bool connection)
{
    SensitiveWeb3RequestGuard wipeRequestOnExit{request};
    // Reject unsupported session/handoff operations before consuming the
    // one-time proof. No blocking session repository is allowed here.
    if (!m_rateLimiter->allow("web3-ip:" + std::string{request.remoteAddress()})) {
        co_return error(foundation::Error{foundation::ErrorCode::RateLimited}, request, true);
    }
    if (!nativeEnabledFor(request)) {
        co_return error(foundation::Error{foundation::ErrorCode::Unavailable},
                        request, true);
    }
    auto body = parseObject(request);
    SensitiveWeb3ParsedGuard wipeParsedOnExit{body ? &body.value() : nullptr};
    if (!body || !onlyFields(body.value(), {"message", "signature", "display_name",
                                                  "preferred_username", "picture_url"})) {
        co_return error(body ? foundation::Error{foundation::ErrorCode::InvalidArgument} : body.error(),
                     request, true);
    }
    // These values are unverified presentation only, just as in legacy
    // Web3. Never place them in the provider proof or trust decision.
    auto displayName=presentation::presentationText(stringField(body.value(),"display_name",256U),256U);
    auto preferredUsername=presentation::presentationText(stringField(body.value(),"preferred_username",128U),128U);
    auto pictureUrl=presentation::presentationPictureUrl(stringField(body.value(),"picture_url",2048U));
    auto message = stringField(body.value(), "message", 8192U);
    SensitiveWeb3CopyGuard wipeMessageOnExit{message};
    auto signature = stringField(body.value(), "signature", 8192U);
    SensitiveWeb3CopyGuard wipeSignatureOnExit{signature};
    auto continuation = cookieValue(request, kContinuationCookie, 256U);
    SensitiveWeb3CopyGuard wipeContinuationOnExit{continuation};
    auto bindingToken = cookieValue(request, kBindingCookie, 256U);
    SensitiveWeb3CopyGuard wipeBindingOnExit{bindingToken};
    auto transaction = cookieValue(request, kTransactionCookie, 256U);
    SensitiveWeb3CopyGuard wipeTransactionOnExit{transaction};
    auto challenge = cookieValue(request, kChallengeCookie, 512U);
    SensitiveWeb3CopyGuard wipeChallengeOnExit{challenge};
    bool malformedMode=false;
    auto mode = cookieValue(request, kModeCookie, 16U,&malformedMode);
    SensitiveWeb3CopyGuard wipeModeOnExit{mode};
    auto authenticationHandoff =
        cookieValue(request, kAuthenticationHandoffCookie, 256U,&malformedMode);
    SensitiveWeb3CopyGuard wipeHandoffOnExit{authenticationHandoff};
    if (malformedMode) co_return error(foundation::Error{foundation::ErrorCode::AuthenticationFailed},request,true);
    std::optional<foundation::SecretString> publisherTicket;
    if (authenticationHandoff) {
        if (connection || !validTicket(*authenticationHandoff))
            co_return error(foundation::Error{foundation::ErrorCode::InvalidArgument},request,true);
        publisherTicket.emplace(std::move(*authenticationHandoff));
    }
    if (!message || !signature || !continuation || !bindingToken || !transaction || !challenge
        || (connection && (!mode || *mode != "link")) || (!connection && mode.has_value())) {
        co_return error(foundation::Error{foundation::ErrorCode::AuthenticationFailed}, request, true);
    }
    auto binding = security::sha256(*bindingToken);
    if (!binding) co_return error(binding.error(), request, true);

    // Transfer the one-time continuation into its wiping owner before any
    // suspension. Native provider verification owns the signature/message;
    // no plain text copy or raw Cookie header may outlive this boundary.
    foundation::SecretString continuationSecret{std::move(*continuation)};
    idp::TransactionId transactionId{std::move(*transaction)};
    idp::ChallengeId challengeId{std::move(*challenge)};
    idp::ClientContext client = clientContext(request);
    idp::AuthenticationResponse authenticationResponse{
        std::move(challengeId), client};
    authenticationResponse.setParameter(
        "message", idp::CredentialValue{std::move(*message)});
    authenticationResponse.setParameter(
        "signature", idp::CredentialValue{std::move(*signature)});

    wipeParsedOnExit.wipe();
    wipeRequestOnExit.wipe();
    wipeMessageOnExit.wipe();
    wipeSignatureOnExit.wipe();
    wipeContinuationOnExit.wipe();
    wipeBindingOnExit.wipe();
    wipeTransactionOnExit.wipe();
    wipeChallengeOnExit.wipe();
    wipeModeOnExit.wipe();
    wipeHandoffOnExit.wipe();

    if (connection) {
        auto connected=co_await m_authentication->completeConnectionAsync(
            std::move(transactionId),std::move(continuationSecret),binding.value(),
            std::move(authenticationResponse),AuthenticationService::ConnectionPresentation{
                std::move(displayName),std::move(preferredUsername),std::move(pictureUrl)});
        if (!connected) co_return error(connected.error(),request,true);
        json::object payload{{"connected",true},{"provider",connected->providerId().value()},
            {"subject",connected->subject().value()}};
        gateway::HttpResponse response{200,gateway::Headers{{"content-type","application/json"}},json::serialize(payload)};
        secure(response);
        clearState(response);
        co_return response;
    }
    auto verified = co_await m_authentication->completeAsync(
        std::move(transactionId), std::move(continuationSecret),
        binding.value(), std::move(authenticationResponse));
    if (!verified) co_return error(verified.error(), request, true);
    if (displayName || preferredUsername || pictureUrl) {
        // Preserve the legacy best-effort presentation behavior, but
        // never update a link that changed owners during verification.
        static_cast<void>(co_await m_authentication->updateConnectionPresentationAsync(
            verified->identity(),identity::core::ExternalIdentityRef{
                verified->outcome().provider(),verified->outcome().subject(),
                std::move(displayName),std::move(preferredUsername),std::move(pictureUrl)}));
    }
    if (publisherTicket) {
        const std::string provider{verified->outcome().provider().value()};
        auto published=co_await m_authentication->publishBrowserAuthenticationHandoffAsync(
            std::move(*publisherTicket),std::move(verified).value());
        if (!published) co_return error(published.error(),request,true);
        json::object payload;
        payload["published"]=true;
        payload["provider"]=provider;
        gateway::HttpResponse response{200,gateway::Headers{{"content-type","application/json"}},
            json::serialize(payload)};
        secure(response);
        clearState(response);
        co_return response;
    }
    auto issued = co_await m_asyncSessions->issueAsync(
        verified.value(), std::move(client));
    if (!issued) co_return error(issued.error(), request, true);
    if (!validSessionCredential(issued->id.value())
        || !validSessionCredential(issued->token.expose())) {
        // An invalid injected issuer must not construct response headers.
        co_return error(foundation::Error{foundation::ErrorCode::Internal},
                        request, true);
    }
    json::object payload;
    payload["authenticated"] = true;
    payload["identity_id"] = verified->identity().value();
    gateway::HttpResponse response{200, gateway::Headers{{"content-type", "application/json"}},
                                   json::serialize(payload)};
    secure(response);
    clearState(response);
    response.addHeader("set-cookie", sessionCookie(issued->token.expose(), 8 * 60 * 60));
    co_return response;
}

} // namespace openproof::authentication::http
