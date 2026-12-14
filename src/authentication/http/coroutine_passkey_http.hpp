/*!
 * @file        src/authentication/http/coroutine_passkey_http.hpp
 * @brief       Native passkey HTTP ceremonies.
 *
 * @details
 * Connects WebAuthn operations to asynchronous account and authentication
 * boundaries.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <optional>
#include <vector>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.provider.passkey;
import openproof.session;
import openproof.authentication;

namespace openproof::authentication::http {

/** Adapts the passkey provider to asynchronous authentication exchanges. */
class CoroutinePasskeyProvider final : public identity::provider::AuthenticationProvider,
    public identity::provider::CoroutineAuthenticationProvider {
public:
    /** Callback for verify operations. Keep captured dependencies alive through completion. */
    using Verify=std::function<boost::asio::awaitable<foundation::Result<identity::core::IdentityId>>(
        identity::provider::ChallengeId,::openproof::provider::passkey::AssertionResponse,foundation::Instant)>;
    /**
     * Initialize the coroutine passkey provider with the supplied dependencies.
     * @param config Configuration used to initialize this component. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param verify Verify.
     */
    CoroutinePasskeyProvider(const ::openproof::provider::passkey::PasskeyConfig& config,const foundation::ClockSource& clock,Verify verify);
    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge> beginAuthentication(const identity::provider::AuthenticationRequest&) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome> completeAuthentication(const identity::provider::AuthenticationResponse&) override;
    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::provider::AuthenticationChallenge>> beginAuthenticationAsync(identity::provider::AuthenticationRequest) override;
    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::provider::AuthenticationOutcome>> completeAuthenticationAsync(identity::provider::AuthenticationResponse) override;
private:
    const ::openproof::provider::passkey::PasskeyConfig* m_config;
    const foundation::ClockSource* m_clock;
    Verify m_verify;
};

/** Routes passkey account operations through the asynchronous handler path. */
class CoroutinePasskeyAccountAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate=std::function<boost::asio::awaitable<foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for read operations. Keep captured dependencies alive through completion. */
    using Read=std::function<boost::asio::awaitable<foundation::Result<std::vector<::openproof::provider::passkey::CredentialSummary>>>(
        identity::core::IdentityId,session::SessionId,foundation::Instant,
        std::optional<::openproof::provider::passkey::RegistrationCeremony>)>;
    /** Callback for mutate operations. Keep captured dependencies alive through completion. */
    using Mutate=std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId,session::SessionId,foundation::Instant,std::string,
        std::optional<identity::provider::ChallengeId>,std::optional<::openproof::provider::passkey::PasskeyCredential>)>;
    /**
     * Initialize the coroutine passkey account adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param read Read.
     * @param mutate Mutate.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param issuer Issuer. Keep the referenced object alive while in use.
     */
    CoroutinePasskeyAccountAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter,const foundation::ClockSource& clock,
        const ::openproof::provider::passkey::PasskeyConfig& config,Authenticate authenticate,Read read,Mutate mutate={},
        AuthenticationService* authentication=nullptr,session::CoroutineReplacingSessionIssuer* issuer=nullptr);
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest&) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Incoming HTTP request, passed by value.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Incoming HTTP request, passed by value.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> handleAsync(gateway::HttpRequest request) override;
private:
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    const foundation::ClockSource* m_clock;
    const ::openproof::provider::passkey::PasskeyConfig* m_config;
    Authenticate m_authenticate;
    Read m_read;
    Mutate m_mutate;
    AuthenticationService* m_authentication;
    session::CoroutineReplacingSessionIssuer* m_issuer;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> assertion(gateway::HttpRequest);
};
}
