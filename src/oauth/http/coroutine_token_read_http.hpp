/*!
 * @file        src/oauth/http/coroutine_token_read_http.hpp
 * @brief       Native OAuth token and grant routes.
 *
 * @details
 * Coordinates token operations, sender constraints and device-flow requests
 * through native callbacks.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <optional>
#include <string>
#include <vector>
#include <utility>
#include <boost/asio/awaitable.hpp>

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.identity.provider;
import openproof.session;
import openproof.token;
import openproof.oauth;

namespace openproof::oauth::http {
// Native OAuth token reads and revocation. All persistence callbacks must use
// native I/O. Client and token secrets are converted to keyed fingerprints.

/** Routes token read operations through the asynchronous handler path. */
class CoroutineTokenReadAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for read access operations. Keep captured dependencies alive through completion. */
    using ReadAccess=std::function<boost::asio::awaitable<foundation::Result<session::DelegatedAccess>>(
        std::string,foundation::Instant*)>;
    /** Callback for introspect access operations. Keep captured dependencies alive through completion. */
    using IntrospectAccess=std::function<boost::asio::awaitable<foundation::Result<std::optional<session::DelegatedAccess>>>(
        std::string,std::string,std::string,foundation::Instant*)>;
    /**
     * Callback for read bearer user info operations. Keep captured dependencies alive through completion.
     */
    using ReadBearerUserInfo=std::function<boost::asio::awaitable<foundation::Result<std::pair<session::DelegatedAccess,std::optional<identity::profile::IdentityProfile>>>>(std::string)>;
    /**
     * Callback for authenticate client operations. Keep captured dependencies alive through completion.
     */
    using AuthenticateClient=std::function<boost::asio::awaitable<foundation::Status>(std::string,std::string)>;
    /** Callback for read profile operations. Keep captured dependencies alive through completion. */
    using ReadProfile=std::function<boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>(
        identity::core::IdentityId)>;
    /** Callback for verify sender operations. Keep captured dependencies alive through completion. */
    using VerifySender=std::function<boost::asio::awaitable<foundation::Status>(
        gateway::HttpRequest&,session::DelegatedSenderConstraint,foundation::SecretString,bool)>;

    /** Callback for revoke operations. Keep captured dependencies alive through completion. */
    using Revoke=std::function<boost::asio::awaitable<foundation::Status>(
        std::string,std::optional<std::string>,std::string)>;
    /** Callback for rotate operations. Keep captured dependencies alive through completion. */
    using Rotate=std::function<boost::asio::awaitable<foundation::Result<std::vector<std::string>>>(
        std::string,std::optional<std::string>,std::string,std::string,std::string,
        std::optional<session::DelegatedSenderConstraint>)>;
    /** Callback for prepare sender operations. Keep captured dependencies alive through completion. */
    using PrepareSender=std::function<boost::asio::awaitable<foundation::Result<
        std::optional<token::SenderConstraint>>>(gateway::HttpRequest&)>;
    /** Callback for exchange code operations. Keep captured dependencies alive through completion. */
    using ExchangeCode=std::function<boost::asio::awaitable<foundation::Result<NativeCodeExchangeResult>>(
        std::string,std::optional<std::string>,std::string,std::string,std::string,
        std::string,std::string,std::string,std::optional<session::DelegatedSenderConstraint>)>;
    /** Callback for issue machine operations. Keep captured dependencies alive through completion. */
    using IssueMachine=std::function<boost::asio::awaitable<foundation::Result<NativeMachineGrantResult>>(
        std::string,std::optional<std::string>,std::optional<std::string>,std::string,
        std::vector<std::string>,std::string,std::string,std::optional<session::DelegatedSenderConstraint>)>;
    /** Callback for poll device operations. Keep captured dependencies alive through completion. */
    using PollDevice=std::function<boost::asio::awaitable<foundation::Result<NativeDevicePollResult>>(
        std::string,std::optional<std::string>,std::string,std::string,std::string,std::string,
        std::optional<session::DelegatedSenderConstraint>)>;
    /** Callback for begin device operations. Keep captured dependencies alive through completion. */
    using BeginDevice=std::function<boost::asio::awaitable<foundation::Status>(
        std::string,std::optional<std::string>,std::string,std::string,
        std::vector<std::string>,std::optional<std::string>)>;
    /**
     * Callback for authenticate browser operations. Keep captured dependencies alive through completion.
     */
    using AuthenticateBrowser=std::function<boost::asio::awaitable<foundation::Result<session::Session>>(foundation::SecretString)>;
    /**
     * Callback for read device approval operations. Keep captured dependencies alive through completion.
     */
    using ReadDeviceApproval=std::function<boost::asio::awaitable<foundation::Result<NativeDeviceApproval>>(
        std::string,identity::core::IdentityId)>;
    /** Callback for decide device operations. Keep captured dependencies alive through completion. */
    using DecideDevice=std::function<boost::asio::awaitable<foundation::Status>(
        std::string,identity::core::IdentityId,session::SessionId,bool,std::string)>;
    /** Context required to poll a device authorization request. */
    struct DevicePollContext final {
        /** Device key for this device poll context. */
        foundation::SecretString deviceKey;
        /** Poll for this device poll context. */
        PollDevice poll;
        /** Begin for this device poll context. */
        BeginDevice begin{};
        /** Verification URI for this device poll context. */
        std::string verificationUri{};
        /** Authenticate for this device poll context. */
        AuthenticateBrowser authenticate{};
        /** Read approval for this device poll context. */
        ReadDeviceApproval readApproval{};
        /** Decide for this device poll context. */
        DecideDevice decide{};
    };
    /** Callback for verify jar operations. */
    using VerifyJar=std::function<foundation::Result<NativeJarAuthorization>(
        std::string_view,std::string_view,foundation::Instant)>;
    /**
     * Callback for push authorization operations. Keep captured dependencies alive through completion.
     */
    using PushAuthorization=std::function<boost::asio::awaitable<foundation::Status>(
        std::string,std::optional<std::string>,std::string,std::optional<AuthorizationRequest>,VerifyJar,bool)>;
    /** Callback for sign response operations. */
    using SignResponse=std::function<foundation::Result<std::string>(const AuthorizationRequest&,bool,std::string_view)>;
    /**
     * Callback for complete authorization operations. Keep captured dependencies alive through completion.
     */
    using CompleteAuthorization=std::function<boost::asio::awaitable<foundation::Result<NativeAuthorizationResult>>(
        std::string,std::optional<std::string>,std::optional<AuthorizationRequest>,identity::core::IdentityId,
        session::SessionId,NativeAuthorizationDecision,std::string,std::string,
        std::function<foundation::Result<std::string>(const AuthorizationRequest&,bool)>)>;
    /** Context for accepting a pushed authorization request. */
    struct ParContext final {
        /** Issuer for this par context. */
        std::string issuer;
        /** Push for this par context. */
        PushAuthorization push;
        /** Complete for this par context. */
        CompleteAuthorization complete{};
        /** Sign for this par context. */
        SignResponse sign{};
    };
    /** Callback for login operations. Keep captured dependencies alive through completion. */
    using Login=std::function<boost::asio::awaitable<foundation::Result<session::CoroutineIssuedSession>>(
        std::string,foundation::SecretString,std::optional<foundation::SecretString>,
        std::optional<foundation::SecretString>,identity::provider::ClientContext,foundation::CorrelationId)>;
    /** Client and request context for exchanging an authorization code. */
    struct CodeExchangeContext final {
        /** Code key for this code exchange context. */
        foundation::SecretString codeKey;
        /** Exchange for this code exchange context. */
        ExchangeCode exchange;
    };
    /**
     * Initialize the coroutine token read adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param tokenKey Token key.
     * @param clientKey Client key.
     * @param access Access.
     * @param client Client context associated with the request.
     * @param profile Profile.
     * @param sender Sender.
     * @param revoke Revoke.
     * @param rotate Rotate.
     * @param prepareSender Prepare sender.
     * @param accessLifetime Access lifetime.
     * @param codeExchange Optional code exchange.
     * @param issueMachine Issue machine.
     * @param devicePoll Optional device poll.
     * @param par Optional par.
     * @param login Login.
     * @param introspectAccess Introspect access.
     * @param bearerUserInfo Bearer user info.
     */
    CoroutineTokenReadAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter,foundation::SecretString tokenKey,
        foundation::SecretString clientKey,ReadAccess access,AuthenticateClient client,
        ReadProfile profile,VerifySender sender,Revoke revoke={},
        Rotate rotate={},PrepareSender prepareSender={},
        foundation::Duration accessLifetime=foundation::Duration{900000},
        std::optional<CodeExchangeContext> codeExchange=std::nullopt,IssueMachine issueMachine={},
        std::optional<DevicePollContext> devicePoll=std::nullopt,
        std::optional<ParContext> par=std::nullopt,Login login={},IntrospectAccess introspectAccess={},ReadBearerUserInfo bearerUserInfo={});
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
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
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> userInfo(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> introspect(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> revoke(gateway::HttpRequest);
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    foundation::SecretString m_tokenKey,m_clientKey;
    ReadAccess m_access;
    AuthenticateClient m_client;
    ReadProfile m_profile;
    VerifySender m_sender;
    Revoke m_revoke;
    Rotate m_rotate;
    PrepareSender m_prepareSender;
    foundation::Duration m_accessLifetime;
    std::optional<CodeExchangeContext> m_codeExchange;
    IssueMachine m_issueMachine;
    std::optional<DevicePollContext> m_devicePoll;
    std::optional<ParContext> m_par;
    Login m_login;
    IntrospectAccess m_introspectAccess;
    ReadBearerUserInfo m_bearerUserInfo;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> loginBrowser(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> authorizeBrowser(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> pushAuthorization(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> deviceBrowser(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> beginDevice(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> pollDevice(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> issueMachine(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> exchangeCode(gateway::HttpRequest);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> refresh(gateway::HttpRequest);
};
}
