/*!
 * @file        src/account/http/coroutine_session_http.hpp
 * @brief       Asynchronous account session routes.
 *
 * @details
 * Connects first-party session operations to native HTTP dispatch.
 *
 * @author      Kambiz Asadzadeh
 * @since       04 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Provider-neutral coroutine HTTP entry for account session, profile and
// connection management. Native disconnection is an atomic storage operation.
// Unmigrated capabilities remain explicitly separate.
// Native callbacks can be bound to any real asynchronous session repository:
// this contract never imports PostgreSQL, a vendor, or an operator product.
#include <boost/asio/awaitable.hpp>

#include <functional>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

import openproof.account;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.identity.provider;
import openproof.session;

namespace openproof::account::http {

/** Routes account session operations through the asynchronous handler path. */
class CoroutineAccountSessionAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for list operations. Keep captured dependencies alive through completion. */
    using List = std::function<boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>(
            identity::core::IdentityId)>;
    /** Callback for revoke owned operations. Keep captured dependencies alive through completion. */
    using RevokeOwned = std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, session::SessionId)>;
    /** Callback for read profile operations. Keep captured dependencies alive through completion. */
    using ReadProfile = std::function<boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>(
            identity::core::IdentityId)>;
    // Explicit owner echo makes accidental cross-identity callback results
    // fail closed before any external account metadata is serialized.
    /** Connection list type used by the coroutine account session adapter interface. */
    using ConnectionList = std::pair<identity::core::IdentityId,
        std::vector<identity::core::ExternalIdentityRef>>;
    /** Callback for read connections operations. Keep captured dependencies alive through completion. */
    using ReadConnections = std::function<boost::asio::awaitable<
        foundation::Result<ConnectionList>>(identity::core::IdentityId)>;
    /** Callback for disconnect operations. Keep captured dependencies alive through completion. */
    using Disconnect = std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, identity::core::ExternalIdentityRef)>;

    /** TOTP status type used by the coroutine account session adapter interface. */
    using TotpStatus = std::pair<identity::core::IdentityId, std::optional<bool>>;
    /** Callback for read TOTP status operations. Keep captured dependencies alive through completion. */
    using ReadTotpStatus = std::function<boost::asio::awaitable<
        foundation::Result<TotpStatus>>(identity::core::IdentityId)>;

    /** Password upgrade status type used by the coroutine account session adapter interface. */
    using PasswordUpgradeStatus = std::pair<identity::core::IdentityId, std::optional<bool>>;
    /**
     * Callback for read password upgrade status operations. Keep captured dependencies alive through completion.
     */
    using ReadPasswordUpgradeStatus = std::function<boost::asio::awaitable<
        foundation::Result<PasswordUpgradeStatus>>(identity::core::IdentityId)>;

    /**
     * Callback for confirm password upgrade operations. Keep captured dependencies alive through completion.
     */
    using ConfirmPasswordUpgrade = std::function<boost::asio::awaitable<
        foundation::Result<std::pair<identity::core::IdentityId, bool>>>(
            identity::core::IdentityId, foundation::SecretString)>;

    /** Requested changes to the current account profile. */
    struct ProfileUpdate final {
        std::optional<std::string> displayName, ///< Name displayed to the account holder.
                                   username, ///< Requested public username.
                                   locale, ///< Preferred locale for presentation.
                                   picture, ///< Requested picture reference.
                                   avatarSource; ///< Selected source of the avatar.
    };
    /** Callback for update profile operations. Keep captured dependencies alive through completion. */
    using UpdateProfile = std::function<boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>(
            identity::core::IdentityId, ProfileUpdate)>;

    /**
     * Initialize the coroutine account session adapter with the supplied dependencies.
     * @param legacyAccount Legacy account. Keep the referenced object alive while in use.
     * @param asyncFallback Asynchronous fallback. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param list List.
     * @param revokeOwned Revoke owned.
     * @param readProfile Read profile.
     * @param readConnections Read connections.
     * @param readTotpStatus Read TOTP status.
     * @param readPasswordUpgradeStatus Read password upgrade status.
     * @param confirmPasswordUpgrade Confirm password upgrade.
     * @param updateProfile Update profile.
     * @param authenticateReadBearer Authenticate read bearer.
     * @param disconnect Disconnect.
     */
    CoroutineAccountSessionAdapter(
        gateway::HttpHandler& legacyAccount,
        gateway::http::CoroutineHttpHandler& asyncFallback,
        gateway::TokenBucketRateLimiter& limiter,
        Authenticate authenticate, List list, RevokeOwned revokeOwned,
        ReadProfile readProfile = {}, ReadConnections readConnections = {},
        ReadTotpStatus readTotpStatus = {}, ReadPasswordUpgradeStatus readPasswordUpgradeStatus = {},
        ConfirmPasswordUpgrade confirmPasswordUpgrade = {}, UpdateProfile updateProfile = {},
        Authenticate authenticateReadBearer = {}, Disconnect disconnect = {});

    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(
        gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> handleAsync(
        gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> securityPage(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> sessionList(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> sessionRevoke(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> profileRead(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> connectionsRead(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> disconnect(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> totpStatusRead(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> passwordUpgradeStatusRead(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> passwordUpgradeConfirm(
        gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> profileUpdate(
        gateway::HttpRequest request);
    [[nodiscard]] static gateway::HttpResponse fail(
        const foundation::Error& failure, const gateway::HttpRequest& request);
    gateway::HttpHandler* m_legacyAccount;
    gateway::http::CoroutineHttpHandler* m_asyncFallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    Authenticate m_authenticate;
    List m_list;
    RevokeOwned m_revokeOwned;
    ReadProfile m_readProfile;
    ReadConnections m_readConnections;
    ReadTotpStatus m_readTotpStatus;
    ReadPasswordUpgradeStatus m_readPasswordUpgradeStatus;
    ConfirmPasswordUpgrade m_confirmPasswordUpgrade;
    UpdateProfile m_updateProfile;
    // Profile presentation, connection management and status reads may use
    // scoped Bearer; password confirmation/session management do not.
    Authenticate m_authenticateReadBearer;
    Disconnect m_disconnect;
};

/** Native contact challenge issuance, independent of session-list opt-ins.
 * The issuer owns durable reservation and delivery compensation.
 */
class CoroutineContactVerificationAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Authenticate type used by the coroutine contact verification adapter interface. */
    using Authenticate=CoroutineAccountSessionAdapter::Authenticate;
    /** Callback for issue operations. Keep captured dependencies alive through completion. */
    using Issue=std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, VerificationPurpose, std::string)>;

    /** Callback for public issue operations. Keep captured dependencies alive through completion. */
    using PublicIssue=std::function<boost::asio::awaitable<foundation::Status>(VerificationPurpose,std::string)>;
    /** Callback for signup operations. Keep captured dependencies alive through completion. */
    using Signup=std::function<boost::asio::awaitable<foundation::Result<identity::core::IdentityId>>(
        std::string,foundation::SecretString,std::optional<std::string>)>;
    /** Callback for verify signup operations. Keep captured dependencies alive through completion. */
    using VerifySignup=std::function<boost::asio::awaitable<foundation::Result<session::CoroutineIssuedSession>>(
        VerificationId,foundation::SecretString,identity::provider::ClientContext)>;
    /** Callback for reset password operations. Keep captured dependencies alive through completion. */
    using ResetPassword=std::function<boost::asio::awaitable<foundation::Status>(
        VerificationId,foundation::SecretString,foundation::SecretString)>;
    /** Callback for verify phone operations. Keep captured dependencies alive through completion. */
    using VerifyPhone=std::function<boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>(
        identity::core::IdentityId,VerificationId,foundation::SecretString)>;
    /**
     * Callback for verify email change operations. Keep captured dependencies alive through completion.
     */
    using VerifyEmailChange=std::function<boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>(
        identity::core::IdentityId,VerificationId,foundation::SecretString,std::optional<foundation::SecretString>)>;
    /** Hooks used to start, complete or cancel authenticator enrollment. */
    struct TotpCallbacks final {
        /** Start type used by the TOTP callbacks interface. */
        using Start=std::tuple<std::string,foundation::SecretString,foundation::Instant,bool>;
        /** Resolve the principal before changing enrollment. */
        Authenticate authenticate;
        /** Start enrollment and return its confirmation context. */
        std::function<boost::asio::awaitable<foundation::Result<Start>>(
            identity::core::IdentityId,foundation::SecretString,identity::provider::AssuranceLevel)> begin;
        /** Verify the submitted proof and finish enrollment. */
        std::function<boost::asio::awaitable<foundation::Status>(
            identity::core::IdentityId,std::string,foundation::SecretString,identity::provider::AssuranceLevel)> complete;
        /** Remove the configured second factor after verification. */
        std::function<boost::asio::awaitable<foundation::Status>(
            identity::core::IdentityId,foundation::SecretString,identity::provider::AssuranceLevel)> disable;
        /** @return True if all four account callbacks are installed. */
        [[nodiscard]] explicit operator bool() const noexcept {
            return authenticate && begin && complete && disable;
        }
    };
    /**
     * Initialize the coroutine contact verification adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param issue Issue.
     * @param publicIssue Public issue.
     * @param signup Signup.
     * @param verifySignup Verify signup.
     * @param resetPassword Reset password.
     * @param verifyPhone Verify phone.
     * @param verifyEmailChange Verify email change.
     * @param totp TOTP.
     */
    CoroutineContactVerificationAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter, Authenticate authenticate, Issue issue,
        PublicIssue publicIssue = {},Signup signup={},VerifySignup verifySignup={},ResetPassword resetPassword={},VerifyPhone verifyPhone={},VerifyEmailChange verifyEmailChange={},TotpCallbacks totp={});
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;
private:
    [[nodiscard]] static gateway::HttpResponse fail(const foundation::Error& failure,
        const gateway::HttpRequest& request);
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    Authenticate m_authenticate;
    Issue m_issue;
    PublicIssue m_publicIssue;
    Signup m_signup;
    VerifySignup m_verifySignup;
    ResetPassword m_resetPassword;
    VerifyPhone m_verifyPhone;
    VerifyEmailChange m_verifyEmailChange;
    TotpCallbacks m_totp;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> manageTotp(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> verifyPhone(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> signupOrVerify(gateway::HttpRequest request);
};

} // namespace openproof::account::http
