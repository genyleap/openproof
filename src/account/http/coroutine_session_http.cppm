/*!
 * @file        src/account/http/coroutine_session_http.cppm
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

module;

// Provider-neutral coroutine HTTP entry for account session, profile and
// connection management. Native disconnection is an atomic storage operation.
// Unmigrated capabilities remain explicitly separate.
// Native callbacks can be bound to any real asynchronous session repository:
// this contract never imports PostgreSQL, a vendor, or an operator product.
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

#include <functional>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

export module openproof.account.http.native_session;

import openproof.account;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::account::http {

class CoroutineAccountSessionAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    using List = std::function<boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>(
            identity::core::IdentityId)>;
    using RevokeOwned = std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, session::SessionId)>;
    using ReadProfile = std::function<boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>(
            identity::core::IdentityId)>;
    // Explicit owner echo makes accidental cross-identity callback results
    // fail closed before any external account metadata is serialized.
    using ConnectionList = std::pair<identity::core::IdentityId,
        std::vector<identity::core::ExternalIdentityRef>>;
    using ReadConnections = std::function<boost::asio::awaitable<
        foundation::Result<ConnectionList>>(identity::core::IdentityId)>;
    using Disconnect = std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, identity::core::ExternalIdentityRef)>;

    using TotpStatus = std::pair<identity::core::IdentityId, std::optional<bool>>;
    using ReadTotpStatus = std::function<boost::asio::awaitable<
        foundation::Result<TotpStatus>>(identity::core::IdentityId)>;

    using PasswordUpgradeStatus = std::pair<identity::core::IdentityId, std::optional<bool>>;
    using ReadPasswordUpgradeStatus = std::function<boost::asio::awaitable<
        foundation::Result<PasswordUpgradeStatus>>(identity::core::IdentityId)>;

    using ConfirmPasswordUpgrade = std::function<boost::asio::awaitable<
        foundation::Result<std::pair<identity::core::IdentityId, bool>>>(
            identity::core::IdentityId, foundation::SecretString)>;

    struct ProfileUpdate final {
        std::optional<std::string> displayName, username, locale, picture, avatarSource;
    };
    using UpdateProfile = std::function<boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>(
            identity::core::IdentityId, ProfileUpdate)>;

    CoroutineAccountSessionAdapter(
        gateway::HttpHandler& legacyAccount,
        gateway::http::CoroutineHttpHandler& asyncFallback,
        gateway::TokenBucketRateLimiter& limiter,
        Authenticate authenticate, List list, RevokeOwned revokeOwned,
        ReadProfile readProfile = {}, ReadConnections readConnections = {},
        ReadTotpStatus readTotpStatus = {}, ReadPasswordUpgradeStatus readPasswordUpgradeStatus = {},
        ConfirmPasswordUpgrade confirmPasswordUpgrade = {}, UpdateProfile updateProfile = {},
        Authenticate authenticateReadBearer = {}, Disconnect disconnect = {});

    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] gateway::HttpResponse handle(
        gateway::HttpRequest request) override;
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
    using Authenticate=CoroutineAccountSessionAdapter::Authenticate;
    using Issue=std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, VerificationPurpose, std::string)>;

    using PublicIssue=std::function<boost::asio::awaitable<foundation::Status>(VerificationPurpose,std::string)>;
    using Signup=std::function<boost::asio::awaitable<foundation::Result<identity::core::IdentityId>>(
        std::string,foundation::SecretString,std::optional<std::string>)>;
    using VerifySignup=std::function<boost::asio::awaitable<foundation::Result<session::CoroutineIssuedSession>>(
        VerificationId,foundation::SecretString,identity::provider::ClientContext)>;
    using ResetPassword=std::function<boost::asio::awaitable<foundation::Status>(
        VerificationId,foundation::SecretString,foundation::SecretString)>;
    using VerifyPhone=std::function<boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>(
        identity::core::IdentityId,VerificationId,foundation::SecretString)>;
    using VerifyEmailChange=std::function<boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>(
        identity::core::IdentityId,VerificationId,foundation::SecretString,std::optional<foundation::SecretString>)>;
    struct TotpCallbacks final {
        using Start=std::tuple<std::string,foundation::SecretString,foundation::Instant,bool>;
        Authenticate authenticate;
        std::function<boost::asio::awaitable<foundation::Result<Start>>(
            identity::core::IdentityId,foundation::SecretString,identity::provider::AssuranceLevel)> begin;
        std::function<boost::asio::awaitable<foundation::Status>(
            identity::core::IdentityId,std::string,foundation::SecretString,identity::provider::AssuranceLevel)> complete;
        std::function<boost::asio::awaitable<foundation::Status>(
            identity::core::IdentityId,foundation::SecretString,identity::provider::AssuranceLevel)> disable;
        [[nodiscard]] explicit operator bool() const noexcept {
            return authenticate && begin && complete && disable;
        }
    };
    CoroutineContactVerificationAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter, Authenticate authenticate, Issue issue,
        PublicIssue publicIssue = {},Signup signup={},VerifySignup verifySignup={},ResetPassword resetPassword={},VerifyPhone verifyPhone={},VerifyEmailChange verifyEmailChange={},TotpCallbacks totp={});
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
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
