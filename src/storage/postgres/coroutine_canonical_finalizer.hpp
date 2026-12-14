/*!
 * @file        src/storage/postgres/coroutine_canonical_finalizer.hpp
 * @brief       Native canonical identity finalization.
 *
 * @details
 * Resolves tenant-scoped identity links and coordinates transactional native
 * account and OAuth operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       01 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <string>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

import openproof.administration;
import openproof.application;
import openproof.client;
import openproof.authentication;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.identity.profile;
import openproof.organization;
import openproof.policy;
import openproof.session;
import openproof.oauth;
import openproof.resource;
import openproof.provider.passkey;
import openproof.enterprise.scim;
import openproof.evidence;
import openproof.evidence.verifiers;

namespace openproof::storage::postgres {

namespace async_detail { class AsyncConnection; }

class CoroutineSessionAuthenticator;

/**
 * @brief Native PostgreSQL canonical identity finalizer.
 *
 * This opt-in adapter handles existing, explicitly linked identities only.
 * It denies self-provisioning rather than implicitly creating new identities.
 * A tenant is mandatory and every authorization is scoped to that tenant.
 * The caller must outlive all in-flight coroutines; none of these operations
 * uses a synchronous PostgreSQL repository on the Asio reactor.
 */
class CoroutinePostgresCanonicalFinalizer final
    : public authentication::CoroutineCanonicalIdentityFinalizer,
      private policy::AuthorizationContextSource {
public:
    /**
     * Construct the coroutine postgres canonical finalizer from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param organization Organization defining the tenant scope.
     * @param maxConnections Max connections.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutinePostgresCanonicalFinalizer(
        boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        identity::core::OrganizationId organization,
        std::size_t maxConnections,
        foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutinePostgresCanonicalFinalizer(
        const CoroutinePostgresCanonicalFinalizer&) = delete;
    CoroutinePostgresCanonicalFinalizer& operator=(
        const CoroutinePostgresCanonicalFinalizer&) = delete;
    /** Release the resources held by this coroutine postgres canonical finalizer. */
    ~CoroutinePostgresCanonicalFinalizer() override;

    // Owner and exact first-party IAL2 session are rechecked in the same
    // read-only snapshot as the bounded public management projection.
    /**
     * Read application management asynchronously. Keep the receiver alive through completion.
     * @param operation Operation.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param filter Optional filter.
     * @param now Reference time used for this decision.
     * @return An awaitable. The resulting string on success, or an error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::string>>
    readApplicationManagementAsync(application::ManagementRead operation,
        identity::core::IdentityId actor,session::SessionId sessionId,
        std::optional<std::string> filter,foundation::Instant now);

    /**
     * Mutate application asynchronously. Keep the receiver alive through completion.
     * @param command Command.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c Application or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<application::Application>>
    mutateApplicationAsync(application::ApplicationMutationCommand command,
        identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now);

    /**
     * Mutate OAuth client asynchronously. Keep the receiver alive through completion.
     * @param command Command.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c Client or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<client::Client>>
    mutateOAuthClientAsync(client::ManagementMutationCommand command,
        identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now);

    /**
     * Mutate OAuth jar key asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine postgres canonical finalizer.
     * @param keyId Optional key ID.
     * @param publicKeyPem Optional public key pem.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    mutateOAuthJarKeyAsync(client::ClientId id,std::optional<std::string> keyId,
        std::optional<std::string> publicKeyPem,identity::core::IdentityId actor,
        session::SessionId sessionId,foundation::Instant now);

    /**
     * Mutate OAuth resource asynchronously. Keep the receiver alive through completion.
     * @param command Command.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c ResourceServer or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<resource::ResourceServer>>
    mutateOAuthResourceAsync(resource::ResourceMutationCommand command,
        identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now);

    /**
     * Mutate service identity asynchronously. Keep the receiver alive through completion.
     * @param command Command.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c ServiceIdentity or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<resource::ServiceIdentity>>
    mutateServiceIdentityAsync(resource::ServiceMutationCommand command,
        identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now);

    /**
     * Read passkey account asynchronously. Keep the receiver alive through completion.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @param ceremony Optional ceremony.
     * @return An awaitable. A list of @c CredentialSummary values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<provider::passkey::CredentialSummary>>>
    readPasskeyAccountAsync(identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now,
        std::optional<provider::passkey::RegistrationCeremony> ceremony=std::nullopt);

    // A verified registration or a credential removal, never both.
    /**
     * Mutate passkey account asynchronously. Keep the receiver alive through completion.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @param credentialId Credential ID.
     * @param ceremony Optional ceremony.
     * @param verified Optional verified.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status> mutatePasskeyAccountAsync(
        identity::core::IdentityId actor,session::SessionId sessionId,foundation::Instant now,
        std::string credentialId,std::optional<identity::provider::ChallengeId> ceremony,
        std::optional<provider::passkey::PasskeyCredential> verified);

    /**
     * Verify passkey assertion asynchronously. Keep the receiver alive through completion.
     * @param config Configuration used to initialize this component. Keep this reference valid through completion.
     * @param challenge Challenge.
     * @param assertion Assertion.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c IdentityId or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::core::IdentityId>>
    verifyPasskeyAssertionAsync(const provider::passkey::PasskeyConfig& config,
        identity::provider::ChallengeId challenge,provider::passkey::AssertionResponse assertion,
        foundation::Instant now);

    /**
     * Read SCIM asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c ReadResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<enterprise::scim::ReadResult>>
    readScimAsync(enterprise::scim::ReadRequest request);

    /**
     * Mutate SCIM asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c ReadResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<enterprise::scim::ReadResult>>
    mutateScimAsync(enterprise::scim::MutationRequest request,foundation::Instant now);

    /**
     * Evidence account asynchronously. Keep the receiver alive through completion.
     * @param actor Principal performing the operation.
     * @param sessionId Identifier of the session being addressed.
     * @param now Reference time used for this decision.
     * @param command Command.
     * @return An awaitable. A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<evidence::Evidence>>>
    evidenceAccountAsync(identity::core::IdentityId actor,session::SessionId sessionId,
        foundation::Instant now,evidence::verification::AccountCommand command);

    // Probe the real native pool, including queue admission and reconnect.
    /** @return An awaitable yielding success or the operation error. */
    [[nodiscard]] boost::asio::awaitable<foundation::Status> healthCheckAsync();

    [[nodiscard]] bool nativeConnectionsEnabled() const noexcept override {
        return true;
    }

    /** @brief Resolves an existing active external link in the configured tenant.
     * @param outcome Verified provider proof; keep it alive until completion.
     * @param completedAt Timestamp of the completed proof.
     * @return Canonical owner after committed link/profile refresh, or typed failure.
     * @warning Never provisions a new identity or converges by email equality.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::core::IdentityId>>
    finishLoginAsync(const identity::provider::AuthenticationOutcome& outcome,
                     foundation::Instant completedAt) override;

    /** Tenant-scoped, read-only native account profile lookup.
     * Caller must authenticate the session first. Never creates a profile
     * or identity, and refuses inactive identities/organizations.
     * @param owner Principal that owns the target record.
     * @return An awaitable yielding @c IdentityProfile or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>
    readProfileAsync(identity::core::IdentityId owner);
    // Unbound bearer only: read live access first, then authorized profile
    // on the same exclusive lease. Sender-bound grants never prefetch profile.
    /**
     * Read bearer user info asynchronously. Keep the receiver alive through completion.
     * @param digestHex Digest hex.
     * @param now Reference time used for this decision.
     * @return An awaitable. The result on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::pair<session::DelegatedAccess,std::optional<identity::profile::IdentityProfile>>>>
    readBearerUserInfoAsync(std::string digestHex,foundation::Instant now);
    // Existing-profile mutation only. Contact verification and ownership
    // remain unchanged; lifecycle and avatar eligibility share a transaction.
    // The caller-owned clock must outlive the operation. Sample it only
    // after locking the profile so concurrent requests cannot invert time.
    /**
     * Update profile asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param displayName Human-readable name for presentation.
     * @param username Optional username.
     * @param locale Optional locale.
     * @param picture Optional picture.
     * @param avatarSource Optional avatar source.
     * @param clock Time source for timestamps and expiry checks. Keep this reference valid through completion.
     * @return An awaitable yielding @c IdentityProfile or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::profile::IdentityProfile>>
    updateProfileAsync(identity::core::IdentityId owner,
        std::optional<std::string> displayName, std::optional<std::string> username,
        std::optional<std::string> locale, std::optional<std::string> picture,
        std::optional<std::string> avatarSource, const foundation::ClockSource& clock);

    /** Read-only, tenant-scoped external account enumeration. Returns the
     * verified owner with bounded rows for HTTP defense in depth. No
     * implicit creation, linking, or mutation is permitted.
     * @param owner Canonical account whose connections are requested.
     * @return An awaitable yielding the owner and linked identities, or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId,
                  std::vector<identity::core::ExternalIdentityRef>>>>
    readConnectionsAsync(identity::core::IdentityId owner);

    /** @brief Atomically detaches an owned connection if another sign-in method survives.
     * @details Resets avatar selection in the same transaction. The supplied
     * provider catalog is an immutable snapshot.
     * @param owner Principal that owns the target record.
     * @param external External identity reference scoped to its provider.
     * @param authenticationProviders Authentication providers.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    disconnectAsync(identity::core::IdentityId owner,
        identity::core::ExternalIdentityRef external,
        std::vector<identity::provider::ProviderId> authenticationProviders,
        foundation::Instant now);

    // Read-only account-scope authorization of an already HMAC-digested
    // OAuth access credential. Never persists a synthetic session.
    /**
     * Authorize delegated account asynchronously. Keep the receiver alive through completion.
     * @param digestHex Digest hex.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c Session or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    authorizeDelegatedAccountAsync(std::string digestHex,foundation::Instant now);

    // Read the token's complete bounded authorization context in one snapshot.
    // A returned sender constraint MUST still be verified against the request
    // before the access context is accepted. No session is persisted.
    /**
     * Read delegated access asynchronously. Keep the receiver alive through completion.
     * @param digestHex Digest hex.
     * @param now Reference time used for this decision.
     * @param issuedAt Time at which the record was issued.
     * @return An awaitable yielding @c DelegatedAccess or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::DelegatedAccess>>
    readDelegatedAccessAsync(std::string digestHex,foundation::Instant now,
        foundation::Instant* issuedAt=nullptr);

    // Protected gateway only: preserve first-party verification precedence
    // and use a single exclusive lease for an authoritative OAuth fallback.
    // Both repositories must have identical configured connection parameters
    // and timeout policy; mismatches fail closed before pool acquisition.
    // The raw bearer is fingerprinted before any coroutine suspension.
    /** Protected credential type used by the coroutine postgres canonical finalizer interface. */
    using ProtectedCredential=std::pair<session::AuthenticatedSession,
        std::optional<session::DelegatedAccess>>;
    /**
     * Verify protected access asynchronously. Keep the receiver alive through completion.
     * @param verifier Verifier. Keep this reference valid through completion.
     * @param credential Credential.
     * @param delegatedKey Delegated key. Keep this reference valid through completion.
     * @param clock Time source for timestamps and expiry checks. Keep this reference valid through completion.
     * @return An awaitable yielding @c ProtectedCredential or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<ProtectedCredential>>
    verifyProtectedAccessAsync(const CoroutineSessionAuthenticator& verifier,
        foundation::SecretString credential,const foundation::SecretString& delegatedKey,
        const foundation::ClockSource& clock);

    // Confidential client authentication for native introspection. Only
    // a server-keyed digest crosses the asynchronous SQL boundary.
    /**
     * Authenticate confidential client asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param digestHex Digest hex.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    authenticateConfidentialClientAsync(std::string clientId,
        std::string digestHex);

    // Authenticate first, then read the live token on the same exclusive SQL
    // lease. An empty successful result means inactive; caller denial is an error.
    /**
     * Introspect access asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Client digest.
     * @param tokenDigest Token digest.
     * @param clock Time source for timestamps and expiry checks. Keep this reference valid through completion.
     * @param issuedAt Time at which the record was issued.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<session::DelegatedAccess>>>
    introspectAccessAsync(std::string clientId,std::string clientDigest,
        std::string tokenDigest,const foundation::ClockSource& clock,foundation::Instant* issuedAt);

    // RFC 7009: authenticate public or confidential client inside the same
    // transaction as its token revocation. Unknown/foreign tokens are no-ops.
    /**
     * Revoke OAuth token asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param tokenDigest Token digest.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeOAuthTokenAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string tokenDigest,foundation::Instant now);

    /** @brief Rotates a refresh credential under its family lock.
     * @return Immutable scopes only after commit. Reuse or expiry revokes the family.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param presentedDigest Presented digest.
     * @param accessDigest Access digest.
     * @param refreshDigest Refresh digest.
     * @param sender Optional sender.
     * @param now Reference time used for this decision.
     * @param accessLifetime Access lifetime.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<std::string>>>
    rotateOAuthRefreshAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string presentedDigest,std::string accessDigest,std::string refreshDigest,
        std::optional<session::DelegatedSenderConstraint> sender,foundation::Instant now,
        foundation::Duration accessLifetime);

    // No refresh token for machine grants. A subject digest selects RFC 8693;
    // otherwise the grant is restricted to the client's service identity.
    /**
     * Issue OAuth machine grant asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param subjectDigest Optional subject digest.
     * @param audience Intended recipient of the grant or token.
     * @param requestedScopes Requested scopes.
     * @param family Family.
     * @param accessDigest Access digest.
     * @param sender Optional sender.
     * @param now Reference time used for this decision.
     * @param accessLifetime Access lifetime.
     * @return An awaitable yielding @c NativeMachineGrantResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<oauth::NativeMachineGrantResult>>
    issueOAuthMachineGrantAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::optional<std::string> subjectDigest,std::string audience,
        std::vector<std::string> requestedScopes,std::string family,std::string accessDigest,
        std::optional<session::DelegatedSenderConstraint> sender,foundation::Instant now,
        foundation::Duration accessLifetime);

    /** Callback for sign authorization response operations. */
    using SignAuthorizationResponse=std::function<foundation::Result<std::string>(const oauth::AuthorizationRequest&,bool)>;
    // Browser-only completion. Revalidate the session, registry and consent
    // under locks; PAR is consumed only with a committed terminal decision.
    /**
     * Complete OAuth authorization asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param parDigest Optional par digest.
     * @param direct Optional direct.
     * @param owner Principal that owns the target record.
     * @param sessionId Identifier of the session being addressed.
     * @param decision Decision.
     * @param consentId Consent ID.
     * @param codeDigest Code digest.
     * @param now Reference time used for this decision.
     * @param lifetime Duration of the validity interval.
     * @param signResponse Sign response.
     * @return An awaitable yielding @c NativeAuthorizationResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<oauth::NativeAuthorizationResult>>
    completeOAuthAuthorizationAsync(std::string clientId,std::optional<std::string> parDigest,
        std::optional<oauth::AuthorizationRequest> direct,identity::core::IdentityId owner,
        session::SessionId sessionId,oauth::NativeAuthorizationDecision decision,
        std::string consentId,std::string codeDigest,foundation::Instant now,
        foundation::Duration lifetime,SignAuthorizationResponse signResponse);

    /** Callback for verify jar operations. */
    using VerifyJar=std::function<foundation::Result<oauth::NativeJarAuthorization>(
        std::string_view,std::string_view,foundation::Instant)>;
    /**
     * Push OAuth authorization asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param requestDigest Request digest.
     * @param direct Optional direct.
     * @param verifyJar Verify jar.
     * @param now Reference time used for this decision.
     * @param lifetime Duration of the validity interval.
     * @param signedFrontChannel Signed front channel.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    pushOAuthAuthorizationAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string requestDigest,std::optional<oauth::AuthorizationRequest> direct,
        VerifyJar verifyJar,foundation::Instant now,foundation::Duration lifetime,
        bool signedFrontChannel=false);

    /**
     * Read OAuth device approval asynchronously. Keep the receiver alive through completion.
     * @param userDigest User digest.
     * @param owner Principal that owns the target record.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c NativeDeviceApproval or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<oauth::NativeDeviceApproval>>
    readOAuthDeviceApprovalAsync(std::string userDigest,identity::core::IdentityId owner,
        foundation::Instant now);
    /**
     * Decide OAuth device asynchronously. Keep the receiver alive through completion.
     * @param userDigest User digest.
     * @param owner Principal that owns the target record.
     * @param sessionId Identifier of the session being addressed.
     * @param approve Approve.
     * @param consentId Consent ID.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    decideOAuthDeviceAsync(std::string userDigest,identity::core::IdentityId owner,
        session::SessionId sessionId,bool approve,std::string consentId,foundation::Instant now);

    /**
     * Begin OAuth device asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param deviceDigest Device digest.
     * @param userDigest User digest.
     * @param scopes Scope names participating in this operation.
     * @param resource Resource addressed by this operation.
     * @param now Reference time used for this decision.
     * @param lifetime Duration of the validity interval.
     * @param interval Interval.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    beginOAuthDeviceAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string deviceDigest,std::string userDigest,std::vector<std::string> scopes,
        std::optional<std::string> resource,foundation::Instant now,
        foundation::Duration lifetime,foundation::Duration interval);

    /**
     * Poll OAuth device asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param deviceDigest Device digest.
     * @param family Family.
     * @param accessDigest Access digest.
     * @param refreshDigest Refresh digest.
     * @param sender Optional sender.
     * @param now Reference time used for this decision.
     * @param accessLifetime Access lifetime.
     * @param refreshLifetime Refresh lifetime.
     * @return An awaitable yielding @c NativeDevicePollResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<oauth::NativeDevicePollResult>>
    pollOAuthDeviceAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string deviceDigest,std::string family,std::string accessDigest,std::string refreshDigest,
        std::optional<session::DelegatedSenderConstraint> sender,foundation::Instant now,
        foundation::Duration accessLifetime,foundation::Duration refreshLifetime);

    /** Callback for sign code ID token operations. */
    using SignCodeIdToken=std::function<foundation::Result<std::string>(const oauth::AuthorizationCode&)>;
    /**
     * Exchange OAuth code asynchronously. Keep the receiver alive through completion.
     * @param clientId Identifier assigned to the registered client.
     * @param clientDigest Optional client digest.
     * @param codeDigest Code digest.
     * @param redirectUri Client callback URI for this exchange.
     * @param challenge Challenge.
     * @param family Family.
     * @param accessDigest Access digest.
     * @param refreshDigest Refresh digest.
     * @param sender Optional sender.
     * @param now Reference time used for this decision.
     * @param accessLifetime Access lifetime.
     * @param refreshLifetime Refresh lifetime.
     * @param signIdToken Sign ID token.
     * @return An awaitable yielding @c NativeCodeExchangeResult or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<oauth::NativeCodeExchangeResult>>
    exchangeOAuthCodeAsync(std::string clientId,std::optional<std::string> clientDigest,
        std::string codeDigest,std::string redirectUri,std::string challenge,
        std::string family,std::string accessDigest,std::string refreshDigest,
        std::optional<session::DelegatedSenderConstraint> sender,foundation::Instant now,
        foundation::Duration accessLifetime,foundation::Duration refreshLifetime,
        SignCodeIdToken signIdToken);

    /**
     * Consume sender replay asynchronously. Keep the receiver alive through completion.
     * @param kind Variant selecting the operation's interpretation.
     * @param thumbprint Thumbprint.
     * @param identifier Identifier.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeSenderReplayAsync(session::DelegatedSenderConstraintKind kind,
        std::string thumbprint,std::string identifier,foundation::Instant expiresAt,
        foundation::Instant now);

    /** Read-only TOTP status. nullopt means no configured local-provider link;
     * false means linked but no usable password/TOTP pair. Never read secrets.
     * @param owner Principal that owns the target record.
     * @param localProvider Local provider.
     * @return An awaitable. The result on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId, std::optional<bool>>>>
    readTotpStatusAsync(identity::core::IdentityId owner,
                        identity::provider::ProviderId localProvider);

    /** Read the authoritative active membership and its roles in one SQL
     * snapshot. The caller must supply a server-authenticated identity and
     * the route's organization; a mismatched tenant is denied. This is a
     * repository read, not a standalone authorization decision.
     * @param subject Subject for which the operation is requested.
     * @param tenant Tenant.
     * @return An awaitable yielding @c Membership or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<organization::Membership>>
    readAuthorizationMembershipAsync(identity::core::IdentityId subject,
                                     identity::core::OrganizationId tenant);

    /** Owner-only administration projection. Authorization and listing share
     * one SQL snapshot, bound to the configured tenant. No credential reads.
     * @param actor Principal performing the operation.
     * @return An awaitable yielding @c MemberListing or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<administration::MemberListing>>
    readMembersAsync(identity::core::IdentityId actor);

    /** Trusted context for native protected-route policy evaluation.
     * All values are owned across suspension; authorization itself is still
     * performed by the existing policy engine, not by this repository.
     * @param authenticated Authenticated.
     * @param tenant Tenant.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @return An awaitable yielding @c AuthorizationRequest or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<policy::AuthorizationRequest>>
    readAuthorizationContextAsync(session::AuthenticatedSession authenticated,
                                  identity::core::OrganizationId tenant,
                                  policy::Action action, policy::Resource resource);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    authorizeConnectionTargetAsync(identity::core::IdentityId target) override;

    /**
     * Authorize handoff owner asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param external External identity reference scoped to its provider.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    authorizeHandoffOwnerAsync(identity::core::IdentityId owner,
        identity::core::ExternalIdentityRef external) override;
    /**
     * Update presentation asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param external External identity reference scoped to its provider.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    updatePresentationAsync(identity::core::IdentityId owner,
        identity::core::ExternalIdentityRef external,foundation::Instant now) override;

    /**
     * Finish connection asynchronously. Keep the receiver alive through completion.
     * @param outcome Completion category reported by the caller. Keep this reference valid through completion.
     * @param target Target.
     * @param completedAt Completed at.
     * @return An awaitable yielding @c ExternalIdentityRef or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::core::ExternalIdentityRef>>
    finishConnectionAsync(
        const identity::provider::AuthenticationOutcome& outcome,
        identity::core::IdentityId target,
        foundation::Instant completedAt) override;

private:
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::profile::IdentityProfile>>
    readProfileOnLease(async_detail::AsyncConnection& connection,identity::core::IdentityId owner,
        std::chrono::steady_clock::time_point deadline);
    [[nodiscard]] boost::asio::awaitable<foundation::Result<ProtectedCredential>>
    verifyProtectedDigestsAsync(const CoroutineSessionAuthenticator& verifier,
        foundation::Result<session::TokenDigest> sessionDigest,
        foundation::Result<std::string> delegatedDigest,foundation::Instant now,
        const foundation::ClockSource& clock);
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::DelegatedAccess>>
    readDelegatedAccessOnLease(async_detail::AsyncConnection& connection,
        std::string digestHex,foundation::Instant now,foundation::Instant* issuedAt,
        std::chrono::steady_clock::time_point deadline,
        std::optional<identity::profile::IdentityProfile>* selectedProfile=nullptr);
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    authenticateConfidentialClientOnLease(async_detail::AsyncConnection& connection,
        std::string clientId,std::string digestHex,std::chrono::steady_clock::time_point deadline);
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
