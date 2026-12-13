/*!
 * @file        src/gateway/gateway.cppm
 * @brief       Transport-neutral gateway domain.
 *
 * @details
 * Defines routing, authorization, request and upstream transport boundaries.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

export module openproof.gateway;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.organization;
import openproof.policy;
import openproof.session;

export namespace openproof::gateway {

enum class HttpMethod { Get, Head, Post, Put, Patch, Delete, Options };

[[nodiscard]] std::string_view httpMethodName(HttpMethod method) noexcept;

[[nodiscard]] foundation::Result<HttpMethod> parseHttpMethod(std::string_view method);

using Headers = std::map<std::string, std::string, std::less<>>;

class HttpRequest final {
public:
    [[nodiscard]] static foundation::Result<HttpRequest>
    create(HttpMethod method, std::string target,
           std::vector<std::pair<std::string, std::string>> headers,
           std::string body, std::string remoteAddress,
           foundation::CorrelationId correlation);

    [[nodiscard]] HttpMethod method() const noexcept;
    [[nodiscard]] std::string_view target() const noexcept;
    [[nodiscard]] std::string_view path() const noexcept;
    [[nodiscard]] std::string_view body() const noexcept;
    /** Best-effort in-place erasure of sensitive HTTP payload bytes. Call
     * before suspending a coroutine that has extracted a credential. This
     * does not erase historical allocator, transport, or kernel copies. */
    void wipeBody() noexcept;
    /** Overwrite and remove the query of the owned request target without
     * invalidating the separately parsed routing path. This protects OAuth
     * authorization codes before asynchronous provider I/O. */
    void wipeTargetQuery() noexcept;
    /** Erase and remove the pre-authentication cookie header without making
     * an additional copy of its credentials. Header names are normalized
     * during construction, so this operation needs no allocation. */
    void wipeCookieHeader() noexcept;
    /** Best-effort in-place erasure of Bearer/DPoP authorization material.
     * Unlike eraseHeader(), this overwrites the owned header bytes first. */
    void wipeAuthorizationHeader() noexcept;
    [[nodiscard]] std::string_view remoteAddress() const noexcept;
    [[nodiscard]] const foundation::CorrelationId& correlation() const noexcept;
    [[nodiscard]] const Headers& headers() const noexcept;
    [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const;
    void setHeader(std::string name, std::string value);
    void eraseHeader(std::string_view name);

private:
    HttpRequest(HttpMethod method, std::string target, std::string path,
                Headers headers, std::string body, std::string remoteAddress,
                foundation::CorrelationId correlation);
    HttpMethod m_method{HttpMethod::Get};
    std::string m_target;
    std::string m_path;
    Headers m_headers;
    std::string m_body;
    std::string m_remoteAddress;
    foundation::CorrelationId m_correlation;
};

class HttpResponse final {
public:
    HttpResponse(int status, Headers headers, std::string body);
    [[nodiscard]] int status() const noexcept;
    [[nodiscard]] const Headers& headers() const noexcept;
    /** Additional occurrences of response fields whose names are already in headers(). */
    [[nodiscard]] const std::vector<std::pair<std::string, std::string>>&
    repeatedHeaders() const noexcept;
    [[nodiscard]] std::string_view body() const noexcept;
    /** Transfer the owned payload to a terminal transport without copying.
     *  Consume only an rvalue response; headers and status remain intact.
     */
    [[nodiscard]] std::string takeBody() && noexcept;
    /** Appends a field without collapsing legal repeated fields such as Set-Cookie. */
    void addHeader(std::string name, std::string value);
    void setHeader(std::string name, std::string value);
    void eraseHeader(std::string_view name);

private:
    int m_status{};
    Headers m_headers;
    std::vector<std::pair<std::string, std::string>> m_repeatedHeaders;
    std::string m_body;
};

/** Transport-neutral HTTP application consumed by the bounded listener. */
class HttpHandler {
public:
    HttpHandler(const HttpHandler&) = delete;
    HttpHandler& operator=(const HttpHandler&) = delete;
    virtual ~HttpHandler() = default;
    [[nodiscard]] virtual HttpResponse handle(HttpRequest request) = 0;
protected:
    HttpHandler() = default;
};

/** Extracts and removes one unambiguous bearer or platform session cookie. */
[[nodiscard]] foundation::Result<std::optional<foundation::SecretString>>
takeSessionCredential(HttpRequest& request);

struct RouteIdTag {};

using RouteId = foundation::StrongId<RouteIdTag>;

struct ServiceIdTag {};

using ServiceId = foundation::StrongId<ServiceIdTag>;

struct EndpointIdTag {};

using EndpointId = foundation::StrongId<EndpointIdTag>;

class Route final {
public:
    [[nodiscard]] static foundation::Result<Route>
    create(RouteId id, HttpMethod method, std::string pathPrefix,
           ServiceId service, bool protectedRoute,
           identity::core::OrganizationId organization,
           policy::Action action, policy::Resource resource,
           std::string requiredScope = {}, std::string requiredAudience = {});

    [[nodiscard]] const RouteId& id() const noexcept;
    [[nodiscard]] HttpMethod method() const noexcept;
    [[nodiscard]] std::string_view pathPrefix() const noexcept;
    [[nodiscard]] const ServiceId& service() const noexcept;
    [[nodiscard]] bool isProtected() const noexcept;
    [[nodiscard]] const identity::core::OrganizationId& organization() const noexcept;
    [[nodiscard]] const policy::Action& action() const noexcept;
    [[nodiscard]] const policy::Resource& resource() const noexcept;
    [[nodiscard]] std::string_view requiredScope() const noexcept;
    [[nodiscard]] std::string_view requiredAudience() const noexcept;

private:
    Route(RouteId id, HttpMethod method, std::string pathPrefix,
          ServiceId service, bool protectedRoute,
          identity::core::OrganizationId organization,
          policy::Action action, policy::Resource resource, std::string requiredScope,
          std::string requiredAudience);
    RouteId m_id;
    HttpMethod m_method{HttpMethod::Get};
    std::string m_pathPrefix;
    ServiceId m_service;
    bool m_protected{};
    identity::core::OrganizationId m_organization;
    policy::Action m_action;
    policy::Resource m_resource;
    std::string m_requiredScope;
    std::string m_requiredAudience;
};

class Router final {
public:
    [[nodiscard]] foundation::Status add(Route route);
    /** Longest segment-boundary prefix wins; method mismatch is not a match. */
    [[nodiscard]] std::optional<Route> match(HttpMethod method, std::string_view path) const;
    // Classification is an admission hint, never an authorization decision.
    // No Route or policy strings are copied or exposed outside the lock.
    enum class NativeAccess { None, Public, Protected };
    [[nodiscard]] NativeAccess classifyNative(HttpMethod method, std::string_view path) const;
private:
    [[nodiscard]] const Route* bestMatchLocked(HttpMethod method, std::string_view path) const;
    mutable std::mutex m_mutex;
    std::vector<Route> m_routes;
};

class Endpoint final {
public:
    [[nodiscard]] static foundation::Result<Endpoint>
    create(EndpointId id, std::string host, std::uint16_t port,
           bool tls, unsigned int weight);
    [[nodiscard]] const EndpointId& id() const noexcept;
    [[nodiscard]] std::string_view host() const noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept;
    [[nodiscard]] bool tls() const noexcept;
    [[nodiscard]] unsigned int weight() const noexcept;
private:
    Endpoint(EndpointId id, std::string host, std::uint16_t port,
             bool tls, unsigned int weight);
    EndpointId m_id;
    std::string m_host;
    std::uint16_t m_port{};
    bool m_tls{};
    unsigned int m_weight{};
};

/** Supplies owned endpoint snapshots for a single forwarding plan. */
class ServiceDiscovery {
public:
    ServiceDiscovery(const ServiceDiscovery&) = delete;
    ServiceDiscovery& operator=(const ServiceDiscovery&) = delete;
    virtual ~ServiceDiscovery() = default;
    /** Borrow the service for this call. Report unavailability on lookup failure. */
    [[nodiscard]] virtual foundation::Result<std::vector<Endpoint>>
    resolve(const ServiceId& service) = 0;
protected:
    ServiceDiscovery() = default;
};

/** Thread-safe registry. Replacing a service leaves existing snapshots intact. */
class StaticServiceDiscovery final : public ServiceDiscovery {
public:
    /** Take ownership of a nonempty endpoint list with distinct IDs, or reject it. */
    [[nodiscard]] foundation::Status set(ServiceId service,
                                         std::vector<Endpoint> endpoints);
    /** Return an independent copy, or Unavailable for an unknown service. */
    [[nodiscard]] foundation::Result<std::vector<Endpoint>>
    resolve(const ServiceId& service) override;
private:
    std::mutex m_mutex;
    std::map<ServiceId, std::vector<Endpoint>> m_services;
};

/** Select endpoints in discovery order using a per-service weighted sequence. */
class WeightedRoundRobin final {
public:
    /** Borrow inputs only during selection. Return an owned endpoint or Unavailable. */
    [[nodiscard]] foundation::Result<Endpoint>
    choose(const ServiceId& service, const std::vector<Endpoint>& endpoints,
           const std::vector<EndpointId>& excluded);
private:
    std::mutex m_mutex;
    std::map<ServiceId, std::uint64_t> m_sequences;
};

class TokenBucketRateLimiter final {
public:
    [[nodiscard]] static foundation::Result<TokenBucketRateLimiter>
    create(const foundation::ClockSource& clock, double capacity,
           double refillPerSecond, std::size_t maximumKeys);
    TokenBucketRateLimiter(const TokenBucketRateLimiter&) = delete;
    TokenBucketRateLimiter& operator=(const TokenBucketRateLimiter&) = delete;
    TokenBucketRateLimiter(TokenBucketRateLimiter&& other) noexcept;
    TokenBucketRateLimiter& operator=(TokenBucketRateLimiter&&) = delete;
    ~TokenBucketRateLimiter() = default;
    [[nodiscard]] bool allow(std::string_view key, double cost = 1.0);
private:
    struct Bucket final { double tokens{}; foundation::Instant updatedAt{}; };
    TokenBucketRateLimiter(const foundation::ClockSource& clock, double capacity,
                           double refillPerSecond, std::size_t maximumKeys);
    const foundation::ClockSource* m_clock;
    double m_capacity{};
    double m_refillPerSecond{};
    std::size_t m_maximumKeys{};
    std::mutex m_mutex;
    std::map<std::string, Bucket, std::less<>> m_buckets;
    Bucket m_overflowBucket;
    bool m_overflowInitialized{};
};

enum class CircuitState { Closed, Open, HalfOpen };

class CircuitBreaker final {
public:
    [[nodiscard]] static foundation::Result<CircuitBreaker>
    create(const foundation::ClockSource& clock, unsigned int failureThreshold,
           foundation::Duration openDuration);
    CircuitBreaker(const CircuitBreaker&) = delete;
    CircuitBreaker& operator=(const CircuitBreaker&) = delete;
    CircuitBreaker(CircuitBreaker&& other) noexcept;
    CircuitBreaker& operator=(CircuitBreaker&&) = delete;
    ~CircuitBreaker() = default;
    /** Reserves the single half-open probe when the open interval has elapsed. */
    [[nodiscard]] bool allow(const EndpointId& endpoint);
    void recordSuccess(const EndpointId& endpoint);
    void recordFailure(const EndpointId& endpoint);
    [[nodiscard]] CircuitState state(const EndpointId& endpoint) const;
private:
    struct Entry final {
        CircuitState state{CircuitState::Closed};
        unsigned int failures{};
        foundation::Instant openedAt{};
        bool probeInFlight{};
    };
    CircuitBreaker(const foundation::ClockSource& clock, unsigned int failureThreshold,
                   foundation::Duration openDuration);
    const foundation::ClockSource* m_clock;
    unsigned int m_failureThreshold{};
    foundation::Duration m_openDuration{};
    mutable std::mutex m_mutex;
    std::map<EndpointId, Entry> m_entries;
};

class ProxyTransport {
public:
    ProxyTransport(const ProxyTransport&) = delete;
    ProxyTransport& operator=(const ProxyTransport&) = delete;
    virtual ~ProxyTransport() = default;
    [[nodiscard]] virtual foundation::Result<HttpResponse>
    send(const Endpoint& endpoint, const HttpRequest& request,
         foundation::Duration timeout) = 0;
protected:
    ProxyTransport() = default;
};

class AccessController {
public:
    AccessController(const AccessController&) = delete;
    AccessController& operator=(const AccessController&) = delete;
    virtual ~AccessController() = default;
    [[nodiscard]] virtual policy::AuthorizationDecision authorize(
        const session::AuthenticatedSession& authenticatedSession,
        const Route& route,
        const foundation::CorrelationId& correlation) = 0;
protected:
    AccessController() = default;
};

class PolicyAccessController final : public AccessController {
public:
    PolicyAccessController(policy::PolicyEngine* policies,
                           const organization::OrganizationRepository& organizations,
                           const identity::core::IdentityRepository& identities,
                           const organization::MembershipRepository& memberships,
                           policy::AuthorizationDecisionSink* decisionSink = nullptr);
    [[nodiscard]] policy::AuthorizationDecision authorize(
        const session::AuthenticatedSession& authenticatedSession,
        const Route& route,
        const foundation::CorrelationId& correlation) override;
private:
    policy::PolicyEngine* m_policies;
    const organization::OrganizationRepository* m_organizations;
    const identity::core::IdentityRepository* m_identities;
    const organization::MembershipRepository* m_memberships;
    policy::AuthorizationDecisionSink* m_decisionSink;
};

/** Key used to authenticate the identity context emitted by the gateway. */
class TrustedContextKey final {
public:
    [[nodiscard]] static foundation::Result<TrustedContextKey>
    create(foundation::SecretString key);
    TrustedContextKey(const TrustedContextKey&) = delete;
    TrustedContextKey& operator=(const TrustedContextKey&) = delete;
    TrustedContextKey(TrustedContextKey&&) noexcept = default;
    TrustedContextKey& operator=(TrustedContextKey&&) noexcept = default;
    ~TrustedContextKey() = default;
    [[nodiscard]] const foundation::SecretString& secret() const noexcept;
private:
    explicit TrustedContextKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/**
 * Seals and verifies the complete trusted upstream context with HMAC-SHA256.
 * The signature binds the method, request target, correlation id, identity,
 * tenant, provider, assurance and issuance time. Verification also enforces a
 * bounded freshness window.
 */
class TrustedContextSigner final {
public:
    [[nodiscard]] static foundation::Result<TrustedContextSigner>
    create(const foundation::ClockSource& clock, TrustedContextKey key,
           foundation::Duration maximumAge);
    TrustedContextSigner(const TrustedContextSigner&) = delete;
    TrustedContextSigner& operator=(const TrustedContextSigner&) = delete;
    TrustedContextSigner(TrustedContextSigner&&) noexcept = default;
    TrustedContextSigner& operator=(TrustedContextSigner&&) noexcept = default;
    ~TrustedContextSigner() = default;
    [[nodiscard]] foundation::Status seal(HttpRequest& request) const;
    [[nodiscard]] foundation::Status verify(const HttpRequest& request) const;
private:
    TrustedContextSigner(const foundation::ClockSource& clock, TrustedContextKey key,
                         foundation::Duration maximumAge);
    const foundation::ClockSource* m_clock;
    TrustedContextKey m_key;
    foundation::Duration m_maximumAge{};
};

/** @brief Verifies proof-of-possession material for sender-constrained delegated tokens. */
class SenderConstraintVerifier {
public:
    SenderConstraintVerifier(const SenderConstraintVerifier&) = delete;
    SenderConstraintVerifier& operator=(const SenderConstraintVerifier&) = delete;
    virtual ~SenderConstraintVerifier() = default;

    [[nodiscard]] virtual foundation::Status verify(
        HttpRequest& request, const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken, bool dpopAuthorizationScheme) = 0;

protected:
    SenderConstraintVerifier() = default;
};

/** Owned state returned only after the Gateway has completed routing,
 * credential processing, authorization and trusted-context sealing.
 * The transport can suspend safely without holding borrowed header state.
 */
class GatewayForwardPlan final {
public:
    GatewayForwardPlan(GatewayForwardPlan&&) noexcept = default;
    GatewayForwardPlan& operator=(GatewayForwardPlan&&) noexcept = default;
    GatewayForwardPlan(const GatewayForwardPlan&) = delete;
    GatewayForwardPlan& operator=(const GatewayForwardPlan&) = delete;

    [[nodiscard]] const HttpRequest& request() const noexcept { return m_request; }

private:
    friend class Gateway;
    GatewayForwardPlan(HttpRequest request, ServiceId service,
                       std::vector<Endpoint> endpoints, std::size_t attempts,
                       foundation::Duration totalUpstreamBudget)
        : m_request(std::move(request)), m_service(std::move(service)),
          m_endpoints(std::move(endpoints)), m_attempts(attempts),
          m_deadline(std::chrono::steady_clock::now() + totalUpstreamBudget) {}

    HttpRequest m_request;
    ServiceId m_service;
    std::vector<Endpoint> m_endpoints;
    std::optional<EndpointId> m_previousEndpoint;
    std::size_t m_attempts{};
    std::size_t m_sentAttempts{};
    std::chrono::steady_clock::time_point m_deadline;
    foundation::Error m_lastFailure{foundation::ErrorCode::Unavailable};
};

class Gateway final : public HttpHandler {
public:
    Gateway(const Router& router, session::SessionService& sessions,
            AccessController& access, TokenBucketRateLimiter& rateLimiter,
            ServiceDiscovery& discovery, WeightedRoundRobin& loadBalancer,
            CircuitBreaker& circuits, ProxyTransport& proxy,
            TrustedContextSigner& contextSigner,
            foundation::Duration upstreamTimeout,
            session::DelegatedAccessAuthenticator* delegatedAccess = nullptr,
            SenderConstraintVerifier* senderConstraintVerifier = nullptr);

    // Native-only composition: the coroutine preparation source supplies
    // authentication and authorization; no blocking repositories are retained.
    Gateway(const Router& router,TokenBucketRateLimiter& rateLimiter,
            ServiceDiscovery& discovery,WeightedRoundRobin& loadBalancer,
            CircuitBreaker& circuits,TrustedContextSigner& contextSigner,
            foundation::Duration upstreamTimeout);

    [[nodiscard]] HttpResponse handle(HttpRequest request) override;

    /** Shared authorization/identity-context stage for both synchronous
     * and asynchronous proxy transports. Never forwards a request before
     * this method has completed the original access-control checks.
     */
    [[nodiscard]] std::variant<HttpResponse, GatewayForwardPlan>
    prepareForward(HttpRequest request);
    [[nodiscard]] std::optional<Endpoint>
    nextForwardEndpoint(GatewayForwardPlan& plan);
    [[nodiscard]] std::optional<HttpResponse>
    recordForwardResult(GatewayForwardPlan& plan, const Endpoint& endpoint,
                        foundation::Result<HttpResponse> result);
    [[nodiscard]] HttpResponse finishForward(const GatewayForwardPlan& plan) const;
    /** Remaining total upstream budget, shared across all retry attempts. */
    [[nodiscard]] foundation::Duration remainingForwardBudget(
        const GatewayForwardPlan& plan) const noexcept;
    [[nodiscard]] foundation::Duration upstreamTimeout() const noexcept;

private:
    friend class GatewayNativePreparationSource;
    [[nodiscard]] std::variant<HttpResponse, GatewayForwardPlan>
    completeForward(HttpRequest request, const Route& route);
    [[nodiscard]] HttpResponse errorResponse(const foundation::Error& error,
                                             const HttpRequest& request) const;
    const Router* m_router;
    session::SessionService* m_sessions{};
    session::DelegatedAccessAuthenticator* m_delegatedAccess{};
    SenderConstraintVerifier* m_senderConstraintVerifier{};
    AccessController* m_access{};
    TokenBucketRateLimiter* m_rateLimiter;
    ServiceDiscovery* m_discovery;
    WeightedRoundRobin* m_loadBalancer;
    CircuitBreaker* m_circuits;
    ProxyTransport* m_proxy{};
    TrustedContextSigner* m_contextSigner;
    foundation::Duration m_upstreamTimeout;
};

/** Trusted adapter seam for the native first-party protected-route stage.
 * The native path is deliberately unavailable with delegated OAuth configured.
 * Only the dedicated /proxy namespace is eligible; other HTTP middleware
 * remains authoritative for its own paths. This seam does not accept an
 * identity or policy decision from a request header.
 */
class GatewayNativePreparationSource {
protected:
    struct Pending final {
        HttpRequest request;
        Route route;
        foundation::SecretString credential;
        bool dpopScheme{};
    };
    [[nodiscard]] static bool eligible(const Gateway& gateway,
                                       const HttpRequest& request,bool delegated=false) noexcept;
    [[nodiscard]] static bool eligiblePublic(const Gateway& gateway,
        const HttpRequest& request) noexcept;
    [[nodiscard]] static std::variant<HttpResponse,GatewayForwardPlan>
    preparePublic(Gateway& gateway,HttpRequest request);
    [[nodiscard]] static std::variant<HttpResponse, Pending>
    begin(Gateway& gateway, HttpRequest request,bool delegated=false);
    [[nodiscard]] static bool admitIdentity(Gateway& gateway,
        const session::AuthenticatedSession& authenticated);
    [[nodiscard]] static HttpResponse reject(const Gateway& gateway,
        const foundation::Error& error, HttpRequest request);
    [[nodiscard]] static std::variant<HttpResponse, GatewayForwardPlan>
    finish(Gateway& gateway, Pending pending,
           const session::AuthenticatedSession& authenticated,
           const policy::AuthorizationDecision& decision,
           const session::DelegatedAccess* delegated=nullptr);
};

}
