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

/** HTTP verbs recognized by the gateway. */
enum class HttpMethod { Get, Head, Post, Put, Patch, Delete, Options };

/**
 * HTTP method name.
 * @param method Method.
 * @return A non-owning view of the HTTP method name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view httpMethodName(HttpMethod method) noexcept;

/**
 * Parse HTTP method.
 * @param method Method. Borrows the underlying storage.
 * @return @c HttpMethod on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<HttpMethod> parseHttpMethod(std::string_view method);

/** Single-value HTTP field lookup by normalized name. */
using Headers = std::map<std::string, std::string, std::less<>>;

/** Owns the target, routing path, normalized fields and payload of a gateway request. */
class HttpRequest final {
public:
    /**
     * Validate the target and headers before constructing the owned routing request.
     * @param method Method.
     * @param target Request target with any query string.
     * @param headers Incoming fields before name normalization.
     * @param body Body.
     * @param remoteAddress Remote address.
     * @param correlation Identifier linking events for the same request.
     * @return @c HttpRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<HttpRequest>
    create(HttpMethod method, std::string target,
           std::vector<std::pair<std::string, std::string>> headers,
           std::string body, std::string remoteAddress,
           foundation::CorrelationId correlation);

    /** @return Method associated with this HTTP request. */
    [[nodiscard]] HttpMethod method() const noexcept;
    /**
     * Borrow the current request target, including any retained query.
     * @return A non-owning view of the target. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view target() const noexcept;
    /**
     * Borrow the routing path without its query string.
     * @return A non-owning view of the path. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view path() const noexcept;
    /** @return A non-owning view of the body. Keep the backing storage valid. */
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
    /** @return A non-owning view of the remote address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view remoteAddress() const noexcept;
    /** @return A reference to the correlation. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::CorrelationId& correlation() const noexcept;
    /** @return A reference to the headers. Keep its owner alive while using it. */
    [[nodiscard]] const Headers& headers() const noexcept;
    /**
     * Look up a request field using case-insensitive header names.
     * @param name Name identifying this entry. Borrows the underlying storage.
     * @return A borrowed field value if present. Mutation or destruction may invalidate it.
     */
    [[nodiscard]] std::optional<std::string_view> header(std::string_view name) const;
    /**
     * Replace the named field or insert it if absent.
     * @param name Name identifying this entry.
     * @param value Input for set header.
     */
    void setHeader(std::string name, std::string value);
    /**
     * Remove the named request field if present.
     * @param name Name identifying this entry. Borrows the underlying storage.
     */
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

/** Owns the response status, payload and possibly repeated header fields. */
class HttpResponse final {
public:
    /**
     * Construct the HTTP response from the supplied values.
     * @param status HTTP response status code.
     * @param headers Headers.
     * @param body Body.
     */
    HttpResponse(int status, Headers headers, std::string body);
    /** @return Status associated with this HTTP response. */
    [[nodiscard]] int status() const noexcept;
    /** @return A reference to the headers. Keep its owner alive while using it. */
    [[nodiscard]] const Headers& headers() const noexcept;
    /** Additional occurrences of response fields whose names are already in headers().
     * @return A reference to the repeated headers. Keep its owner alive while using it.
     */
    [[nodiscard]] const std::vector<std::pair<std::string, std::string>>&
    repeatedHeaders() const noexcept;
    /** @return A non-owning view of the body. Keep the backing storage valid. */
    [[nodiscard]] std::string_view body() const noexcept;
    /** Transfer the owned payload to a terminal transport without copying.
     *  Consume only an rvalue response; headers and status remain intact.
     * @return Take body associated with this HTTP response.
     */
    [[nodiscard]] std::string takeBody() && noexcept;
    /** Appends a field without collapsing legal repeated fields such as Set-Cookie.
     * @param name Name identifying this entry.
     * @param value Input for add header.
     */
    void addHeader(std::string name, std::string value);
    /**
     * Replace the field and remove additional occurrences of the same name.
     * @param name Name identifying this entry.
     * @param value Input for set header.
     */
    void setHeader(std::string name, std::string value);
    /**
     * Remove all occurrences of the named response field.
     * @param name Name identifying this entry. Borrows the underlying storage.
     */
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
    /** Release the resources held by this HTTP handler. */
    virtual ~HttpHandler() = default;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] virtual HttpResponse handle(HttpRequest request) = 0;
protected:
    /** Construct the HTTP handler in its initial state. */
    HttpHandler() = default;
};

/** Extracts and removes one unambiguous bearer or platform session cookie.
 * @param request Request data supplied by the caller.
 * @return An optional match on success, or an error if the operation failed.
 */
[[nodiscard]] foundation::Result<std::optional<foundation::SecretString>>
takeSessionCredential(HttpRequest& request);

/** Distinguishes route ID values from other strongly typed identifiers. */
struct RouteIdTag {};

/** Strongly typed identifier for route records. */
using RouteId = foundation::StrongId<RouteIdTag>;

/** Distinguishes service ID values from other strongly typed identifiers. */
struct ServiceIdTag {};

/** Strongly typed identifier for service records. */
using ServiceId = foundation::StrongId<ServiceIdTag>;

/** Distinguishes endpoint ID values from other strongly typed identifiers. */
struct EndpointIdTag {};

/** Strongly typed identifier for endpoint records. */
using EndpointId = foundation::StrongId<EndpointIdTag>;

/** Maps a method and path prefix to an upstream service and access requirements. */
class Route final {
public:
    /**
     * Validate the inputs and construct the route.
     * @param id Identifier of the route.
     * @param method Method.
     * @param pathPrefix Path prefix matched at a routing boundary.
     * @param service Service whose destinations are being addressed.
     * @param protectedRoute Protected route.
     * @param organization Organization defining the tenant scope.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @param requiredScope Scope required for access to the route.
     * @param requiredAudience Audience required for access to the route.
     * @return @c Route on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Route>
    create(RouteId id, HttpMethod method, std::string pathPrefix,
           ServiceId service, bool protectedRoute,
           identity::core::OrganizationId organization,
           policy::Action action, policy::Resource resource,
           std::string requiredScope = {}, std::string requiredAudience = {});

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const RouteId& id() const noexcept;
    /** @return Method associated with this route. */
    [[nodiscard]] HttpMethod method() const noexcept;
    /** @return A non-owning view of the path prefix. Keep the backing storage valid. */
    [[nodiscard]] std::string_view pathPrefix() const noexcept;
    /** @return A reference to the service. Keep its owner alive while using it. */
    [[nodiscard]] const ServiceId& service() const noexcept;
    /** @return True when the route requires authenticated access. */
    [[nodiscard]] bool isProtected() const noexcept;
    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organization() const noexcept;
    /** @return A reference to the action. Keep its owner alive while using it. */
    [[nodiscard]] const policy::Action& action() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const policy::Resource& resource() const noexcept;
    /** @return A non-owning view of the required scope. Keep the backing storage valid. */
    [[nodiscard]] std::string_view requiredScope() const noexcept;
    /** @return A non-owning view of the required audience. Keep the backing storage valid. */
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

/** Selects the longest matching prefix for a method from the registered routes. */
class Router final {
public:
    /**
     * Register a route unless its ID or method and prefix pair is already present.
     * @param route Route.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(Route route);
    /** Longest segment-boundary prefix wins; method mismatch is not a match.
     * @param method Method.
     * @param path Path. Borrows the underlying storage.
     * @return An owned route snapshot, or no value if no prefix matches.
     */
    [[nodiscard]] std::optional<Route> match(HttpMethod method, std::string_view path) const;
    // Classification is an admission hint, never an authorization decision.
    // No Route or policy strings are copied or exposed outside the lock.
    /** Route classification used to select a native handler. */
    enum class NativeAccess { None, Public, Protected };
    /**
     * Classify the longest matching route without retaining a pointer into the table.
     * @param method Method.
     * @param path Path. Borrows the underlying storage.
     * @return The resulting @c NativeAccess.
     */
    [[nodiscard]] NativeAccess classifyNative(HttpMethod method, std::string_view path) const;
private:
    [[nodiscard]] const Route* bestMatchLocked(HttpMethod method, std::string_view path) const;
    mutable std::mutex m_mutex;
    std::vector<Route> m_routes;
};

/** Weighted upstream destination with a stable identifier and transport settings. */
class Endpoint final {
public:
    /**
     * Validate the destination, nonzero port and weight in the range 1 to 1000.
     * @param id Identifier of the endpoint.
     * @param host Host name used for the upstream connection.
     * @param port Nonzero upstream port.
     * @param tls TLS.
     * @param weight Relative weight used during selection.
     * @return @c Endpoint on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Endpoint>
    create(EndpointId id, std::string host, std::uint16_t port,
           bool tls, unsigned int weight);
    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const EndpointId& id() const noexcept;
    /** @return A non-owning view of the host. Keep the backing storage valid. */
    [[nodiscard]] std::string_view host() const noexcept;
    /** @return Port associated with this endpoint. */
    [[nodiscard]] std::uint16_t port() const noexcept;
    /** @return True when the upstream connection uses TLS. */
    [[nodiscard]] bool tls() const noexcept;
    /** @return Weight associated with this endpoint. */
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
    /** Release the resources held by this service discovery. */
    virtual ~ServiceDiscovery() = default;
    /** Borrow the service for this call. Report unavailability on lookup failure.
     * @param service Service whose destinations are being addressed.
     * @return A list of @c Endpoint values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Endpoint>>
    resolve(const ServiceId& service) = 0;
protected:
    /** Construct the service discovery in its initial state. */
    ServiceDiscovery() = default;
};

/** Thread-safe registry. Replacing a service leaves existing snapshots intact. */
class StaticServiceDiscovery final : public ServiceDiscovery {
public:
    /** Take ownership of a nonempty endpoint list with distinct IDs, or reject it.
     * @param service Service whose destinations are being addressed.
     * @param endpoints Candidate destinations in selection order.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status set(ServiceId service,
                                         std::vector<Endpoint> endpoints);
    /** Return an independent copy, or Unavailable for an unknown service.
     * @param service Service whose destinations are being addressed.
     * @return A list of @c Endpoint values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Endpoint>>
    resolve(const ServiceId& service) override;
private:
    std::mutex m_mutex;
    std::map<ServiceId, std::vector<Endpoint>> m_services;
};

/** Select endpoints in discovery order using a per-service weighted sequence. */
class WeightedRoundRobin final {
public:
    /** Borrow inputs only during selection. Return an owned endpoint or Unavailable.
     * @param service Service whose destinations are being addressed.
     * @param endpoints Candidate destinations in selection order.
     * @param excluded Endpoint IDs to omit when calculating the remaining total weight.
     * @return An owned endpoint, or Unavailable if no candidate remains.
     */
    [[nodiscard]] foundation::Result<Endpoint>
    choose(const ServiceId& service, const std::vector<Endpoint>& endpoints,
           const std::vector<EndpointId>& excluded);
private:
    std::mutex m_mutex;
    std::map<ServiceId, std::uint64_t> m_sequences;
};

/** Uses elapsed time to replenish per-key budgets with a bounded key table. */
class TokenBucketRateLimiter final {
public:
    /**
     * Validate the inputs and construct the token bucket rate limiter.
     * @param clock Time source for timestamps and expiry checks.
     * @param capacity Capacity.
     * @param refillPerSecond Refill per second.
     * @param maximumKeys Limit on the number of individually tracked keys.
     * @return @c TokenBucketRateLimiter on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TokenBucketRateLimiter>
    create(const foundation::ClockSource& clock, double capacity,
           double refillPerSecond, std::size_t maximumKeys);
    TokenBucketRateLimiter(const TokenBucketRateLimiter&) = delete;
    TokenBucketRateLimiter& operator=(const TokenBucketRateLimiter&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    TokenBucketRateLimiter(TokenBucketRateLimiter&& other) noexcept;
    TokenBucketRateLimiter& operator=(TokenBucketRateLimiter&&) = delete;
    /** Release the resources held by this token bucket rate limiter. */
    ~TokenBucketRateLimiter() = default;
    /**
     * Replenish the applicable bucket and charge the request if the balance permits.
     * @param key Key selected by the caller for this operation. Borrows the underlying storage.
     * @param cost Cost.
     * @return True when the available budget covers the cost.
     */
    [[nodiscard]] bool allow(std::string_view key, double cost = 1.0);
private:
    /** Remaining token balance and the reference time for the next refill. */
    struct Bucket final {
        double tokens{}; ///< Fractional tokens available to this key.
        foundation::Instant updatedAt{}; ///< Last refill calculation.
    };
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

/** Admission state for an upstream endpoint. */
enum class CircuitState { Closed, Open, HalfOpen };

/** Tracks failures by endpoint and admits a single probe after the open interval. */
class CircuitBreaker final {
public:
    /**
     * Validate the inputs and construct the circuit breaker.
     * @param clock Time source for timestamps and expiry checks.
     * @param failureThreshold Number of failures required to open a closed circuit.
     * @param openDuration Delay before a probe may be admitted.
     * @return @c CircuitBreaker on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<CircuitBreaker>
    create(const foundation::ClockSource& clock, unsigned int failureThreshold,
           foundation::Duration openDuration);
    CircuitBreaker(const CircuitBreaker&) = delete;
    CircuitBreaker& operator=(const CircuitBreaker&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    CircuitBreaker(CircuitBreaker&& other) noexcept;
    CircuitBreaker& operator=(CircuitBreaker&&) = delete;
    /** Release the resources held by this circuit breaker. */
    ~CircuitBreaker() = default;
    /** Reserves the single half-open probe when the open interval has elapsed.
     * @param endpoint Endpoint.
     * @return True if the caller may send a request to this endpoint.
     */
    [[nodiscard]] bool allow(const EndpointId& endpoint);
    /**
     * Return the circuit to its initial closed state and discard its failure history.
     * @param endpoint Endpoint.
     */
    void recordSuccess(const EndpointId& endpoint);
    /**
     * Accumulate failures and open the circuit at the threshold or on a failed probe.
     * @param endpoint Endpoint.
     */
    void recordFailure(const EndpointId& endpoint);
    /**
     * Inspect a circuit without reserving a probe or creating a new entry.
     * @param endpoint Endpoint.
     * @return Current circuit state. An untracked endpoint is closed.
     */
    [[nodiscard]] CircuitState state(const EndpointId& endpoint) const;
private:
    /** State of an endpoint between a recorded failure and the next successful response. */
    struct Entry final {
        /** State for this entry. */
        CircuitState state{CircuitState::Closed};
        /** Failures for this entry. */
        unsigned int failures{};
        /** Opened at for this entry. */
        foundation::Instant openedAt{};
        /** Probe in flight for this entry. */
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

/** Forwards the prepared request to the chosen endpoint within the supplied budget. */
class ProxyTransport {
public:
    ProxyTransport(const ProxyTransport&) = delete;
    ProxyTransport& operator=(const ProxyTransport&) = delete;
    /** Release the resources held by this proxy transport. */
    virtual ~ProxyTransport() = default;
    /**
     * @param endpoint Endpoint.
     * @param request Request data supplied by the caller.
     * @param timeout Time budget for this operation.
     * @return @c HttpResponse on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<HttpResponse>
    send(const Endpoint& endpoint, const HttpRequest& request,
         foundation::Duration timeout) = 0;
protected:
    /** Construct the proxy transport in its initial state. */
    ProxyTransport() = default;
};

/** Decides whether a request principal may use the selected route. */
class AccessController {
public:
    AccessController(const AccessController&) = delete;
    AccessController& operator=(const AccessController&) = delete;
    /** Release the resources held by this access controller. */
    virtual ~AccessController() = default;
    /**
     * @param authenticatedSession Authenticated session.
     * @param route Route.
     * @param correlation Identifier linking events for the same request.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] virtual policy::AuthorizationDecision authorize(
        const session::AuthenticatedSession& authenticatedSession,
        const Route& route,
        const foundation::CorrelationId& correlation) = 0;
protected:
    /** Construct the access controller in its initial state. */
    AccessController() = default;
};

/** Evaluates route access through the configured policy engine. */
class PolicyAccessController final : public AccessController {
public:
    /**
     * Initialize the policy access controller with the supplied dependencies.
     * @param policies Policies. Keep the referenced object alive while in use.
     * @param organizations Organizations. Keep the referenced object alive while in use.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param memberships Memberships. Keep the referenced object alive while in use.
     * @param decisionSink Decision sink. Keep the referenced object alive while in use.
     */
    PolicyAccessController(policy::PolicyEngine* policies,
                           const organization::OrganizationRepository& organizations,
                           const identity::core::IdentityRepository& identities,
                           const organization::MembershipRepository& memberships,
                           policy::AuthorizationDecisionSink* decisionSink = nullptr);
    /**
     * @param authenticatedSession Authenticated session.
     * @param route Route.
     * @param correlation Identifier linking events for the same request.
     * @return The resulting @c AuthorizationDecision.
     */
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
    /**
     * Validate the inputs and construct the trusted context key.
     * @param key Key selected by the caller for this operation.
     * @return @c TrustedContextKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TrustedContextKey>
    create(foundation::SecretString key);
    TrustedContextKey(const TrustedContextKey&) = delete;
    TrustedContextKey& operator=(const TrustedContextKey&) = delete;
    /** Transfer state from the source object. */
    TrustedContextKey(TrustedContextKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    TrustedContextKey& operator=(TrustedContextKey&&) noexcept = default;
    /** Release the resources held by this trusted context key. */
    ~TrustedContextKey() = default;
    /** @return A reference to the secret. Keep its owner alive while using it. */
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
    /**
     * Validate the inputs and construct the trusted context signer.
     * @param clock Time source for timestamps and expiry checks.
     * @param key Key selected by the caller for this operation.
     * @param maximumAge Maximum age.
     * @return @c TrustedContextSigner on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TrustedContextSigner>
    create(const foundation::ClockSource& clock, TrustedContextKey key,
           foundation::Duration maximumAge);
    TrustedContextSigner(const TrustedContextSigner&) = delete;
    TrustedContextSigner& operator=(const TrustedContextSigner&) = delete;
    /** Transfer state from the source object. */
    TrustedContextSigner(TrustedContextSigner&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    TrustedContextSigner& operator=(TrustedContextSigner&&) noexcept = default;
    /** Release the resources held by this trusted context signer. */
    ~TrustedContextSigner() = default;
    /**
     * @param request Request data supplied by the caller.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status seal(HttpRequest& request) const;
    /**
     * Verify trusted context signer data.
     * @param request Request data supplied by the caller.
     * @return Success or the error that prevented completion.
     */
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
    /** Release the resources held by this sender constraint verifier. */
    virtual ~SenderConstraintVerifier() = default;

    /**
     * Verify sender constraint verifier data.
     * @param request Request data supplied by the caller.
     * @param constraint Constraint.
     * @param accessToken Access token.
     * @param dpopAuthorizationScheme DPoP authorization scheme.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status verify(
        HttpRequest& request, const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken, bool dpopAuthorizationScheme) = 0;

protected:
    /** Construct the sender constraint verifier in its initial state. */
    SenderConstraintVerifier() = default;
};

/** Owned state returned only after the Gateway has completed routing,
 * credential processing, authorization and trusted-context sealing.
 * The transport can suspend safely without holding borrowed header state.
 */
class GatewayForwardPlan final {
public:
    /** Transfer state from the source object. */
    GatewayForwardPlan(GatewayForwardPlan&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    GatewayForwardPlan& operator=(GatewayForwardPlan&&) noexcept = default;
    GatewayForwardPlan(const GatewayForwardPlan&) = delete;
    GatewayForwardPlan& operator=(const GatewayForwardPlan&) = delete;

    /** @return A reference to the request. Keep its owner alive while using it. */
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

/** Coordinates route selection, access checks, upstream attempts and response handling. */
class Gateway final : public HttpHandler {
public:
    /**
     * Initialize the gateway with the supplied dependencies.
     * @param router Router. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param access Access. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param discovery Discovery. Keep the referenced object alive while in use.
     * @param loadBalancer Load balancer. Keep the referenced object alive while in use.
     * @param circuits Circuits. Keep the referenced object alive while in use.
     * @param proxy Proxy. Keep the referenced object alive while in use.
     * @param contextSigner Context signer. Keep the referenced object alive while in use.
     * @param upstreamTimeout Time budget shared by all attempts for one request.
     * @param delegatedAccess Delegated access. Keep the referenced object alive while in use.
     * @param senderConstraintVerifier Sender constraint verifier. Keep the referenced object alive while in use.
     */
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
    /**
     * Initialize the gateway with the supplied dependencies.
     * @param router Router. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param discovery Discovery. Keep the referenced object alive while in use.
     * @param loadBalancer Load balancer. Keep the referenced object alive while in use.
     * @param circuits Circuits. Keep the referenced object alive while in use.
     * @param contextSigner Context signer. Keep the referenced object alive while in use.
     * @param upstreamTimeout Time budget shared by all attempts for one request.
     */
    Gateway(const Router& router,TokenBucketRateLimiter& rateLimiter,
            ServiceDiscovery& discovery,WeightedRoundRobin& loadBalancer,
            CircuitBreaker& circuits,TrustedContextSigner& contextSigner,
            foundation::Duration upstreamTimeout);

    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Owned request for the forwarding plan.
     * @return An owned HTTP response.
     */
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;

    /** Shared authorization/identity-context stage for both synchronous
     * and asynchronous proxy transports. Never forwards a request before
     * this method has completed the original access-control checks.
     * @param request Owned request for the forwarding plan.
     * @return A terminal response or an owned plan for upstream attempts.
     */
    [[nodiscard]] std::variant<HttpResponse, GatewayForwardPlan>
    prepareForward(HttpRequest request);
    /**
     * Select the next eligible destination. Skipped open circuits do not spend the retry budget.
     * @param plan Forwarding state shared by attempts under one deadline.
     * @return An eligible destination, or no value when no further send is possible.
     */
    [[nodiscard]] std::optional<Endpoint>
    nextForwardEndpoint(GatewayForwardPlan& plan);
    /**
     * Update circuit state and decide whether the forwarding plan may continue.
     * @param plan Forwarding state shared by attempts under one deadline.
     * @param endpoint Destination selected for this attempt.
     * @param result Response or transport error from this attempt.
     * @return A terminal response if available. Otherwise continue or finish the plan.
     */
    [[nodiscard]] std::optional<HttpResponse>
    recordForwardResult(GatewayForwardPlan& plan, const Endpoint& endpoint,
                        foundation::Result<HttpResponse> result);
    /**
     * Map an exhausted plan to a timeout or unavailable response.
     * @param plan Forwarding state shared by attempts under one deadline.
     * @return The terminal error response for the exhausted plan.
     */
    [[nodiscard]] HttpResponse finishForward(const GatewayForwardPlan& plan) const;
    /** Remaining total upstream budget, shared across all retry attempts.
     * @param plan Forwarding state shared by attempts under one deadline.
     * @return Remaining duration, clamped to zero after expiry.
     */
    [[nodiscard]] foundation::Duration remainingForwardBudget(
        const GatewayForwardPlan& plan) const noexcept;
    /** @return Upstream timeout associated with this gateway. */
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
    /** State carried between preparation and completion of a forwarded request. */
    struct Pending final {
        /** Request for this pending. */
        HttpRequest request;
        /** Route for this pending. */
        Route route;
        /** Credential for this pending. */
        foundation::SecretString credential;
        /** DPoP scheme for this pending. */
        bool dpopScheme{};
    };
    /**
     * @param gateway Gateway.
     * @param request Request data supplied by the caller.
     * @param delegated Delegated.
     * @return True when the request meets the eligibility conditions.
     */
    [[nodiscard]] static bool eligible(const Gateway& gateway,
                                       const HttpRequest& request,bool delegated=false) noexcept;
    /**
     * @param gateway Gateway.
     * @param request Request data supplied by the caller.
     * @return True when the request qualifies for the public path.
     */
    [[nodiscard]] static bool eligiblePublic(const Gateway& gateway,
        const HttpRequest& request) noexcept;
    /**
     * @param gateway Gateway.
     * @param request Request data supplied by the caller.
     * @return A response or the state needed to continue public forwarding.
     */
    [[nodiscard]] static std::variant<HttpResponse,GatewayForwardPlan>
    preparePublic(Gateway& gateway,HttpRequest request);
    /**
     * @param gateway Gateway.
     * @param request Request data supplied by the caller.
     * @param delegated Delegated.
     * @return A terminal response or the state required for the next phase.
     */
    [[nodiscard]] static std::variant<HttpResponse, Pending>
    begin(Gateway& gateway, HttpRequest request,bool delegated=false);
    /**
     * @param gateway Gateway.
     * @param authenticated Authenticated.
     * @return True when the identity is admitted within the configured limit.
     */
    [[nodiscard]] static bool admitIdentity(Gateway& gateway,
        const session::AuthenticatedSession& authenticated);
    /**
     * @param gateway Gateway.
     * @param error Error.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] static HttpResponse reject(const Gateway& gateway,
        const foundation::Error& error, HttpRequest request);
    /**
     * @param gateway Gateway.
     * @param pending Pending.
     * @param authenticated Authenticated.
     * @param decision Decision.
     * @param delegated Delegated.
     * @return A terminal response or the completed forwarding plan.
     */
    [[nodiscard]] static std::variant<HttpResponse, GatewayForwardPlan>
    finish(Gateway& gateway, Pending pending,
           const session::AuthenticatedSession& authenticated,
           const policy::AuthorizationDecision& decision,
           const session::DelegatedAccess* delegated=nullptr);
};

}
