/*!
 * @file        src/gateway/http.cppm
 * @brief       Beast HTTP transport interface.
 *
 * @details
 * Defines listener configuration, HTTP server and native handler and proxy
 * contracts.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/awaitable.hpp>

export module openproof.gateway.http;

import openproof.foundation;
import openproof.gateway;
import openproof.policy;
import openproof.session;

export namespace openproof::gateway::http {

/** Adapter-local coroutine handler boundary. Keep Boost.Asio out of the
 * transport-neutral OpenProof gateway module to preserve its independence
 * and prevent GCC16 module/header ODR conflicts.
 */
class CoroutineHttpHandler : public gateway::HttpHandler {
public:
    // A handler may expose the native ABI before its dependencies are ready.
    // The listener must preserve its original synchronous entry point unless
    // the handler explicitly opts into native dispatch.
    // Fail closed by default. A coroutine ABI alone does not prove that
    // downstream databases, providers, or other dependencies are native.
    // Each ready implementation must deliberately opt into native dispatch.
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] virtual bool nativeEnabled() const noexcept { return false; }

    /** Decide native dispatch for each request, without changing the
     * default behavior of existing handler implementations. A handler may
     * expose both native and compatibility routes during migration.
     * This must never inspect or log credentials or request bodies.
     * @param request Request data supplied by the caller.
     * @return True when native dispatch is available for this request.
     */
    [[nodiscard]] virtual bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept
    {
        (void)request;
        return nativeEnabled();
    }

    // Stronger than nativeEnabledFor: the exact route and all downstream
    // middleware must have bounded reactor-safe work and no blocking I/O,
    // unbounded compute, or synchronous fallback. Default deny.
    /**
     * Reactor safe for.
     * @param request Request data supplied by the caller.
     * @return True when the request may run on the reactor without blocking.
     */
    [[nodiscard]] virtual bool reactorSafeFor(
        const gateway::HttpRequest& request) const noexcept
    { (void)request; return false; }

    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] virtual boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) = 0;
protected:
    /** Construct the coroutine HTTP handler in its initial state. */
    CoroutineHttpHandler() = default;
};

/** Listener bounds, worker budgets and request deadlines. */
class ServerConfig final {
public:
    /**
     * Validate the inputs and construct the server config.
     * @param bindAddress Bind address.
     * @param port Destination or listener port number.
     * @param headerLimitBytes Header limit bytes.
     * @param bodyLimitBytes Body limit bytes.
     * @param readTimeout Read timeout.
     * @param writeTimeout Write timeout.
     * @param maximumConnections Maximum connections.
     * @param workerThreads Worker threads.
     * @param trustProxyClientIp Trust proxy client IP.
     * @param handlerThreads Handler threads.
     * @param reactorPublicReads Reactor public reads.
     * @param pendingHandlers Pending handlers.
     * @return @c ServerConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ServerConfig>
    create(std::string bindAddress, std::uint16_t port,
           std::size_t headerLimitBytes, std::size_t bodyLimitBytes,
           foundation::Duration readTimeout, foundation::Duration writeTimeout,
           std::size_t maximumConnections, std::size_t workerThreads,
           bool trustProxyClientIp = false,
           std::size_t handlerThreads = 0U, bool reactorPublicReads = false,
           std::size_t pendingHandlers = 0U);

    /** @return A non-owning view of the bind address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view bindAddress() const noexcept;
    /** @return Port associated with this server config. */
    [[nodiscard]] std::uint16_t port() const noexcept;
    /** @return Header limit bytes associated with this server config. */
    [[nodiscard]] std::size_t headerLimitBytes() const noexcept;
    /** @return Body limit bytes associated with this server config. */
    [[nodiscard]] std::size_t bodyLimitBytes() const noexcept;
    /** @return Read timeout associated with this server config. */
    [[nodiscard]] foundation::Duration readTimeout() const noexcept;
    /** @return Write timeout associated with this server config. */
    [[nodiscard]] foundation::Duration writeTimeout() const noexcept;
    /** @return Maximum connections associated with this server config. */
    [[nodiscard]] std::size_t maximumConnections() const noexcept;
    /** @return Worker threads associated with this server config. */
    [[nodiscard]] std::size_t workerThreads() const noexcept;
    // Zero at creation selects the historical automatic sizing policy.
    /** @return Handler threads associated with this server config. */
    [[nodiscard]] std::size_t handlerThreads() const noexcept;
    /** @return True when the listener trusts the forwarded client address. */
    [[nodiscard]] bool trustProxyClientIp() const noexcept;
    /** @return True when reactor public reads is enabled. */
    [[nodiscard]] bool reactorPublicReads() const noexcept;
    /** @return Pending handlers associated with this server config. */
    [[nodiscard]] std::size_t pendingHandlers() const noexcept;

private:
    ServerConfig(std::string bindAddress, std::uint16_t port,
                 std::size_t headerLimitBytes, std::size_t bodyLimitBytes,
                 foundation::Duration readTimeout, foundation::Duration writeTimeout,
                 std::size_t maximumConnections, std::size_t workerThreads,
                 bool trustProxyClientIp, std::size_t handlerThreads,
                 bool reactorPublicReads, std::size_t pendingHandlers);
    std::string m_bindAddress;
    std::uint16_t m_port{};
    std::size_t m_headerLimitBytes{};
    std::size_t m_bodyLimitBytes{};
    foundation::Duration m_readTimeout{};
    foundation::Duration m_writeTimeout{};
    std::size_t m_maximumConnections{};
    std::size_t m_workerThreads{};
    std::size_t m_handlerThreads{};
    bool m_trustProxyClientIp{};
    bool m_reactorPublicReads{};
    std::size_t m_pendingHandlers{};
};

/** Owns the Beast listener and its worker lifetime. */
class BeastHttpServer final {
public:
    /**
     * Initialize the beast HTTP server with the supplied dependencies.
     * @param handler Handler. Keep the referenced object alive while in use.
     * @param config Configuration used to initialize this component.
     */
    BeastHttpServer(HttpHandler& handler, ServerConfig config);
    BeastHttpServer(const BeastHttpServer&) = delete;
    BeastHttpServer& operator=(const BeastHttpServer&) = delete;
    BeastHttpServer(BeastHttpServer&&) = delete;
    BeastHttpServer& operator=(BeastHttpServer&&) = delete;
    /** Release the resources held by this beast HTTP server. */
    ~BeastHttpServer();

    /**
     * Opens the listener and starts workers. Port 0 asks the OS for an ephemeral
     * port. A server instance is intentionally single-start; construct a new
     * instance after stop so stale asynchronous handlers cannot be revived.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status start();
    /** Stop accepting connections and shut down the listener. */
    void stop() noexcept;
    /** @return True when the server is running. */
    [[nodiscard]] bool running() const noexcept;
    /** @return Actual port assigned to the listener. */
    [[nodiscard]] std::uint16_t boundPort() const noexcept;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

/** Connection limits and transport settings for upstream HTTP requests. */
class ProxyConfig final {
public:
    /**
     * Validate the inputs and construct the proxy config.
     * @param responseHeaderLimitBytes Response header limit bytes.
     * @param responseBodyLimitBytes Response body limit bytes.
     * @param caFile Ca file.
     * @return @c ProxyConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ProxyConfig>
    create(std::size_t responseHeaderLimitBytes,
           std::size_t responseBodyLimitBytes, std::string caFile = {});
    /** @return Response header limit bytes associated with this proxy config. */
    [[nodiscard]] std::size_t responseHeaderLimitBytes() const noexcept;
    /** @return Response body limit bytes associated with this proxy config. */
    [[nodiscard]] std::size_t responseBodyLimitBytes() const noexcept;
    /** @return A non-owning view of the ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view caFile() const noexcept;
private:
    ProxyConfig(std::size_t responseHeaderLimitBytes,
                std::size_t responseBodyLimitBytes, std::string caFile);
    std::size_t m_responseHeaderLimitBytes{};
    std::size_t m_responseBodyLimitBytes{};
    std::string m_caFile;
};

/** Uses Beast to exchange HTTP messages with a selected upstream endpoint. */
class BeastProxyTransport final : public ProxyTransport {
public:
    /**
     * Validate the inputs and construct the beast proxy transport.
     * @param config Configuration used to initialize this component.
     * @return A handle to @c BeastProxyTransport on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<BeastProxyTransport>>
    create(ProxyConfig config);
    BeastProxyTransport(const BeastProxyTransport&) = delete;
    BeastProxyTransport& operator=(const BeastProxyTransport&) = delete;
    /** Release the resources held by this beast proxy transport. */
    ~BeastProxyTransport() override;

    /**
     * @param endpoint Endpoint.
     * @param request Request data supplied by the caller.
     * @param timeout Time budget for this operation.
     * @return @c HttpResponse on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<HttpResponse>
    send(const Endpoint& endpoint, const HttpRequest& request,
         foundation::Duration timeout) override;

    /** Native nonblocking transport. The legacy send() ABI denies all calls.
     *  Does not call the synchronous ProxyTransport::send implementation.
     *  Input arguments are owned across suspension; launch on an Asio executor.
     * @param endpoint Endpoint.
     * @param request Request data supplied by the caller.
     * @param timeout Time budget for this operation.
     * @return An awaitable yielding @c HttpResponse or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<HttpResponse>>
    sendAsync(Endpoint endpoint, HttpRequest request, foundation::Duration timeout);

private:
    class Implementation;
    explicit BeastProxyTransport(std::unique_ptr<Implementation> implementation);
    std::unique_ptr<Implementation> m_implementation;
};

/** Native Coroutine Gateway bridge. Core routing, authorization, header
 * sanitization and circuit-breaker accounting remain in the independent
 * Gateway domain. Only the upstream network I/O is suspended with Asio.
 * Until repository SPIs are migrated, auth/authorization may still block
 * a bounded handler worker; this is NOT full coroutine coverage.
 */
/** Optional transport-level middleware bridge. When a telemetry facade
 * exposes a synchronous /metrics endpoint, the remaining (non-metrics)
 * request is forwarded to the native asynchronous handler. The callback
 * preserves response status and latency accounting without blocking the
 * network reactor or importing operations code into the gateway transport.
 */
/**
 * Request-scoped, explicit native-route overlay for partially migrated HTTP
 * applications. The synchronous application chain remains authoritative for
 * all other paths; listed paths cannot reach legacy compatibility handlers
 * when their native dependencies are unavailable. This is a transport adapter,
 * not part of the OpenProof protocol or a provider-specific implementation.
 *
 * Both handlers and this overlay must outlive the listener's request workers.
 */
class CoroutineRouteOverlay final : public CoroutineHttpHandler {
public:
    // Strict path overlays always fail closed for every HTTP method.
    // Method-scoped overlays migrate read-only routes without breaking
    // compatible mutations on the same path.
    /** Method and path match used to dispatch directly to a coroutine handler. */
    struct DirectRoute final {
        /** Path for this direct route. */
        std::string path;
        /** Method for this direct route. */
        HttpMethod method;
        /** Handler for this direct route. */
        CoroutineHttpHandler* handler;
        // Composition-time proof: immutable public response only, never
        // credential processing, provider I/O, or arbitrary native routing.
        /** Reactor safe for this direct route. */
        bool reactorSafe = false;
    };
    /**
     * Initialize the coroutine route overlay with the supplied dependencies.
     * @param compatibility Compatibility. Keep the referenced object alive while in use.
     * @param native Native. Keep the referenced object alive while in use.
     * @param exactNativePaths Exact native paths.
     * @param methodScopedNativePaths Method scoped native paths.
     * @param strictNativePrefixes Strict native prefixes.
     * @param strictMethodPrefixes Strict method prefixes.
     * @param directRoutes Direct routes.
     */
    CoroutineRouteOverlay(HttpHandler& compatibility,
                          CoroutineHttpHandler& native,
                          std::vector<std::string> exactNativePaths,
                          std::vector<std::pair<std::string, HttpMethod>>
                              methodScopedNativePaths = {},
                          std::vector<std::string> strictNativePrefixes = {},
                          std::vector<std::pair<std::string, HttpMethod>> strictMethodPrefixes = {},
                          std::vector<DirectRoute> directRoutes = {});
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const HttpRequest& request) const noexcept override;
    /**
     * Reactor safe for.
     * @param request Request data supplied by the caller.
     * @return True when the request may run on the reactor without blocking.
     */
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<HttpResponse>
    handleAsync(HttpRequest request) override;
private:
    [[nodiscard]] bool overlays(std::string_view path) const noexcept;
    [[nodiscard]] bool overlays(const HttpRequest& request) const noexcept;
    [[nodiscard]] static HttpResponse unavailable(const HttpRequest& request);
    [[nodiscard]] CoroutineHttpHandler* directHandler(const HttpRequest& request) const noexcept;
    HttpHandler* m_compatibility;
    CoroutineHttpHandler* m_native;
    std::vector<DirectRoute> m_directRoutes;
    std::vector<std::string> m_exactNativePaths;
    std::vector<std::pair<std::string, HttpMethod>> m_methodScopedNativePaths;
    std::vector<std::string> m_strictNativePrefixes;
    std::vector<std::pair<std::string, HttpMethod>> m_strictMethodPrefixes;
    [[nodiscard]] bool strictMethodOverlay(const HttpRequest& request) const noexcept;
};

/** Records HTTP measurements around asynchronous request handling. */
class CoroutineMetricsAdapter final : public CoroutineHttpHandler {
public:
    /** Callback for observer operations. */
    using Observer = std::function<void(HttpMethod, int, double)>;

    /**
     * Initialize the coroutine metrics adapter with the supplied dependencies.
     * @param metricsFacade Metrics facade. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param observer Observer.
     * @param reactorSafeObserver Reactor safe observer.
     */
    CoroutineMetricsAdapter(HttpHandler& metricsFacade,
                            CoroutineHttpHandler& fallback, Observer observer,
                            bool reactorSafeObserver = false);
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override {
        return m_fallback->nativeEnabled();
    }
    [[nodiscard]] bool nativeEnabledFor(
        const HttpRequest& request) const noexcept override {
        // Metrics verification still belongs to the synchronous facade.
        return request.path() != "/metrics"
            && m_fallback->nativeEnabledFor(request);
    }
    /**
     * Reactor safe for.
     * @param request Request data supplied by the caller.
     * @return True when the request may run on the reactor without blocking.
     */
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override {
        return m_reactorSafeObserver && request.path() != "/metrics"
            && m_fallback->reactorSafeFor(request);
    }
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<HttpResponse>
    handleAsync(HttpRequest request) override;

private:
    HttpHandler* m_metricsFacade;
    CoroutineHttpHandler* m_fallback;
    Observer m_observer;
    bool m_reactorSafeObserver;
};

/** Executes a forwarding plan using asynchronous upstream I/O. */
class CoroutineGatewayAdapter final : public CoroutineHttpHandler {
public:
    /**
     * Initialize the coroutine gateway adapter with the supplied dependencies.
     * @param gateway Gateway. Keep the referenced object alive while in use.
     * @param transport Transport. Keep the referenced object alive while in use.
     */
    CoroutineGatewayAdapter(Gateway& gateway, BeastProxyTransport& transport);
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<HttpResponse>
    handleAsync(HttpRequest request) override;

private:
    Gateway* m_gateway;
    BeastProxyTransport* m_transport;
};

/** Native public and protected proxy. Configured upstream paths use
 * asynchronous verification and transport; local protocol middleware
 * remains authoritative for its reserved namespaces.
 */
class CoroutineProtectedGatewayAdapter final : public CoroutineHttpHandler,
    private GatewayNativePreparationSource {
public:
    /** Callback for verify operations. Keep captured dependencies alive through completion. */
    using Verify = std::function<boost::asio::awaitable<
        foundation::Result<session::AuthenticatedSession>>(foundation::SecretString)>;
    /** Callback for authorize operations. Keep captured dependencies alive through completion. */
    using Authorize = std::function<boost::asio::awaitable<policy::AuthorizationDecision>(
        session::AuthenticatedSession, Route, foundation::CorrelationId)>;

    /** Callback for verify delegated operations. Keep captured dependencies alive through completion. */
    using VerifyDelegated=std::function<boost::asio::awaitable<
        foundation::Result<session::DelegatedAccess>>(foundation::SecretString)>;
    /** Callback for verify either operations. Keep captured dependencies alive through completion. */
    using VerifyEither=std::function<boost::asio::awaitable<foundation::Result<
        std::pair<session::AuthenticatedSession,std::optional<session::DelegatedAccess>>>>(
        foundation::SecretString)>;
    /** Callback for verify sender operations. Keep captured dependencies alive through completion. */
    using VerifySender=std::function<boost::asio::awaitable<foundation::Status>(
        HttpRequest&,session::DelegatedSenderConstraint,foundation::SecretString,bool)>;

    /**
     * Initialize the coroutine protected gateway adapter with the supplied dependencies.
     * @param gateway Gateway. Keep the referenced object alive while in use.
     * @param transport Transport. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param verify Verify.
     * @param authorize Authorize.
     * @param enableProtected Enable protected.
     * @param verifyDelegated Verify delegated.
     * @param verifySender Verify sender.
     * @param verifyEither Verify either.
     */
    CoroutineProtectedGatewayAdapter(Gateway& gateway, BeastProxyTransport& transport,
        CoroutineHttpHandler& fallback, Verify verify, Authorize authorize,
        bool enableProtected = true,VerifyDelegated verifyDelegated={},VerifySender verifySender={},
        VerifyEither verifyEither={});
    [[nodiscard]] bool nativeEnabledFor(const HttpRequest& request) const noexcept override;
    /**
     * Reactor safe for.
     * @param request Request data supplied by the caller.
     * @return True when the request may run on the reactor without blocking.
     */
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<HttpResponse> handleAsync(HttpRequest request) override;
private:
    Gateway* m_gateway;
    BeastProxyTransport* m_transport;
    CoroutineHttpHandler* m_fallback;
    Verify m_verify;
    Authorize m_authorize;
    bool m_enableProtected;
    VerifyDelegated m_verifyDelegated;
    VerifySender m_verifySender;
    VerifyEither m_verifyEither;
};

}
