/*!
 * @file        src/gateway/http.cppm
 * @brief       Beast HTTP transport interface.
 *
 * @details
 * Defines listener configuration, HTTP server and native handler and proxy
 * contracts.
 *
 * @author      OpenProof contributors
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
    [[nodiscard]] virtual bool nativeEnabled() const noexcept { return false; }

    /** Decide native dispatch for each request, without changing the
     * default behavior of existing handler implementations. A handler may
     * expose both native and compatibility routes during migration.
     * This must never inspect or log credentials or request bodies.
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
    [[nodiscard]] virtual bool reactorSafeFor(
        const gateway::HttpRequest& request) const noexcept
    { (void)request; return false; }

    [[nodiscard]] virtual boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) = 0;
protected:
    CoroutineHttpHandler() = default;
};

class ServerConfig final {
public:
    [[nodiscard]] static foundation::Result<ServerConfig>
    create(std::string bindAddress, std::uint16_t port,
           std::size_t headerLimitBytes, std::size_t bodyLimitBytes,
           foundation::Duration readTimeout, foundation::Duration writeTimeout,
           std::size_t maximumConnections, std::size_t workerThreads,
           bool trustProxyClientIp = false,
           std::size_t handlerThreads = 0U, bool reactorPublicReads = false,
           std::size_t pendingHandlers = 0U);

    [[nodiscard]] std::string_view bindAddress() const noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept;
    [[nodiscard]] std::size_t headerLimitBytes() const noexcept;
    [[nodiscard]] std::size_t bodyLimitBytes() const noexcept;
    [[nodiscard]] foundation::Duration readTimeout() const noexcept;
    [[nodiscard]] foundation::Duration writeTimeout() const noexcept;
    [[nodiscard]] std::size_t maximumConnections() const noexcept;
    [[nodiscard]] std::size_t workerThreads() const noexcept;
    // Zero at creation selects the historical automatic sizing policy.
    [[nodiscard]] std::size_t handlerThreads() const noexcept;
    [[nodiscard]] bool trustProxyClientIp() const noexcept;
    [[nodiscard]] bool reactorPublicReads() const noexcept;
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

class BeastHttpServer final {
public:
    BeastHttpServer(HttpHandler& handler, ServerConfig config);
    BeastHttpServer(const BeastHttpServer&) = delete;
    BeastHttpServer& operator=(const BeastHttpServer&) = delete;
    BeastHttpServer(BeastHttpServer&&) = delete;
    BeastHttpServer& operator=(BeastHttpServer&&) = delete;
    ~BeastHttpServer();

    /**
     * Opens the listener and starts workers. Port 0 asks the OS for an ephemeral
     * port. A server instance is intentionally single-start; construct a new
     * instance after stop so stale asynchronous handlers cannot be revived.
     */
    [[nodiscard]] foundation::Status start();
    void stop() noexcept;
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] std::uint16_t boundPort() const noexcept;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

class ProxyConfig final {
public:
    [[nodiscard]] static foundation::Result<ProxyConfig>
    create(std::size_t responseHeaderLimitBytes,
           std::size_t responseBodyLimitBytes, std::string caFile = {});
    [[nodiscard]] std::size_t responseHeaderLimitBytes() const noexcept;
    [[nodiscard]] std::size_t responseBodyLimitBytes() const noexcept;
    [[nodiscard]] std::string_view caFile() const noexcept;
private:
    ProxyConfig(std::size_t responseHeaderLimitBytes,
                std::size_t responseBodyLimitBytes, std::string caFile);
    std::size_t m_responseHeaderLimitBytes{};
    std::size_t m_responseBodyLimitBytes{};
    std::string m_caFile;
};

class BeastProxyTransport final : public ProxyTransport {
public:
    [[nodiscard]] static foundation::Result<std::unique_ptr<BeastProxyTransport>>
    create(ProxyConfig config);
    BeastProxyTransport(const BeastProxyTransport&) = delete;
    BeastProxyTransport& operator=(const BeastProxyTransport&) = delete;
    ~BeastProxyTransport() override;

    [[nodiscard]] foundation::Result<HttpResponse>
    send(const Endpoint& endpoint, const HttpRequest& request,
         foundation::Duration timeout) override;

    /** Native nonblocking transport. The legacy send() ABI denies all calls.
     *  Does not call the synchronous ProxyTransport::send implementation.
     *  Input arguments are owned across suspension; launch on an Asio executor.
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
    struct DirectRoute final {
        std::string path;
        HttpMethod method;
        CoroutineHttpHandler* handler;
        // Composition-time proof: immutable public response only, never
        // credential processing, provider I/O, or arbitrary native routing.
        bool reactorSafe = false;
    };
    CoroutineRouteOverlay(HttpHandler& compatibility,
                          CoroutineHttpHandler& native,
                          std::vector<std::string> exactNativePaths,
                          std::vector<std::pair<std::string, HttpMethod>>
                              methodScopedNativePaths = {},
                          std::vector<std::string> strictNativePrefixes = {},
                          std::vector<std::pair<std::string, HttpMethod>> strictMethodPrefixes = {},
                          std::vector<DirectRoute> directRoutes = {});
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const HttpRequest& request) const noexcept override;
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override;
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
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

class CoroutineMetricsAdapter final : public CoroutineHttpHandler {
public:
    using Observer = std::function<void(HttpMethod, int, double)>;

    CoroutineMetricsAdapter(HttpHandler& metricsFacade,
                            CoroutineHttpHandler& fallback, Observer observer,
                            bool reactorSafeObserver = false);
    [[nodiscard]] bool nativeEnabled() const noexcept override {
        return m_fallback->nativeEnabled();
    }
    [[nodiscard]] bool nativeEnabledFor(
        const HttpRequest& request) const noexcept override {
        // Metrics verification still belongs to the synchronous facade.
        return request.path() != "/metrics"
            && m_fallback->nativeEnabledFor(request);
    }
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override {
        return m_reactorSafeObserver && request.path() != "/metrics"
            && m_fallback->reactorSafeFor(request);
    }
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
    [[nodiscard]] boost::asio::awaitable<HttpResponse>
    handleAsync(HttpRequest request) override;

private:
    HttpHandler* m_metricsFacade;
    CoroutineHttpHandler* m_fallback;
    Observer m_observer;
    bool m_reactorSafeObserver;
};

class CoroutineGatewayAdapter final : public CoroutineHttpHandler {
public:
    CoroutineGatewayAdapter(Gateway& gateway, BeastProxyTransport& transport);
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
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
    using Verify = std::function<boost::asio::awaitable<
        foundation::Result<session::AuthenticatedSession>>(foundation::SecretString)>;
    using Authorize = std::function<boost::asio::awaitable<policy::AuthorizationDecision>(
        session::AuthenticatedSession, Route, foundation::CorrelationId)>;

    using VerifyDelegated=std::function<boost::asio::awaitable<
        foundation::Result<session::DelegatedAccess>>(foundation::SecretString)>;
    using VerifyEither=std::function<boost::asio::awaitable<foundation::Result<
        std::pair<session::AuthenticatedSession,std::optional<session::DelegatedAccess>>>>(
        foundation::SecretString)>;
    using VerifySender=std::function<boost::asio::awaitable<foundation::Status>(
        HttpRequest&,session::DelegatedSenderConstraint,foundation::SecretString,bool)>;

    CoroutineProtectedGatewayAdapter(Gateway& gateway, BeastProxyTransport& transport,
        CoroutineHttpHandler& fallback, Verify verify, Authorize authorize,
        bool enableProtected = true,VerifyDelegated verifyDelegated={},VerifySender verifySender={},
        VerifyEither verifyEither={});
    [[nodiscard]] bool nativeEnabledFor(const HttpRequest& request) const noexcept override;
    [[nodiscard]] bool reactorSafeFor(const HttpRequest& request) const noexcept override;
    [[nodiscard]] HttpResponse handle(HttpRequest request) override;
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
