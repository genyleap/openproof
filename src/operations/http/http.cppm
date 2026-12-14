/*!
 * @file        src/operations/http/http.cppm
 * @brief       Operational HTTP endpoints.
 *
 * @details
 * Exposes health and metrics through the operations HTTP boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       14 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string>

export module openproof.operations.http;

import openproof.foundation;
import openproof.gateway;
import openproof.telemetry;

export namespace openproof::operations::http {

/** Read-only dependency check used by the readiness endpoint. */
class ReadinessCheck {
public:
    ReadinessCheck(const ReadinessCheck&) = delete;
    ReadinessCheck& operator=(const ReadinessCheck&) = delete;
    /** Release the resources held by this readiness check. */
    virtual ~ReadinessCheck() = default;
    /** @return Success or the error that prevented completion. */
    [[nodiscard]] virtual foundation::Status check() = 0;
protected:
    /** Construct the readiness check in its initial state. */
    ReadinessCheck() = default;
};

/** Unauthenticated liveness/readiness endpoints for container orchestration. */
class HealthHttpApi final : public gateway::HttpHandler {
public:
    /**
     * Initialize the health HTTP API with the supplied dependencies.
     * @param readiness Readiness. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    HealthHttpApi(ReadinessCheck& readiness, gateway::HttpHandler& fallback);
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
private:
    ReadinessCheck* m_readiness;
    gateway::HttpHandler* m_fallback;
};

/**
 * Authenticated Prometheus exposition plus low-cardinality HTTP instrumentation.
 * Raw paths, identities, tokens and client addresses are never metric labels.
 */
class MetricsHttpApi final : public gateway::HttpHandler {
public:
    /**
     * Initialize the metrics HTTP API with the supplied dependencies.
     * @param registry Registry. Keep the referenced object alive while in use.
     * @param bearerToken Bearer token.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    MetricsHttpApi(telemetry::MetricRegistry& registry,
                   foundation::SecretString bearerToken,
                   gateway::HttpHandler& fallback);
    /** Release the resources held by this metrics HTTP API. */
    ~MetricsHttpApi() override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;

    /** Records an async fallback response using the identical bounded,
     * low-cardinality counters as the synchronous middleware path.
     * Path, identity, address and token contents are never captured.
     * @param method Method.
     * @param status Lifecycle or response status to apply.
     * @param elapsedSeconds Elapsed seconds.
     */
    void observeAsyncResponse(gateway::HttpMethod method, int status,
                              double elapsedSeconds) noexcept;
private:
    struct MetricsState;
    void record(gateway::HttpMethod method, int status, double elapsedSeconds) noexcept;
    [[nodiscard]] std::string prometheus() const;
    telemetry::MetricRegistry* m_registry;
    foundation::SecretString m_bearerToken;
    gateway::HttpHandler* m_fallback;
    std::unique_ptr<MetricsState> m_state;
};

} // namespace openproof::operations::http
