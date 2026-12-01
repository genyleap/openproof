/*!
 * @file        src/operations/http/http.cppm
 * @brief       Operational HTTP endpoints.
 *
 * @details
 * Exposes health and metrics through the operations HTTP boundary.
 *
 * @author      OpenProof contributors
 * @since       14 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
    virtual ~ReadinessCheck() = default;
    [[nodiscard]] virtual foundation::Status check() = 0;
protected:
    ReadinessCheck() = default;
};

/** Unauthenticated liveness/readiness endpoints for container orchestration. */
class HealthHttpApi final : public gateway::HttpHandler {
public:
    HealthHttpApi(ReadinessCheck& readiness, gateway::HttpHandler& fallback);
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
    MetricsHttpApi(telemetry::MetricRegistry& registry,
                   foundation::SecretString bearerToken,
                   gateway::HttpHandler& fallback);
    ~MetricsHttpApi() override;
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;

    /** Records an async fallback response using the identical bounded,
     * low-cardinality counters as the synchronous middleware path.
     * Path, identity, address and token contents are never captured.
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
