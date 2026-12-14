/*!
 * @file        src/enterprise/scim/http/http.cppm
 * @brief       SCIM HTTP interface.
 *
 * @details
 * Translates SCIM protocol requests and responses.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>

export module openproof.enterprise.scim.http;

import openproof.enterprise.scim;
import openproof.foundation;
import openproof.gateway;
import openproof.identity.core;

export namespace openproof::enterprise::scim::http {

// Shared wire helpers for the native read path. No repository calls.

/**
 * Parse read request.
 * @param request Request data supplied by the caller.
 * @return @c ReadRequest on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<ReadRequest> parseReadRequest(const gateway::HttpRequest& request);

/**
 * Render read result.
 * @param request Request data supplied by the caller.
 * @param result Result.
 * @return An owned HTTP response.
 */
[[nodiscard]] gateway::HttpResponse renderReadResult(const ReadRequest& request,ReadResult result);

/**
 * Parse mutation request.
 * @param request Request data supplied by the caller.
 * @return @c MutationRequest on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<MutationRequest> parseMutationRequest(const gateway::HttpRequest& request);

/**
 * Render mutation result.
 * @param request Request data supplied by the caller.
 * @param result Result.
 * @return An owned HTTP response.
 */
[[nodiscard]] gateway::HttpResponse renderMutationResult(const MutationRequest& request,ReadResult result);

/**
 * Render SCIM error.
 * @param failure Failure.
 * @return An owned HTTP response.
 */
[[nodiscard]] gateway::HttpResponse renderScimError(const foundation::Error& failure);

/**
 * @param request Request data supplied by the caller.
 * @return The render discovery when available, otherwise an empty optional.
 */
[[nodiscard]] std::optional<gateway::HttpResponse> renderDiscovery(const gateway::HttpRequest& request);

/** @brief RFC 7644 SCIM 2.0 Users/Groups HTTP provisioning surface. */
class Api final : public gateway::HttpHandler {
public:
    /**
     * Initialize the API with the supplied dependencies.
     * @param service Service whose destinations are being addressed. Keep the referenced object alive while in use.
     * @param bearerToken Bearer token.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    Api(Service& service, foundation::SecretString bearerToken,
        gateway::TokenBucketRateLimiter& rateLimiter,
        gateway::HttpHandler& fallback);

    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;

private:
    [[nodiscard]] gateway::HttpResponse users(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse user(gateway::HttpRequest request,
                                             identity::core::IdentityId id);
    [[nodiscard]] gateway::HttpResponse groups(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse group(gateway::HttpRequest request, GroupId id);
    [[nodiscard]] gateway::HttpResponse serviceProviderConfig(const gateway::HttpRequest& request) const;
    [[nodiscard]] gateway::HttpResponse resourceTypes(const gateway::HttpRequest& request) const;
    [[nodiscard]] gateway::HttpResponse schemas(const gateway::HttpRequest& request) const;
    [[nodiscard]] bool authorized(const gateway::HttpRequest& request) const;
    [[nodiscard]] gateway::HttpResponse error(const foundation::Error& failure,
                                              const gateway::HttpRequest& request) const;

    Service* m_service;
    foundation::SecretString m_bearerToken;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
};

} // namespace openproof::enterprise::scim::http
