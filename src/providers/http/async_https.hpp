/*!
 * @file        src/providers/http/async_https.hpp
 * @brief       Asynchronous HTTPS provider transport.
 *
 * @details
 * Provides network request operations for external authentication providers.
 *
 * @author      Kambiz Asadzadeh
 * @since       28 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace openproof::provider::http::async_detail {

/** Request data passed to the provider HTTP transport. */
struct HttpsRequest final {
    /** Selects the method used by HTTPS request. */
    enum class Method { Get, Post };
    // PublicInternet rejects all special-use/private DNS answers before
    // opening a TCP socket, including mixed public + internal answer sets.
    // PermitPrivate is solely for trusted, explicitly authorized endpoints
    // such as isolated test servers; never derive it from a supplied URL.
    /** Address selection constraints for outbound requests. */
    enum class AddressPolicy { PublicInternet, PermitPrivate };
    /** Method for this HTTPS request. */
    Method method{Method::Get};
    /** Address policy for this HTTPS request. */
    AddressPolicy addressPolicy{AddressPolicy::PublicInternet};
    /** Host for this HTTPS request. */
    std::string host;
    /** Port for this HTTPS request. */
    std::uint16_t port{443U};
    /** Target for this HTTPS request. */
    std::string target{"/"};
    /** Headers for this HTTPS request. */
    std::vector<std::pair<std::string, std::string>> headers;
    /** Body for this HTTPS request. */
    std::string body;
    // Optional monotonic deadline shared by several consecutive OAuth
    // exchanges. Every operation is bounded by min(timeout, absoluteDeadline).
    // The next hop must never reset the total authorization budget.
    /** Timeout for this HTTPS request. */
    std::chrono::milliseconds timeout{10000};
    /** Absolute deadline for this HTTPS request. */
    std::optional<std::chrono::steady_clock::time_point> absoluteDeadline;
};

/** Response status, fields and payload returned by the provider transport. */
struct HttpsResponse final {
    /** Status for this HTTPS response. */
    unsigned int status{};
    /** Body for this HTTPS response. */
    std::string body;
};

// An explicitly typed and sanitized error; never exposes request credentials,
// OAuth codes, TLS verification internals, or upstream response content.

/** Selects the HTTPS failure used by asynchronous detail. */
enum class HttpsFailure {
    None,
    InvalidRequest,
    Timeout,
    Connection,
    Certificate,
    UnsafeAddress,
    ResponseLimit
};

/** Transport outcome containing the response or a failure classification. */
struct HttpsResult final {
    /** Failure for this HTTPS result. */
    HttpsFailure failure{HttpsFailure::None};
    /** Response for this HTTPS result. */
    HttpsResponse response;
    /** Success for this HTTPS result. */
    bool success{};
};

// Shared native Boost.Asio/Beast HTTPS client for first-party OAuth providers.
// Does not follow redirects or expose a synchronous fallback. The provider
// policy still owns hostname allowlisting and redirects. The default address
// policy additionally rejects private/special-use resolved IP addresses before
// the first connection, preventing ordinary DNS-rebinding into local networks.
// The client and SSL context must outlive every in-flight exchange.

/** Asynchronous transport boundary for provider requests over HTTPS. */
class AsyncHttpsClient final {
public:
    /**
     * Construct the asynchronous HTTPS client from the supplied values.
     * @param caFile Ca file.
     * @param maxBodyBytes Max body bytes.
     * @param maxHeaderBytes Max header bytes.
     */
    explicit AsyncHttpsClient(
        std::string caFile = {}, std::size_t maxBodyBytes = 2U * 1024U * 1024U,
        std::size_t maxHeaderBytes = 32768U);
    AsyncHttpsClient(const AsyncHttpsClient&) = delete;
    AsyncHttpsClient& operator=(const AsyncHttpsClient&) = delete;
    /** Release the resources held by this asynchronous HTTPS client. */
    ~AsyncHttpsClient() = default;

    /**
     * Exchange asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable. The resulting @c HttpsResult.
     */
    [[nodiscard]] boost::asio::awaitable<HttpsResult>
    exchange(HttpsRequest request);

private:
    [[nodiscard]] boost::asio::awaitable<HttpsResult>
    exchangeSerialized(HttpsRequest request,
                       std::chrono::steady_clock::time_point deadline);

    boost::asio::ssl::context m_context;
    std::size_t m_maxBodyBytes;
    std::size_t m_maxHeaderBytes;
};

} // namespace openproof::provider::http::async_detail
