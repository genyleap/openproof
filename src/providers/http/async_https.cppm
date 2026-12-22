/*!
 * @file        src/providers/http/async_https.cppm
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

module;

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

export module openproof.provider.transport.https;

export namespace openproof::provider::http::async_detail {

struct HttpsRequest final {
    enum class Method { Get, Post };
    // PublicInternet rejects all special-use/private DNS answers before
    // opening a TCP socket, including mixed public + internal answer sets.
    // PermitPrivate is solely for trusted, explicitly authorized endpoints
    // such as isolated test servers; never derive it from a supplied URL.
    enum class AddressPolicy { PublicInternet, PermitPrivate };
    Method method{Method::Get};
    AddressPolicy addressPolicy{AddressPolicy::PublicInternet};
    std::string host;
    std::uint16_t port{443U};
    std::string target{"/"};
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    // Optional monotonic deadline shared by several consecutive OAuth
    // exchanges. Every operation is bounded by min(timeout, absoluteDeadline).
    // The next hop must never reset the total authorization budget.
    std::chrono::milliseconds timeout{10000};
    std::optional<std::chrono::steady_clock::time_point> absoluteDeadline;
};

struct HttpsResponse final {
    unsigned int status{};
    std::string body;
};

// An explicitly typed and sanitized error; never exposes request credentials,
// OAuth codes, TLS verification internals, or upstream response content.

enum class HttpsFailure {
    None,
    InvalidRequest,
    Timeout,
    Connection,
    Certificate,
    UnsafeAddress,
    ResponseLimit
};

struct HttpsResult final {
    HttpsFailure failure{HttpsFailure::None};
    HttpsResponse response;
    bool success{};
};

// Shared native Boost.Asio/Beast HTTPS client for first-party OAuth providers.
// Does not follow redirects or expose a synchronous fallback. The provider
// policy still owns hostname allowlisting and redirects. The default address
// policy additionally rejects private/special-use resolved IP addresses before
// the first connection, preventing ordinary DNS-rebinding into local networks.
// The client and SSL context must outlive every in-flight exchange.

class AsyncHttpsClient final {
public:
    explicit AsyncHttpsClient(
        std::string caFile = {}, std::size_t maxBodyBytes = 2U * 1024U * 1024U,
        std::size_t maxHeaderBytes = 32768U);
    AsyncHttpsClient(const AsyncHttpsClient&) = delete;
    AsyncHttpsClient& operator=(const AsyncHttpsClient&) = delete;
    ~AsyncHttpsClient() = default;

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
