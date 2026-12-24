#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <latch>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

// Suppress the duplicate thread-context variable instantiation before Asio
// creates any io_context types; the library owns its explicit definition.
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/beast/ssl.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <unistd.h>

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.policy;
import openproof.session;

namespace {

namespace asio = boost::asio;

namespace beast = boost::beast;

namespace beastHttp = beast::http;

namespace fnd = openproof::foundation;

namespace gw = openproof::gateway;

namespace httpAdapter = openproof::gateway::http;

namespace pol = openproof::policy;

namespace sess = openproof::session;

using Tcp = asio::ip::tcp;

constexpr fnd::Instant kNow{std::chrono::milliseconds{1'770'000'000'000}};

class AllowAccess final : public gw::AccessController {
public:
    [[nodiscard]] pol::AuthorizationDecision authorize(
        const sess::AuthenticatedSession&, const gw::Route&,
        const fnd::CorrelationId&) override
    { return pol::AuthorizationDecision::allow("test permit"); }
};

class TerminalProxy final : public gw::ProxyTransport {
public:
    [[nodiscard]] fnd::Result<gw::HttpResponse> send(
        const gw::Endpoint&, const gw::HttpRequest& request, fnd::Duration) override
    {
        gw::HttpResponse response{
            201, gw::Headers{{"content-type", "text/plain"}},
            std::string{"upstream:"} + std::string{request.path()}};
        response.addHeader("set-cookie", "first=one; Secure; HttpOnly");
        response.addHeader("set-cookie", "second=two; Secure; HttpOnly");
        return response;
    }
};

class WaitingHandler final : public gw::HttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        const int active = m_active.fetch_add(1, std::memory_order_relaxed) + 1;
        int seen = m_peak.load(std::memory_order_relaxed);
        while (active > seen && !m_peak.compare_exchange_weak(seen, active,
                std::memory_order_relaxed)) {}
        std::this_thread::sleep_for(std::chrono::milliseconds{60});
        m_active.fetch_sub(1, std::memory_order_relaxed);
        return gw::HttpResponse{200, {}, "ok"};
    }
    [[nodiscard]] int peak() const noexcept { return m_peak.load(); }
private:
    std::atomic<int> m_active{0};
    std::atomic<int> m_peak{0};
};

class CountingFastHandler final : public gw::HttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        received.fetch_add(1, std::memory_order_relaxed);
        return gw::HttpResponse{200, {}, "fast"};
    }
    std::atomic<int> received{0};
};

class DisabledCoroutineHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }

    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        synchronousCalls.fetch_add(1, std::memory_order_relaxed);
        return gw::HttpResponse{200, {}, "legacy-compatible"};
    }

    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest) override
    {
        asynchronousCalls.fetch_add(1, std::memory_order_relaxed);
        co_return gw::HttpResponse{503, {}, "should-not-execute"};
    }

    std::atomic<int> synchronousCalls{0};
    std::atomic<int> asynchronousCalls{0};
};

// An implementation that exposes handleAsync() but never opts in must
// remain on the legacy bounded handler path, not the native dispatcher.

class UnconfiguredCoroutineHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        synchronousCalls.fetch_add(1, std::memory_order_relaxed);
        return gw::HttpResponse{200, {}, "default-denied-native"};
    }

    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest) override
    {
        asynchronousCalls.fetch_add(1, std::memory_order_relaxed);
        co_return gw::HttpResponse{503, {}, "native-opt-in-was-not-configured"};
    }

    std::atomic<int> synchronousCalls{0};
    std::atomic<int> asynchronousCalls{0};
};

class SelectiveCoroutineHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gw::HttpRequest& request) const noexcept override
    {
        return request.path() == "/native";
    }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        synchronousCalls.fetch_add(1, std::memory_order_relaxed);
        return gw::HttpResponse{200, {}, "legacy"};
    }
    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest) override
    {
        asynchronousCalls.fetch_add(1, std::memory_order_relaxed);
        co_return gw::HttpResponse{200, {}, "native"};
    }
    std::atomic<int> synchronousCalls{0};
    std::atomic<int> asynchronousCalls{0};
};

class CoroutineWaitingHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        // This route must never fall back to the synchronous handler.
        throw std::runtime_error{"synchronous fallback was used"};
    }

    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest) override
    {
        const int active = m_active.fetch_add(1, std::memory_order_relaxed) + 1;
        int peak = m_peak.load(std::memory_order_relaxed);
        while (active > peak && !m_peak.compare_exchange_weak(
            peak, active, std::memory_order_relaxed)) {}
        asio::steady_timer timer{co_await asio::this_coro::executor};
        timer.expires_after(std::chrono::milliseconds{125});
        co_await timer.async_wait(asio::use_awaitable);
        m_active.fetch_sub(1, std::memory_order_relaxed);
        co_return gw::HttpResponse{200, {}, "async"};
    }

    [[nodiscard]] int peak() const noexcept { return m_peak.load(); }
private:
    std::atomic<int> m_active{0};
    std::atomic<int> m_peak{0};
};

class DelegatingMetricsFacadeStub final : public gw::HttpHandler {
public:
    explicit DelegatingMetricsFacadeStub(gw::HttpHandler& fallback)
        : m_fallback(&fallback) {}
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
    {
        return m_fallback->handle(std::move(request));
    }
private:
    gw::HttpHandler* m_fallback;
};

class MetricsFacadeStub final : public gw::HttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
    {
        if (request.path() != "/metrics") {
            throw std::runtime_error{"metrics facade handled a non-metrics route"};
        }
        const auto authorization = request.header("authorization");
        if (!authorization || *authorization != "Bearer test-only") {
            return gw::HttpResponse{401,
                gw::Headers{{"cache-control", "no-store"}}, ""};
        }
        return gw::HttpResponse{200,
            gw::Headers{{"content-type", "text/plain"}}, "counter 1"};
    }
};

class CoroutineProxyHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    CoroutineProxyHandler(httpAdapter::BeastProxyTransport& proxy, gw::Endpoint endpoint)
        : m_proxy(&proxy), m_endpoint(std::move(endpoint)) {}
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }

    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        throw std::runtime_error{"synchronous proxy fallback was used"};
    }

    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest request) override
    {
        auto result = co_await m_proxy->sendAsync(
            m_endpoint, std::move(request), std::chrono::seconds{2});
        if (!result) {
            co_return gw::HttpResponse{502, {}, "upstream unavailable"};
        }
        co_return std::move(result).value();
    }

private:
    httpAdapter::BeastProxyTransport* m_proxy;
    gw::Endpoint m_endpoint;
};

class CoroutineThrowingHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        throw std::runtime_error{"wrong handler method"};
    }
    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest) override
    {
        asio::steady_timer timer{co_await asio::this_coro::executor};
        timer.expires_after(std::chrono::milliseconds{2});
        co_await timer.async_wait(asio::use_awaitable);
        throw std::runtime_error{"sensitive coroutine exception"};
    }
};

class ThrowingHandler final : public gw::HttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        throw std::runtime_error{"provider error"};
    }
};

class ClientIpHandler final : public gw::HttpHandler {
public:
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
    {
        const bool forwardingHeaderRemoved = !request.header("x-forwarded-for").has_value();
        return gw::HttpResponse{
            forwardingHeaderRemoved ? 200 : 500, {},
            std::string{request.remoteAddress()}};
    }
};

template <typename T, void (*Deleter)(T*)>
struct ProxyTlsOwned final {
    explicit ProxyTlsOwned(T* value) : ptr(value) {}
    ~ProxyTlsOwned() noexcept { if (ptr) Deleter(ptr); }
    ProxyTlsOwned(const ProxyTlsOwned&) = delete;
    ProxyTlsOwned& operator=(const ProxyTlsOwned&) = delete;
    T* get() const noexcept { return ptr; }
    T* ptr;
};

void freeProxyTlsBio(BIO* value) { BIO_free(value); }

struct DelayedCloseTlsProxyPeer final {
    asio::io_context io;
    asio::ssl::context tls{asio::ssl::context::tls_server};
    Tcp::acceptor acceptor{io, Tcp::endpoint{
        asio::ip::address_v4::loopback(), 0U}};
    std::thread peer;
    std::string caFile;
    bool observedRequest{false};

    DelayedCloseTlsProxyPeer()
    {
        // A fresh temporary self-signed CA is used only for this localhost
        // test. No production private key or certificate enters the repo.
        ProxyTlsOwned<EVP_PKEY, EVP_PKEY_free> key{
            EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519")};
        ProxyTlsOwned<X509, X509_free> cert{X509_new()};
        if (!key.get() || !cert.get()
            || X509_set_version(cert.get(), 2) != 1
            || ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 61) != 1
            || !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -30)
            || !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600)
            || X509_set_pubkey(cert.get(), key.get()) != 1) {
            throw std::runtime_error{"Gateway TLS test certificate generation failed"};
        }
        X509_NAME* name = X509_get_subject_name(cert.get());
        if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>("localhost"),
                -1, -1, 0) != 1
            || X509_set_issuer_name(cert.get(), name) != 1) {
            throw std::runtime_error{"Gateway TLS test certificate subject failed"};
        }
        X509V3_CTX context;
        X509V3_set_ctx(&context, cert.get(), cert.get(), nullptr, nullptr, 0);
        ProxyTlsOwned<X509_EXTENSION, X509_EXTENSION_free> san{
            X509V3_EXT_conf_nid(nullptr, &context, NID_subject_alt_name,
                                const_cast<char*>("DNS:localhost"))};
        if (!san.get() || X509_add_ext(cert.get(), san.get(), -1) != 1
            || X509_sign(cert.get(), key.get(), nullptr) <= 0
            || SSL_CTX_use_certificate(tls.native_handle(), cert.get()) != 1
            || SSL_CTX_use_PrivateKey(tls.native_handle(), key.get()) != 1) {
            throw std::runtime_error{"Gateway TLS fixture identity failed"};
        }
        ProxyTlsOwned<BIO, freeProxyTlsBio> encoded{BIO_new(BIO_s_mem())};
        if (!encoded.get() || PEM_write_bio_X509(
                encoded.get(), cert.get()) != 1) {
            throw std::runtime_error{"Gateway TLS fixture CA encoding failed"};
        }
        BUF_MEM* data = nullptr;
        BIO_get_mem_ptr(encoded.get(), &data);
        if (!data || !data->data || data->length == 0U) {
            throw std::runtime_error{"Gateway TLS fixture CA is empty"};
        }
        char templatePath[] = "/tmp/openproof-gateway-tls-ca-XXXXXX";
        const int fd = mkstemp(templatePath);
        if (fd < 0) throw std::runtime_error{"Gateway TLS fixture CA file failed"};
        close(fd);
        caFile.assign(templatePath);
        std::ofstream ca{caFile, std::ios::binary};
        ca.write(data->data, static_cast<std::streamsize>(data->length));
        ca.close();
        if (!ca.good()) throw std::runtime_error{"Gateway TLS fixture CA save failed"};
    }

    ~DelayedCloseTlsProxyPeer()
    {
        boost::system::error_code ignored;
        acceptor.close(ignored);
        if (peer.joinable()) peer.join();
        if (!caFile.empty()) std::filesystem::remove(caFile);
    }

    [[nodiscard]] std::uint16_t port() const
    {
        return acceptor.local_endpoint().port();
    }

    void start(bool headOnly = false)
    {
        peer = std::thread{[this, headOnly] {
            try {
                Tcp::socket socket{io};
                acceptor.accept(socket);
                asio::ssl::stream<Tcp::socket> stream{
                    std::move(socket), tls};
                stream.handshake(asio::ssl::stream_base::server);
                beast::flat_buffer buffer;
                beastHttp::request<beastHttp::string_body> request;
                beastHttp::read(stream, buffer, request);
                observedRequest = request.target() == "/native-tls-proxy"
                    && request.method() == (headOnly ? beastHttp::verb::head : beastHttp::verb::get);

                beastHttp::response<beastHttp::string_body> response{
                    beastHttp::status::ok, request.version()};
                response.set(beastHttp::field::content_type, "text/plain");
                response.keep_alive(false);
                if (headOnly) {
                    // No body is transmitted for HEAD, despite the nonzero
                    // representation length. Keep the TLS socket open too.
                    response.content_length(1024U);
                    beastHttp::response_serializer<beastHttp::string_body> serializer{response};
                    beastHttp::write_header(stream, serializer);
                } else {
                    response.body() = "gateway-tls-complete";
                    response.prepare_payload();
                    beastHttp::write(stream, response);
                }
                // Intentionally do not send TLS close_notify yet. The
                // client must not wait after completing HTTP response framing.
                std::this_thread::sleep_for(std::chrono::milliseconds{750});
                boost::system::error_code ignored;
                stream.shutdown(ignored);
            } catch (const std::exception&) {
                // A one-shot client closing before shutdown is expected.
            }
        }};
    }
};

struct CoreFixture {
    CoreFixture()
        : clock(kNow), signer(gw::TrustedContextSigner::create(
              clock, gw::TrustedContextKey::create(fnd::SecretString{
                  "abcdef0123456789abcdef0123456789"}).value(),
              std::chrono::seconds{30}).value()),
          sessions(repository, clock,
              sess::SessionKey::create(fnd::SecretString{
                  "0123456789abcdef0123456789abcdef"}).value(),
              sess::SessionPolicy::create(std::chrono::hours{1},
                                          std::chrono::minutes{10}).value()),
          limiter(gw::TokenBucketRateLimiter::create(clock, 100.0, 100.0, 1000U).value()),
          circuits(gw::CircuitBreaker::create(clock, 2U, std::chrono::seconds{10}).value())
    {
    }
    fnd::ManualClockSource clock;
    gw::TrustedContextSigner signer;
    sess::InMemorySessionRepository repository;
    sess::SessionService sessions;
    AllowAccess access;
    gw::TokenBucketRateLimiter limiter;
    gw::StaticServiceDiscovery discovery;
    gw::WeightedRoundRobin balancer;
    gw::CircuitBreaker circuits;
};

[[nodiscard]] gw::Route route(gw::HttpMethod method = gw::HttpMethod::Get)
{
    return gw::Route::create(gw::RouteId{"route"}, method, "/api",
                             gw::ServiceId{"service"}, false, {}, {}, {}).value();
}

[[nodiscard]] httpAdapter::ServerConfig serverConfig(
    std::size_t bodyLimit = 1024U, std::size_t maximumConnections = 64U)
{
    return httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, bodyLimit, std::chrono::seconds{2},
        std::chrono::seconds{2}, maximumConnections, 2U).value();
}

[[nodiscard]] beastHttp::response<beastHttp::string_body>
sendRequest(std::uint16_t port, beastHttp::verb method, std::string target,
            std::string body = {}, std::string largeHeader = {},
            std::string forwardedClientIp = {}, std::string bearerToken = {})
{
    asio::io_context context;
    Tcp::resolver resolver{context};
    beast::tcp_stream stream{context};
    stream.expires_after(std::chrono::seconds{3});
    stream.connect(resolver.resolve("127.0.0.1", std::to_string(port)));
    beastHttp::request<beastHttp::string_body> request{method, std::move(target), 11};
    request.set(beastHttp::field::host, "localhost");
    if (!bearerToken.empty()) request.set(beastHttp::field::authorization, bearerToken);
    if (!largeHeader.empty()) request.set("x-large", largeHeader);
    if (!forwardedClientIp.empty()) {
        request.set("x-forwarded-for", std::move(forwardedClientIp));
    }
    request.body() = std::move(body);
    request.prepare_payload();
    beastHttp::write(stream, request);
    beast::flat_buffer buffer;
    beastHttp::response_parser<beastHttp::string_body> parser;
    parser.skip(method == beastHttp::verb::head);
    beastHttp::read(stream, buffer, parser);
    return parser.release();
}

class NativeHeadMetadataHandler final : public httpAdapter::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        throw std::runtime_error{"unexpected synchronous HEAD handler"};
    }
    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest request) override
    {
        if (request.path() == "/metadata") {
            co_return gw::HttpResponse{200, gw::Headers{{"content-length", "1024"}}, ""};
        }
        if (request.path() == "/empty") {
            co_return gw::HttpResponse{204, gw::Headers{{"content-length", "0"}}, ""};
        }
        co_return gw::HttpResponse{200, {}, "hello"};
    }
};

TEST(BeastHttpIntegrationTest, NativeHeadPreservesRepresentationLengthAndOmitsBody)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto metadata = sendRequest(server.boundPort(), beastHttp::verb::head, "/metadata");
    EXPECT_EQ(metadata.result_int(), 200U);
    EXPECT_EQ(metadata[beastHttp::field::content_length], "1024");
    EXPECT_TRUE(metadata.body().empty());
    EXPECT_EQ(metadata.count(beastHttp::field::transfer_encoding), 0U);
    const auto generated = sendRequest(server.boundPort(), beastHttp::verb::head, "/generated");
    EXPECT_EQ(generated.result_int(), 200U);
    EXPECT_EQ(generated[beastHttp::field::content_length], "5");
    EXPECT_TRUE(generated.body().empty());
    const auto empty = sendRequest(server.boundPort(), beastHttp::verb::head, "/empty");
    EXPECT_EQ(empty.result_int(), 204U);
    EXPECT_EQ(empty.count(beastHttp::field::content_length), 0U);
    const auto get = sendRequest(server.boundPort(), beastHttp::verb::get, "/generated");
    EXPECT_EQ(get.body(), "hello");
    EXPECT_EQ(get[beastHttp::field::content_length], "5");
    server.stop();
}

[[nodiscard]] beastHttp::response<beastHttp::string_body>
readPersistentResponse(beast::tcp_stream& stream, beast::flat_buffer& buffer,
                       beastHttp::verb method)
{
    beastHttp::response_parser<beastHttp::string_body> parser;
    parser.skip(method == beastHttp::verb::head);
    beastHttp::read(stream, buffer, parser);
    return parser.release();
}

void writePersistentRequest(beast::tcp_stream& stream, beastHttp::verb method, std::string target,
                            bool keepAlive = true, std::string authorization = {},
                            std::string body = {})
{
    beastHttp::request<beastHttp::string_body> request{method, std::move(target), 11U};
    request.set(beastHttp::field::host, "localhost");
    if (!authorization.empty()) request.set(beastHttp::field::authorization, authorization);
    request.keep_alive(keepAlive);
    request.body() = std::move(body);
    request.prepare_payload();
    beastHttp::write(stream, request);
}

[[nodiscard]] bool awaitSocketClosure(Tcp::socket& socket)
{
    boost::system::error_code error;
    socket.non_blocking(true, error);
    if (error) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{3};
    while (std::chrono::steady_clock::now() < deadline) {
        char byte{};
        const auto received = socket.read_some(asio::buffer(&byte, 1U), error);
        if (error == asio::error::eof || error == asio::error::connection_reset) return true;
        if (received != 0U || (error != asio::error::would_block
                             && error != asio::error::try_again)) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    return false;
}

TEST(BeastHttpIntegrationTest, PersistentRequestsRecheckAuthorizationAndHonorClose)
{
    class AuthHandler final : public gw::HttpHandler {
    public:
        [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
        {
            ++calls;
            const auto credential = request.header("authorization");
            if (!credential || *credential != "Bearer valid") {
                return gw::HttpResponse{401, {}, "denied"};
            }
            return gw::HttpResponse{200, {}, "allowed"};
        }
        std::atomic<int> calls{0};
    } handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    const auto request = [&](std::string credential, bool keepAlive) {
        writePersistentRequest(stream, beastHttp::verb::get, "/", keepAlive,
                                                 std::move(credential));
        return readPersistentResponse(stream, buffer, beastHttp::verb::get);
    };
    const auto allowed = request("Bearer valid", true);
    EXPECT_EQ(allowed.result_int(), 200U);
    EXPECT_TRUE(allowed.keep_alive());
    const auto denied = request("", true);
    EXPECT_EQ(denied.result_int(), 401U);
    EXPECT_TRUE(denied.keep_alive());
    const auto last = request("Bearer valid", false);
    EXPECT_EQ(last.result_int(), 200U);
    EXPECT_FALSE(last.keep_alive());
    EXPECT_EQ(handler.calls.load(), 3);
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentHeadAndNoContentPreserveFramingAndBufferedRequests)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    // Send both before reading either; the listener must process sequentially
    // and retain bytes already read beyond the first request.
    writePersistentRequest(stream, beastHttp::verb::head, "/metadata");
    writePersistentRequest(stream, beastHttp::verb::get, "/empty");
    const auto metadata = readPersistentResponse(stream, buffer, beastHttp::verb::head);
    EXPECT_EQ(metadata.result_int(), 200U);
    EXPECT_EQ(metadata[beastHttp::field::content_length], "1024");
    EXPECT_TRUE(metadata.body().empty());
    EXPECT_TRUE(metadata.keep_alive());
    const auto empty = readPersistentResponse(stream, buffer, beastHttp::verb::get);
    EXPECT_EQ(empty.result_int(), 204U);
    EXPECT_TRUE(empty.body().empty());
    EXPECT_TRUE(empty.keep_alive());
    writePersistentRequest(stream, beastHttp::verb::get, "/generated", false);
    const auto last = readPersistentResponse(stream, buffer, beastHttp::verb::get);
    EXPECT_EQ(last.body(), "hello");
    EXPECT_FALSE(last.keep_alive());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentConnectionRetainsParserLimitsAndClosesOnFailure)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig(32U)};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    writePersistentRequest(stream, beastHttp::verb::get, "/generated");
    ASSERT_TRUE(readPersistentResponse(stream, buffer, beastHttp::verb::get).keep_alive());
    writePersistentRequest(stream, beastHttp::verb::post, "/generated",
                                              true, {}, std::string(64U, 'x'));
    const auto rejected = readPersistentResponse(stream, buffer, beastHttp::verb::post);
    EXPECT_EQ(rejected.result(), beastHttp::status::payload_too_large);
    EXPECT_FALSE(rejected.keep_alive());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentConnectionRejectsAmbiguousFraming)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    writePersistentRequest(stream, beastHttp::verb::get, "/generated");
    ASSERT_TRUE(readPersistentResponse(stream, buffer, beastHttp::verb::get).keep_alive());
    const std::string malformed = "POST /generated HTTP/1.1\r\n"
        "Host: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    asio::write(stream.socket(), asio::buffer(malformed));
    const auto rejected = readPersistentResponse(stream, buffer, beastHttp::verb::post);
    EXPECT_EQ(rejected.result(), beastHttp::status::bad_request);
    EXPECT_FALSE(rejected.keep_alive());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentConnectionHonorsExplicitResponseClose)
{
    class TerminalHandler final : public gw::HttpHandler {
    public:
        [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
        {
            return gw::HttpResponse{200, gw::Headers{{"connection", "close"}}, "terminal"};
        }
    } handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    writePersistentRequest(stream, beastHttp::verb::get, "/");
    const auto terminal = readPersistentResponse(stream, buffer, beastHttp::verb::get);
    EXPECT_EQ(terminal.body(), "terminal");
    EXPECT_FALSE(terminal.keep_alive());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentConnectionEnforcesRequestBudget)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    for (std::size_t index = 1U; index <= 100U; ++index) {
        writePersistentRequest(stream, beastHttp::verb::get, "/generated");
        const auto response = readPersistentResponse(stream, buffer, beastHttp::verb::get);
        ASSERT_EQ(response.body(), "hello");
        ASSERT_EQ(response.keep_alive(), index < 100U);
    }
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, PersistentConnectionExpiresWhenIdle)
{
    NativeHeadMetadataHandler handler;
    const auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::milliseconds{250},
        std::chrono::seconds{2}, 64U, 2U).value();
    httpAdapter::BeastHttpServer server{handler, config};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    writePersistentRequest(stream, beastHttp::verb::get, "/generated");
    ASSERT_TRUE(readPersistentResponse(stream, buffer, beastHttp::verb::get).keep_alive());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
    server.stop();
}

TEST(BeastHttpIntegrationTest, StopClosesIdlePersistentSocketBeforeDestruction)
{
    NativeHeadMetadataHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
    beast::flat_buffer buffer;
    writePersistentRequest(stream, beastHttp::verb::get, "/generated");
    ASSERT_TRUE(readPersistentResponse(stream, buffer, beastHttp::verb::get).keep_alive());
    server.stop();
    EXPECT_FALSE(server.running());
    EXPECT_TRUE(awaitSocketClosure(stream.socket()));
}

TEST(BeastHttpIntegrationTest, BlockingHandlersDoNotOccupySocketEventLoop)
{
    WaitingHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    std::atomic<int> success{0};
    std::vector<std::thread> clients;
    clients.reserve(12);
    for (int index = 0; index < 12; ++index) {
        clients.emplace_back([&] {
            try {
                const auto response = sendRequest(server.boundPort(),
                    beastHttp::verb::get, "/");
                if (response.result() == beastHttp::status::ok && response.body() == "ok") {
                    success.fetch_add(1);
                }
            } catch (...) {}
        });
    }
    for (auto& client : clients) client.join();
    EXPECT_EQ(success.load(), 12);
    EXPECT_GE(handler.peak(), 3);
    server.stop();
}

TEST(BeastHttpIntegrationTest, NativeDispatchRequiresExplicitOptIn)
{
    UnconfiguredCoroutineHandler handler;
    EXPECT_FALSE(handler.nativeEnabled());
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native-unconfigured");
    EXPECT_EQ(response.result(), beastHttp::status::ok);
    EXPECT_EQ(response.body(), "default-denied-native");
    EXPECT_EQ(handler.synchronousCalls.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(handler.asynchronousCalls.load(std::memory_order_relaxed), 0);
    server.stop();
}

TEST(BeastHttpIntegrationTest, SelectiveNativeDispatchPreservesLegacyRoutes)
{
    SelectiveCoroutineHandler handler;
    EXPECT_FALSE(handler.nativeEnabled());
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto native = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native");
    const auto legacy = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/legacy");
    EXPECT_EQ(native.result(), beastHttp::status::ok);
    EXPECT_EQ(native.body(), "native");
    EXPECT_EQ(legacy.result(), beastHttp::status::ok);
    EXPECT_EQ(legacy.body(), "legacy");
    EXPECT_EQ(handler.asynchronousCalls.load(), 1);
    EXPECT_EQ(handler.synchronousCalls.load(), 1);
    server.stop();
}

TEST(BeastHttpIntegrationTest, RouteOverlayPreservesCompatibilityAndDeniesUnreadySecrets)
{
    CountingFastHandler compatibility;
    SelectiveCoroutineHandler native;
    httpAdapter::CoroutineRouteOverlay overlay{
        compatibility, native, {"/native", "/native-unavailable"}};
    EXPECT_FALSE(overlay.nativeEnabled());
    httpAdapter::BeastHttpServer server{overlay, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto permitted = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native");
    const auto normal = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/legacy");
    const auto nearMatch = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native-other");
    const auto denied = sendRequest(
        server.boundPort(), beastHttp::verb::post, "/native-unavailable",
        R"({"password":"redacted-test-credential"})");

    EXPECT_EQ(permitted.result(), beastHttp::status::ok);
    EXPECT_EQ(permitted.body(), "native");
    EXPECT_EQ(normal.result(), beastHttp::status::ok);
    EXPECT_EQ(normal.body(), "fast");
    EXPECT_EQ(nearMatch.result(), beastHttp::status::ok);
    EXPECT_EQ(nearMatch.body(), "fast");
    EXPECT_EQ(denied.result(), beastHttp::status::service_unavailable);
    EXPECT_EQ(denied.at("cache-control"), "no-store");
    EXPECT_EQ(denied.body().find("redacted-test-credential"), std::string::npos);
    EXPECT_EQ(native.asynchronousCalls.load(), 1);
    EXPECT_EQ(native.synchronousCalls.load(), 0);
    EXPECT_EQ(compatibility.received.load(), 2);
    server.stop();
}

// Migrating a read-only route must not hijack the same path's PATCH/PUT
// compatibility handlers. Security-critical strict-path overlays still
// refuse ALL methods rather than silently falling back to blocking auth.

TEST(BeastHttpIntegrationTest, StrictMethodPrefixNeverFallsBackForReads)
{
    CountingFastHandler compatibility;
    SelectiveCoroutineHandler native;
    httpAdapter::CoroutineRouteOverlay overlay{
        compatibility,native,{}, {}, {},{{"/directory/",gw::HttpMethod::Get}}};
    httpAdapter::BeastHttpServer server{overlay,serverConfig()};
    ASSERT_TRUE(server.start());
    const auto denied=sendRequest(server.boundPort(),beastHttp::verb::get,"/directory/users");
    const auto write=sendRequest(server.boundPort(),beastHttp::verb::patch,"/directory/users","{}");
    const auto near=sendRequest(server.boundPort(),beastHttp::verb::get,"/directory-other/users");
    EXPECT_EQ(denied.result(),beastHttp::status::service_unavailable);
    EXPECT_EQ(write.result(),beastHttp::status::ok);
    EXPECT_EQ(near.result(),beastHttp::status::ok);
    EXPECT_EQ(compatibility.received.load(),2);
    EXPECT_EQ(native.synchronousCalls.load(),0);
    server.stop();
}

TEST(BeastHttpIntegrationTest, MethodScopedNativeGetPreservesLegacyPatchAndStrictPaths)
{
    CountingFastHandler compatibility;
    SelectiveCoroutineHandler native;
    httpAdapter::CoroutineRouteOverlay overlay{
        compatibility, native, {"/native-unavailable"},
        {{"/native", gw::HttpMethod::Get},
         {"/native-unsupported", gw::HttpMethod::Get}}};
    EXPECT_TRUE(overlay.nativeEnabledFor(gw::HttpRequest::create(
        gw::HttpMethod::Get, "/native", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"method-native-get"}).value()));
    EXPECT_FALSE(overlay.nativeEnabledFor(gw::HttpRequest::create(
        gw::HttpMethod::Patch, "/native", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"method-compat-patch"}).value()));
    httpAdapter::BeastHttpServer server{overlay, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto read = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native");
    const auto update = sendRequest(
        server.boundPort(), beastHttp::verb::patch, "/native", "{}");
    const auto updatePut = sendRequest(
        server.boundPort(), beastHttp::verb::put, "/native", "{}");
    const auto unsupported = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/native-unsupported");
    const auto strict = sendRequest(
        server.boundPort(), beastHttp::verb::patch, "/native-unavailable", "{}");

    EXPECT_EQ(read.result(), beastHttp::status::ok);
    EXPECT_EQ(read.body(), "native");
    EXPECT_EQ(update.result(), beastHttp::status::ok);
    EXPECT_EQ(update.body(), "fast");
    EXPECT_EQ(updatePut.result(), beastHttp::status::ok);
    EXPECT_EQ(updatePut.body(), "fast");
    EXPECT_EQ(unsupported.result(), beastHttp::status::ok);
    EXPECT_EQ(unsupported.body(), "fast");
    EXPECT_EQ(strict.result(), beastHttp::status::service_unavailable);
    EXPECT_EQ(native.asynchronousCalls.load(), 1);
    EXPECT_EQ(native.synchronousCalls.load(), 0);
    EXPECT_EQ(compatibility.received.load(), 3);
    server.stop();
}

TEST(BeastHttpIntegrationTest, ExactDirectRoutePreservesStrictDenialAndMethodIsolation)
{
    CountingFastHandler compatibility;
    SelectiveCoroutineHandler native, direct;
    DisabledCoroutineHandler disabled;
    using Overlay=httpAdapter::CoroutineRouteOverlay;
    EXPECT_THROW((Overlay{compatibility,native,{"/native"},{},{},{},
        {{"/unregistered",gw::HttpMethod::Get,&direct}}}),std::invalid_argument);
    EXPECT_THROW((Overlay{compatibility,native,{"/native"},{},{},{},
        {{"/native",gw::HttpMethod::Get,&direct},{"/native",gw::HttpMethod::Get,&disabled}}}),std::invalid_argument);
    Overlay overlay{compatibility,native,{"/native"},{},{},{},
        {{"/native",gw::HttpMethod::Get,&direct},{"/native",gw::HttpMethod::Post,&disabled}}};
    httpAdapter::BeastHttpServer server{overlay,serverConfig()};
    ASSERT_TRUE(server.start());
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/native").body(),"native");
    const auto denied=sendRequest(server.boundPort(),beastHttp::verb::post,"/native","fixture");
    EXPECT_EQ(denied.result_int(),503U);
    EXPECT_EQ(denied.at("cache-control"),"no-store");
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::patch,"/native").body(),"native");
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/native-other").body(),"fast");
    EXPECT_EQ(direct.asynchronousCalls.load(),1);
    EXPECT_EQ(native.asynchronousCalls.load(),1);
    EXPECT_EQ(disabled.asynchronousCalls.load(),0);
    EXPECT_EQ(disabled.synchronousCalls.load(),0);
    EXPECT_EQ(direct.synchronousCalls.load(),0);
    EXPECT_EQ(compatibility.received.load(),1);
    server.stop();
}

TEST(BeastHttpIntegrationTest, DirectRouteOverlayAsyncCannotCallLegacyHandler)
{
    CountingFastHandler compatibility;
    SelectiveCoroutineHandler native;
    DisabledCoroutineHandler disabled;
    httpAdapter::CoroutineRouteOverlay overlay{compatibility, native, {"/native"},{},{},{},
        {{"/native",gw::HttpMethod::Post,&disabled}}};
    asio::io_context io;
    std::optional<gw::HttpResponse> result, deniedDirect;
    auto call = [&]() -> asio::awaitable<void> {
        auto request = gw::HttpRequest::create(
            gw::HttpMethod::Post, "/legacy", {},
            "sensitive-test-body", "127.0.0.1",
            fnd::CorrelationId{"overlay-direct-deny"}).value();
        result.emplace(co_await overlay.handleAsync(std::move(request)));
        auto strictRequest = gw::HttpRequest::create(
            gw::HttpMethod::Post, "/native", {},
            "sensitive-test-body", "127.0.0.1",
            fnd::CorrelationId{"overlay-disabled-direct-deny"}).value();
        deniedDirect.emplace(co_await overlay.handleAsync(std::move(strictRequest)));
    };
    auto future = asio::co_spawn(io, call(), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->status(), 503);
    EXPECT_EQ(result->headers().at("cache-control"), "no-store");
    ASSERT_TRUE(deniedDirect.has_value());
    EXPECT_EQ(deniedDirect->status(), 503);
    EXPECT_EQ(deniedDirect->headers().at("cache-control"), "no-store");
    EXPECT_EQ(disabled.asynchronousCalls.load(), 0);
    EXPECT_EQ(disabled.synchronousCalls.load(), 0);
    EXPECT_EQ(compatibility.received.load(), 0);
    EXPECT_EQ(native.asynchronousCalls.load(), 0);
}

TEST(BeastHttpIntegrationTest, DisabledCoroutineCapabilityUsesOriginalWireHandler)
{
    DisabledCoroutineHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/auth/web3/start");
    EXPECT_EQ(response.result(), beastHttp::status::ok);
    EXPECT_EQ(response.body(), "legacy-compatible");
    EXPECT_EQ(handler.synchronousCalls.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(handler.asynchronousCalls.load(std::memory_order_relaxed), 0);
    server.stop();
}

TEST(BeastHttpIntegrationTest, DisabledCoroutineBehindMetricsKeepsLegacyDispatch)
{
    DisabledCoroutineHandler fallback;
    DelegatingMetricsFacadeStub metricsFacade{fallback};
    httpAdapter::CoroutineMetricsAdapter wrapper{
        metricsFacade, fallback, [](gw::HttpMethod, int, double) {}};
    EXPECT_FALSE(wrapper.nativeEnabled());
    httpAdapter::BeastHttpServer server{wrapper, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/auth/web3/start");
    EXPECT_EQ(response.result(), beastHttp::status::ok);
    EXPECT_EQ(response.body(), "legacy-compatible");
    EXPECT_EQ(fallback.synchronousCalls.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(fallback.asynchronousCalls.load(std::memory_order_relaxed), 0);
    server.stop();
}

TEST(BeastHttpIntegrationTest, CoroutineHandlerSuspendsWithoutOccupyingPoolWorkers)
{
    CoroutineWaitingHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    std::atomic<int> success{0};
    std::latch simultaneousStart{17};
    std::vector<std::thread> clients;
    clients.reserve(16);
    for (int index = 0; index < 16; ++index) {
        clients.emplace_back([&] {
            simultaneousStart.count_down();
            simultaneousStart.wait();
            try {
                const auto response = sendRequest(server.boundPort(),
                    beastHttp::verb::get, "/");
                if (response.result() == beastHttp::status::ok
                    && response.body() == "async") {
                    success.fetch_add(1, std::memory_order_relaxed);
                }
            } catch (...) {}
        });
    }
    simultaneousStart.count_down();
    simultaneousStart.wait();
    for (auto& client : clients) client.join();
    EXPECT_EQ(success.load(), 16);
    // The bounded worker pool has only 8 threads. A real suspension must
    // allow more than 8 outstanding handler coroutines simultaneously.
    EXPECT_GT(handler.peak(), 8);
    server.stop();
}

TEST(BeastHttpIntegrationTest, NativeHandlersSuspendWithOneExplicitHandlerWorker)
{
    CoroutineWaitingHandler handler;
    auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 64U, 2U, false, 1U);
    ASSERT_TRUE(config);
    EXPECT_EQ(config->handlerThreads(), 1U);
    EXPECT_EQ(serverConfig().handlerThreads(), 8U);
    EXPECT_FALSE(httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 64U, 2U, false, 17U));
    httpAdapter::BeastHttpServer server{handler, std::move(config).value()};
    ASSERT_TRUE(server.start());
    std::atomic<int> success{0};
    std::latch simultaneousStart{17};
    std::vector<std::thread> clients;
    clients.reserve(16);
    for (int index = 0; index < 16; ++index) {
        clients.emplace_back([&] {
            simultaneousStart.count_down();
            simultaneousStart.wait();
            try {
                const auto response = sendRequest(server.boundPort(),
                    beastHttp::verb::get, "/");
                if (response.result() == beastHttp::status::ok
                    && response.body() == "async") {
                    success.fetch_add(1, std::memory_order_relaxed);
                }
            } catch (...) {}
        });
    }
    simultaneousStart.count_down();
    simultaneousStart.wait();
    for (auto& client : clients) client.join();
    EXPECT_EQ(success.load(), 16);
    // A single worker must still permit overlapping native suspensions.
    EXPECT_GT(handler.peak(), 8);
    server.stop();
}

TEST(BeastHttpIntegrationTest, IndependentPendingBudgetRejectsExcessAndRecovers)
{
    class HeldHandler final : public httpAdapter::CoroutineHttpHandler {
    public:
        bool nativeEnabled() const noexcept override { return true; }
        gw::HttpResponse handle(gw::HttpRequest) override
        { throw std::runtime_error{"unexpected synchronous path"}; }
        asio::awaitable<gw::HttpResponse> handleAsync(gw::HttpRequest) override
        {
            entered.fetch_add(1);
            asio::steady_timer timer{co_await asio::this_coro::executor};
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            while (!release.load() && std::chrono::steady_clock::now() < deadline) {
                timer.expires_after(std::chrono::milliseconds{5});
                co_await timer.async_wait(asio::use_awaitable);
            }
            co_return gw::HttpResponse{200, {}, "admitted"};
        }
        std::atomic<int> entered{0};
        std::atomic<bool> release{false};
    } handler;
    auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{8},
        std::chrono::seconds{8}, 256U, 1U, false, 1U, true, 2U);
    ASSERT_TRUE(config);
    EXPECT_EQ(config->pendingHandlers(), 2U);
    EXPECT_EQ(httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{8},
        std::chrono::seconds{8}, 4096U, 1U, false, 1U, true).value().pendingHandlers(), 64U);
    EXPECT_FALSE(httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{8},
        std::chrono::seconds{8}, 4096U, 1U, false, 1U, true, 257U));
    EXPECT_FALSE(httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{8},
        std::chrono::seconds{8}, 64U, 1U, false, 1U, true, 128U));
    httpAdapter::BeastHttpServer server{handler, std::move(config).value()};
    ASSERT_TRUE(server.start());
    const auto port = server.boundPort();
    auto call = [port] { return sendRequest(port, beastHttp::verb::get, "/"); };
    auto first = std::async(std::launch::async, call);
    auto second = std::async(std::launch::async, call);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
    while (handler.entered.load() != 2 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    EXPECT_EQ(handler.entered.load(), 2);
    auto rejected = std::async(std::launch::async, call);
    const auto response = rejected.get();
    EXPECT_EQ(response.result_int(), 503U);
    EXPECT_EQ(response[beastHttp::field::retry_after], "1");
    EXPECT_EQ(handler.entered.load(), 2);
    handler.release.store(true);
    EXPECT_EQ(first.get().result_int(), 200U);
    EXPECT_EQ(second.get().result_int(), 200U);
    EXPECT_EQ(call().result_int(), 200U);
    EXPECT_EQ(handler.entered.load(), 3);
    server.stop();
}

// Diagnostic reproduction of actual C128 transport concurrency, at the
// unchanged single-reactor/single-handler default admission policy.
// Hold the existing 64 in-flight handler permits, then exercise all six
// mixed-route shapes over persistent sockets. Explicit reactor-safe work
// progresses independently while the worker overload response is unchanged.
TEST(BeastHttpIntegrationTest, PersistentMixedClientsIsolateWorkerAdmissionAtC128)
{
    class MixedHandler final : public httpAdapter::CoroutineHttpHandler {
    public:
        bool nativeEnabled() const noexcept override { return true; }
        bool reactorSafeFor(const gw::HttpRequest& request) const noexcept override
        {
            return request.path() == "/.well-known/openid-configuration"
                || request.path() == "/.well-known/jwks.json";
        }
        gw::HttpResponse handle(gw::HttpRequest) override
        { throw std::runtime_error{"unexpected synchronous path"}; }
        asio::awaitable<gw::HttpResponse> handleAsync(gw::HttpRequest request) override
        {
            if (reactorSafeFor(request))
                co_return gw::HttpResponse{200, {}, "reactor"};
            entered.fetch_add(1);
            asio::steady_timer timer{co_await asio::this_coro::executor};
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{12};
            while (!release.load() && std::chrono::steady_clock::now() < deadline) {
                timer.expires_after(std::chrono::milliseconds{5});
                co_await timer.async_wait(asio::use_awaitable);
            }
            co_return gw::HttpResponse{200, {}, "admitted"};
        }
        std::atomic<std::size_t> entered{0U};
        std::atomic<bool> release{false};
    } handler;
    constexpr std::size_t clientCount = 128U;
    constexpr std::size_t admissionLimit = 64U;
    const auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 64U * 1024U, 8U * 1024U * 1024U,
        std::chrono::seconds{15}, std::chrono::seconds{15},
        4096U, 1U, false, 1U, true);
    ASSERT_TRUE(config);
    ASSERT_EQ(config->pendingHandlers(), admissionLimit);
    httpAdapter::BeastHttpServer server{handler, config.value()};
    ASSERT_TRUE(server.start());
    struct ReleaseGuard final {
        std::atomic<bool>& release;
        ~ReleaseGuard() { release.store(true); }
    } guard{handler.release};

    const std::array<std::string_view, 6U> routes{
        "/health/ready", "/.well-known/openid-configuration",
        "/.well-known/jwks.json", "/oauth/userinfo",
        "/api/ping", "/oauth/introspect"};
    const std::array<std::string_view, 4U> workerRoutes{
        "/health/ready", "/oauth/userinfo", "/api/ping", "/oauth/introspect"};
    const auto methodFor = [](std::string_view path) {
        return path == "/oauth/introspect" ? beastHttp::verb::post : beastHttp::verb::get;
    };
    asio::io_context context;
    std::vector<std::unique_ptr<beast::tcp_stream>> clients;
    std::vector<beast::flat_buffer> buffers;
    clients.reserve(clientCount);
    buffers.reserve(clientCount);
    const auto send = [&](std::size_t index, std::string_view route) {
        writePersistentRequest(*clients[index], methodFor(route), std::string{route},
                              true, {}, route == "/oauth/introspect" ? "token=fixture" : "");
    };
    const auto read = [&](std::size_t index, std::string_view route) {
        return readPersistentResponse(*clients[index], buffers[index], methodFor(route));
    };

    // Warm each distinct connection, then reuse all sockets for a burst.
    for (std::size_t index = 0U; index < clientCount; ++index) {
        clients.emplace_back(std::make_unique<beast::tcp_stream>(context));
        buffers.emplace_back();
        clients.back()->connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
        send(index, routes[2U]);
        const auto warm = read(index, routes[2U]);
        ASSERT_EQ(warm.result_int(), 200U);
        ASSERT_TRUE(warm.keep_alive());
    }
    for (std::size_t index = 0U; index < admissionLimit; ++index)
        send(index, workerRoutes[index % workerRoutes.size()]);
    const auto reached = std::chrono::steady_clock::now() + std::chrono::seconds{3};
    while (handler.entered.load() != admissionLimit && std::chrono::steady_clock::now() < reached)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    ASSERT_EQ(handler.entered.load(), admissionLimit);

    // At saturation, the 65th worker receives the same hard terminal
    // overload response. Explicit reactor-safe requests bypass only that
    // worker budget, retain framing and can reuse their own connections.
    std::size_t reactorResponses = 0U;
    std::size_t workerRejections = 0U;
    for (std::size_t index = admissionLimit; index < clientCount; ++index) {
        const auto route = routes[index % routes.size()];
        send(index, route);
        const auto response = read(index, route);
        if (route == routes[1U] || route == routes[2U]) {
            ASSERT_EQ(response.result_int(), 200U);
            EXPECT_EQ(response.body(), "reactor");
            EXPECT_TRUE(response.keep_alive());
            EXPECT_TRUE(response[beastHttp::field::retry_after].empty());
            ++reactorResponses;
        } else {
            ASSERT_EQ(response.result_int(), 503U);
            EXPECT_EQ(response[beastHttp::field::retry_after], "1");
            EXPECT_EQ(response.body(),
                      "{\"error\":{\"code\":\"UNAVAILABLE\",\"message\":\"The server is busy.\"}}");
            EXPECT_FALSE(response.keep_alive());
            ++workerRejections;
        }
    }
    EXPECT_EQ(reactorResponses + workerRejections, clientCount - admissionLimit);
    EXPECT_GT(reactorResponses, 0U);
    EXPECT_GT(workerRejections, 0U);
    EXPECT_TRUE(awaitSocketClosure(clients[admissionLimit]->socket()));
    // A reactor-safe path carrying a body must still consume the worker budget.
    const std::size_t publicClient = admissionLimit + 3U;
    ASSERT_EQ(routes[publicClient % routes.size()], routes[1U]);
    writePersistentRequest(*clients[publicClient], beastHttp::verb::get,
                           std::string{routes[1U]}, true, {}, "unexpected-body");
    const auto bodyOverload = read(publicClient, routes[1U]);
    EXPECT_EQ(bodyOverload.result_int(), 503U);
    EXPECT_EQ(bodyOverload[beastHttp::field::retry_after], "1");
    EXPECT_FALSE(bodyOverload.keep_alive());
    EXPECT_TRUE(awaitSocketClosure(clients[publicClient]->socket()));
    EXPECT_EQ(handler.entered.load(), admissionLimit);
    handler.release.store(true);
    for (std::size_t index = 0U; index < admissionLimit; ++index) {
        const auto response = read(index, workerRoutes[index % workerRoutes.size()]);
        ASSERT_EQ(response.result_int(), 200U);
        EXPECT_TRUE(response.keep_alive());
    }
    // Admission has recovered; the previously successful socket now
    // accepts another protected-handler-shaped request.
    send(0U, workerRoutes[0U]);
    EXPECT_EQ(read(0U, workerRoutes[0U]).result_int(), 200U);
    EXPECT_EQ(handler.entered.load(), admissionLimit + 1U);
    send(clientCount - 1U, routes[1U]);
    EXPECT_EQ(read(clientCount - 1U, routes[1U]).result_int(), 200U);
    server.stop();
}

TEST(BeastHttpIntegrationTest, ExplicitReactorSafeReadProgressesWhileCompatibilityWorkerIsOccupied)
{
    class MixedHandler final : public httpAdapter::CoroutineHttpHandler {
    public:
        bool nativeEnabledFor(const gw::HttpRequest& request) const noexcept override
        { return request.path() == "/public"; }
        bool reactorSafeFor(const gw::HttpRequest& request) const noexcept override
        { return request.path() == "/public"; }
        gw::HttpResponse handle(gw::HttpRequest) override
        {
            entered.set_value();
            static_cast<void>(release.wait_for(std::chrono::seconds{5}));
            return gw::HttpResponse{200, {}, "compatibility"};
        }
        asio::awaitable<gw::HttpResponse> handleAsync(gw::HttpRequest) override
        { co_return gw::HttpResponse{200, {}, "reactor"}; }
        std::promise<void> entered;
        std::shared_future<void> release;
    } handler;
    std::promise<void> release;
    handler.release = release.get_future().share();
    auto entered = handler.entered.get_future();
    auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{8},
        std::chrono::seconds{8}, 64U, 2U, false, 1U, true);
    ASSERT_TRUE(config);
    EXPECT_FALSE(serverConfig().reactorPublicReads());
    EXPECT_TRUE(config->reactorPublicReads());
    httpAdapter::BeastHttpServer server{handler, std::move(config).value()};
    ASSERT_TRUE(server.start());
    const auto port = server.boundPort();
    auto compatibility = std::async(std::launch::async, [port] {
        return sendRequest(port, beastHttp::verb::get, "/compatibility");
    });
    const bool workerEntered = entered.wait_for(std::chrono::seconds{2})
        == std::future_status::ready;
    auto publicRead = std::async(std::launch::async, [port] {
        return sendRequest(port, beastHttp::verb::get, "/public");
    });
    const auto readStatus = publicRead.wait_for(std::chrono::seconds{2});
    release.set_value();
    EXPECT_TRUE(workerEntered);
    EXPECT_EQ(readStatus, std::future_status::ready);
    EXPECT_EQ(publicRead.get().body(), "reactor");
    EXPECT_EQ(compatibility.get().body(), "compatibility");
    server.stop();
}

TEST(BeastHttpIntegrationTest, ShutdownReleasesSuspendedNativeHandlerAndConnection)
{
    // Keep the handler alive after the server and its two executors are
    // destroyed. The suspended coroutine must release its local state
    // even when its completion cannot be delivered to the stopped strand.
    class SuspendedHandler final : public httpAdapter::CoroutineHttpHandler {
    public:
        [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
        [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
        {
            synchronousCalls.fetch_add(1, std::memory_order_relaxed);
            return gw::HttpResponse{500, {}, "unexpected synchronous dispatch"};
        }
        [[nodiscard]] asio::awaitable<gw::HttpResponse>
        handleAsync(gw::HttpRequest) override
        {
            struct Lifetime final {
                std::atomic<int>& destroyed;
                ~Lifetime() { destroyed.fetch_add(1, std::memory_order_relaxed); }
            } lifetime{destroyed};
            auto executor = co_await asio::this_coro::executor;
            using RequestStrand = asio::strand<asio::any_io_executor>;
            const auto* strand = executor.target_type() == typeid(RequestStrand)
                ? executor.target<RequestStrand>() : nullptr;
            serialized.store(strand && strand->running_in_this_thread(),
                             std::memory_order_relaxed);
            asio::steady_timer timer{executor};
            timer.expires_after(std::chrono::seconds{30});
            entered.set_value();
            co_await timer.async_wait(asio::use_awaitable);
            completed.fetch_add(1, std::memory_order_relaxed);
            co_return gw::HttpResponse{200, {}, "late response"};
        }
        std::promise<void> entered;
        std::atomic<bool> serialized{false};
        std::atomic<int> destroyed{0};
        std::atomic<int> completed{0};
        std::atomic<int> synchronousCalls{0};
    } handler;

    auto entered = handler.entered.get_future();
    asio::io_context clientIo;
    Tcp::socket client{clientIo};
    std::chrono::steady_clock::time_point shutdownStarted;
    {
        httpAdapter::BeastHttpServer server{handler, serverConfig()};
        ASSERT_TRUE(server.start());
        client.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"), server.boundPort()});
        beastHttp::request<beastHttp::empty_body> request{beastHttp::verb::get, "/", 11U};
        request.set(beastHttp::field::host, "127.0.0.1");
        request.keep_alive(false);
        static_cast<void>(beastHttp::write(client, request));
        ASSERT_EQ(entered.wait_for(std::chrono::seconds{5}), std::future_status::ready);
        shutdownStarted = std::chrono::steady_clock::now();
        server.stop();
        EXPECT_FALSE(server.running());
        EXPECT_EQ(server.boundPort(), 0U);
    }
    // Include destruction of both execution contexts, not only stop().
    EXPECT_LT(std::chrono::steady_clock::now() - shutdownStarted, std::chrono::seconds{10});
    EXPECT_TRUE(handler.serialized.load());
    EXPECT_EQ(handler.destroyed.load(), 1);
    EXPECT_EQ(handler.completed.load(), 0);
    EXPECT_EQ(handler.synchronousCalls.load(), 0);
    boost::system::error_code ignored;
    client.close(ignored);
}

TEST(BeastHttpIntegrationTest, NativeHttpConcurrentResponsesUseIndependentStrands)
{
    // Production can use 32 reactor threads, unlike the ordinary 2-thread
    // integration fixture. Repeated concurrent suspensions must not race a
    // socket's deadline, close or response write across reactor workers.
    auto config = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U,
        std::chrono::seconds{2}, std::chrono::seconds{2}, 64U, 32U);
    ASSERT_TRUE(config);
    CoroutineWaitingHandler handler;
    httpAdapter::BeastHttpServer server{handler, std::move(config).value()};
    ASSERT_TRUE(server.start());

    for (int round = 0; round < 3; ++round) {
        std::latch start{17};
        std::atomic<int> completed{0};
        std::vector<std::thread> clients;
        clients.reserve(16);
        for (int index = 0; index < 16; ++index) {
            clients.emplace_back([&] {
                start.count_down();
                start.wait();
                try {
                    const auto response = sendRequest(
                        server.boundPort(), beastHttp::verb::get, "/");
                    if (response.result() == beastHttp::status::ok
                        && response.body() == "async") {
                        completed.fetch_add(1, std::memory_order_relaxed);
                    }
                } catch (...) {
                    // Count a reset/early close as failure without logging
                    // request details or silently retrying it.
                }
            });
        }
        start.count_down();
        start.wait();
        for (auto& client : clients) client.join();
        EXPECT_EQ(completed.load(std::memory_order_relaxed), 16);
    }
    EXPECT_GT(handler.peak(), 8);
    server.stop();
}

TEST(BeastHttpIntegrationTest, DirectMetricsCoroutineCallFailsClosed)
{
    DisabledCoroutineHandler disabled;
    DelegatingMetricsFacadeStub facade{disabled};
    httpAdapter::CoroutineMetricsAdapter wrapper{
        facade, disabled, [](gw::HttpMethod, int, double) {}};

    // A direct coroutine caller must never bypass the listener's native
    // capability check and execute a synchronous service. This is distinct
    // from the normal /metrics socket route, which remains authorized via
    // the metrics facade on the bounded compatibility worker.
    for (const std::string_view path : {"/metrics", "/api/disabled"}) {
        asio::io_context io;
        std::optional<gw::HttpResponse> result;
        auto task = [&]() -> asio::awaitable<void> {
            auto request = gw::HttpRequest::create(
                gw::HttpMethod::Get, std::string{path}, {}, {},
                "127.0.0.1", fnd::CorrelationId{"metrics-native-fail-closed"});
            if (!request) throw std::runtime_error{"invalid test request"};
            result.emplace(co_await wrapper.handleAsync(
                std::move(request).value()));
        };
        auto future = asio::co_spawn(io, task(), asio::use_future);
        io.run();
        ASSERT_NO_THROW(future.get());
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(result->status(), 503);
        ASSERT_TRUE(result->headers().contains("cache-control"));
        EXPECT_EQ(result->headers().at("cache-control"), "no-store");
        EXPECT_EQ(result->body().find("counter"), std::string_view::npos);
    }
    EXPECT_EQ(disabled.synchronousCalls.load(), 0);
    EXPECT_EQ(disabled.asynchronousCalls.load(), 0);
}

TEST(BeastHttpIntegrationTest, CoroutineMetricsWrapperKeepsGuardAndAsyncFallback)
{
    MetricsFacadeStub facade;
    CoroutineWaitingHandler asyncFallback;
    std::atomic<int> observations{0};
    std::atomic<int> lastStatus{0};
    httpAdapter::CoroutineMetricsAdapter handler{
        facade, asyncFallback,
        [&observations, &lastStatus](
            gw::HttpMethod method, int status, double duration) {
            if (method == gw::HttpMethod::Get && duration > 0.0) {
                lastStatus.store(status, std::memory_order_relaxed);
                observations.fetch_add(1, std::memory_order_relaxed);
            }
        }};
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto denied = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/metrics");
    EXPECT_EQ(denied.result(), beastHttp::status::unauthorized);
    EXPECT_EQ(denied.at("cache-control"), "no-store");
    const auto allowed = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/metrics",
        {}, {}, {}, "Bearer test-only");
    EXPECT_EQ(allowed.result(), beastHttp::status::ok);
    EXPECT_EQ(allowed.body(), "counter 1");

    const auto forwarded = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/api/ping");
    EXPECT_EQ(forwarded.result(), beastHttp::status::ok);
    EXPECT_EQ(forwarded.body(), "async");
    EXPECT_EQ(observations.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(lastStatus.load(std::memory_order_relaxed), 200);
    server.stop();
}

TEST(BeastHttpIntegrationTest, CoroutineMetricsCountsFailureAfterSuspension)
{
    MetricsFacadeStub facade;
    CoroutineThrowingHandler throwing;
    std::atomic<int> observations{0};
    std::atomic<int> failureStatus{0};
    httpAdapter::CoroutineMetricsAdapter handler{
        facade, throwing,
        [&observations, &failureStatus](
            gw::HttpMethod method, int status, double duration) {
            if (method == gw::HttpMethod::Get && duration > 0.0) {
                failureStatus.store(status, std::memory_order_relaxed);
                observations.fetch_add(1, std::memory_order_relaxed);
            }
        }};
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/api/private");
    EXPECT_EQ(response.result(), beastHttp::status::internal_server_error);
    EXPECT_EQ(response.body().find("sensitive"), std::string::npos);
    EXPECT_EQ(observations.load(std::memory_order_relaxed), 1);
    EXPECT_EQ(failureStatus.load(std::memory_order_relaxed), 500);
    server.stop();
}

TEST(BeastHttpIntegrationTest, CoroutineMetricsObserverFailureDoesNotAlterHttpResponse)
{
    MetricsFacadeStub facade;
    CoroutineWaitingHandler asyncFallback;
    httpAdapter::CoroutineMetricsAdapter handler{
        facade, asyncFallback,
        [](gw::HttpMethod, int, double) {
            throw std::runtime_error{"metrics instrumentation failed"};
        }};
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/api/health");
    EXPECT_EQ(response.result(), beastHttp::status::ok);
    EXPECT_EQ(response.body(), "async");
    server.stop();
}

TEST(BeastHttpIntegrationTest, NativeAsyncProxyPerformsRealTcpRoundTrip)
{
    WaitingHandler upstreamHandler;
    httpAdapter::BeastHttpServer upstreamServer{upstreamHandler, serverConfig()};
    ASSERT_TRUE(upstreamServer.start());

    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    CoroutineProxyHandler edgeHandler{
        *proxy.value(), gw::Endpoint::create(
            gw::EndpointId{"loopback-upstream"}, "127.0.0.1",
            upstreamServer.boundPort(), false, 1U).value()};
    httpAdapter::BeastHttpServer edgeServer{edgeHandler, serverConfig()};
    ASSERT_TRUE(edgeServer.start());

    const auto response = sendRequest(
        edgeServer.boundPort(), beastHttp::verb::get, "/api/items");
    EXPECT_EQ(response.result(), beastHttp::status::ok);
    EXPECT_EQ(response.body(), "ok");

    edgeServer.stop();
    upstreamServer.stop();
}

TEST(BeastHttpIntegrationTest, CoroutineExceptionIsRedactedAfterSuspension)
{
    CoroutineThrowingHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    // The two-worker server admits at most 64 pending handlers. More
    // sequential failures than that limit must never leak admission slots
    // when a suspended coroutine throws and returns a sanitized response.
    for (std::size_t attempt = 0U; attempt < 80U; ++attempt) {
        SCOPED_TRACE(attempt);
        const auto response = sendRequest(server.boundPort(), beastHttp::verb::get, "/");
        ASSERT_EQ(response.result(), beastHttp::status::internal_server_error);
        EXPECT_EQ(response.at("cache-control"), "no-store");
        EXPECT_EQ(response.at("x-content-type-options"), "nosniff");
        EXPECT_EQ(response.body().find("sensitive"), std::string::npos);
    }
    server.stop();
}

TEST(BeastHttpIntegrationTest, HandlerExceptionReturnsSafeInternalError)
{
    ThrowingHandler handler;
    httpAdapter::BeastHttpServer server{handler, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto response = sendRequest(server.boundPort(), beastHttp::verb::get, "/");
    EXPECT_EQ(response.result(), beastHttp::status::internal_server_error);
    EXPECT_EQ(response.at("cache-control"), "no-store");
    EXPECT_EQ(response.at("x-content-type-options"), "nosniff");
    EXPECT_EQ(response.body().find("provider error"), std::string::npos);
    server.stop();
}

TEST(BeastHttpIntegrationTest, TrustedLoopbackProxySuppliesOneValidatedClientIp)
{
    ClientIpHandler handler;
    auto configuration = httpAdapter::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 1024U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 64U, 2U, true);
    ASSERT_TRUE(configuration.has_value());
    httpAdapter::BeastHttpServer server{handler, std::move(configuration).value()};
    ASSERT_TRUE(server.start());

    const auto accepted = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/", {}, {}, "203.0.113.42");
    EXPECT_EQ(accepted.result(), beastHttp::status::ok);
    EXPECT_EQ(accepted.body(), "203.0.113.42");

    const auto missing = sendRequest(server.boundPort(), beastHttp::verb::get, "/");
    EXPECT_EQ(missing.result(), beastHttp::status::bad_request);
    const auto chain = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/", {}, {},
        "203.0.113.42, 127.0.0.1");
    EXPECT_EQ(chain.result(), beastHttp::status::bad_request);
    const auto malformed = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/", {}, {}, "not-an-ip");
    EXPECT_EQ(malformed.result(), beastHttp::status::bad_request);
    server.stop();

    EXPECT_FALSE(httpAdapter::ServerConfig::create(
        "0.0.0.0", 8443U, 8192U, 1024U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 64U, 2U, true).has_value());
}

asio::awaitable<void> collectAsyncProxyResponse(
    httpAdapter::BeastProxyTransport& transport,
    gw::Endpoint endpoint, gw::HttpRequest request, fnd::Duration timeout,
    std::optional<fnd::Result<gw::HttpResponse>>& result)
{
    result.emplace(co_await transport.sendAsync(
        std::move(endpoint), std::move(request), timeout));
}

TEST(BeastHttpIntegrationTest, RetiredProxySendNeverContactsUpstream)
{
    CountingFastHandler upstreamHandler;
    httpAdapter::BeastHttpServer upstream{upstreamHandler, serverConfig()};
    ASSERT_TRUE(upstream.start());

    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"legacy-coroutine-upstream"}, "127.0.0.1",
        upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint);
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/legacy-compat", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"legacy-coroutine-test"});
    ASSERT_TRUE(request);

    const auto response = proxy.value()->send(
        endpoint.value(), request.value(), std::chrono::seconds{2});
    ASSERT_FALSE(response);
    EXPECT_EQ(response.error().code(), fnd::ErrorCode::Unavailable);
    EXPECT_EQ(upstreamHandler.received.load(), 0);
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, RetiredProxySendRejectsWithoutWaitingForDeadline)
{
    WaitingHandler upstreamHandler;
    httpAdapter::BeastHttpServer upstream{upstreamHandler, serverConfig()};
    ASSERT_TRUE(upstream.start());

    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"legacy-slow-upstream"}, "127.0.0.1",
        upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint);
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/legacy-slow", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"legacy-coroutine-timeout"});
    ASSERT_TRUE(request);

    const auto response = proxy.value()->send(
        endpoint.value(), request.value(), std::chrono::milliseconds{5});
    ASSERT_FALSE(response);
    EXPECT_EQ(response.error().code(), fnd::ErrorCode::Unavailable);
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, NativeCoroutineProxyRoundTrip)
{
    ClientIpHandler handler;
    httpAdapter::BeastHttpServer upstream{handler, serverConfig()};
    ASSERT_TRUE(upstream.start());

    auto transport = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(transport.has_value());

    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"awaitable-upstream"}, "127.0.0.1",
        upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint.has_value());
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/native-coroutine", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"coroutine-test-1"});
    ASSERT_TRUE(request.has_value());

    asio::io_context io;
    std::optional<fnd::Result<gw::HttpResponse>> result;
    auto future = asio::co_spawn(
        io, collectAsyncProxyResponse(
            *transport.value(), std::move(endpoint).value(),
            std::move(request).value(), std::chrono::seconds{2}, result),
        asio::use_future);
    io.run();
    future.get();
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    EXPECT_EQ(result->value().status(), 200);
    EXPECT_EQ(result->value().body(), "127.0.0.1");
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, NativeProxySharedTransportCompletesOnFourThreads)
{
    ClientIpHandler handler;
    httpAdapter::BeastHttpServer upstream{handler, serverConfig()};
    ASSERT_TRUE(upstream.start());
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    auto endpoint = gw::Endpoint::create(gw::EndpointId{"concurrent-upstream"},
        "127.0.0.1", upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint);
    auto hostname = gw::Endpoint::create(gw::EndpointId{"concurrent-hostname"},
        "localhost", upstream.boundPort(), false, 1U);
    ASSERT_TRUE(hostname);

    asio::io_context io;
    std::vector<std::optional<fnd::Result<gw::HttpResponse>>> results(8U);
    std::vector<std::future<void>> completions;
    std::size_t targetIndex = 0U;
    for (auto& result : results) {
        const auto& target = (targetIndex++ % 2U == 0U) ? endpoint.value() : hostname.value();
        auto request = gw::HttpRequest::create(gw::HttpMethod::Get,
            "/native-concurrent-proxy", {}, {}, "127.0.0.1",
            fnd::CorrelationId{"concurrent-proxy-test"});
        ASSERT_TRUE(request);
        completions.push_back(asio::co_spawn(io, collectAsyncProxyResponse(
            *proxy.value(), target, std::move(request).value(),
            std::chrono::seconds{3}, result), asio::use_future));
    }
    std::vector<std::jthread> workers;
    for (std::size_t index = 0; index < 4U; ++index) {
        workers.emplace_back([&io] { io.run(); });
    }
    for (auto& worker : workers) worker.join();
    for (auto& completion : completions) ASSERT_NO_THROW(completion.get());
    for (const auto& result : results) {
        ASSERT_TRUE(result && result->has_value());
        EXPECT_EQ(result->value().status(), 200);
        EXPECT_EQ(result->value().body(), "127.0.0.1");
    }
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, NativeTlsProxyDoesNotWaitForPeerCloseNotify)
{
    DelayedCloseTlsProxyPeer upstream;
    upstream.start();
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(
            8192U, 4096U, upstream.caFile).value());
    ASSERT_TRUE(proxy.has_value());
    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"tls-held-open-upstream"}, "localhost",
        upstream.port(), true, 1U);
    ASSERT_TRUE(endpoint.has_value());
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/native-tls-proxy",
        {}, {}, "127.0.0.1",
        fnd::CorrelationId{"native-tls-close-test"});
    ASSERT_TRUE(request.has_value());

    asio::io_context io;
    std::optional<fnd::Result<gw::HttpResponse>> response;
    const auto started = std::chrono::steady_clock::now();
    auto completion = asio::co_spawn(
        io, collectAsyncProxyResponse(
            *proxy.value(), std::move(endpoint).value(),
            std::move(request).value(), std::chrono::seconds{2}, response),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(completion.get());
    const auto elapsed = std::chrono::steady_clock::now() - started;
    ASSERT_TRUE(response.has_value());
    ASSERT_TRUE(response->has_value());
    EXPECT_EQ(response->value().status(), 200);
    EXPECT_EQ(response->value().body(), "gateway-tls-complete");
    // The peer keeps the TLS socket open for 750ms after sending a complete
    // Content-Length response. Gateway should already have completed.
    EXPECT_LT(elapsed, std::chrono::milliseconds{500});
    if (upstream.peer.joinable()) upstream.peer.join();
    EXPECT_TRUE(upstream.observedRequest);
}

TEST(BeastHttpIntegrationTest, NativeTlsHeadProxyCompletesWithoutResponseBody)
{
    DelayedCloseTlsProxyPeer upstream;
    upstream.start(true);
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U, upstream.caFile).value());
    ASSERT_TRUE(proxy);
    auto endpoint = gw::Endpoint::create(gw::EndpointId{"head-upstream"},
        "localhost", upstream.port(), true, 1U);
    ASSERT_TRUE(endpoint);
    auto request = gw::HttpRequest::create(gw::HttpMethod::Head,
        "/native-tls-proxy", {}, {}, "127.0.0.1", fnd::CorrelationId{"head-proxy-test"});
    ASSERT_TRUE(request);
    asio::io_context io;
    std::optional<fnd::Result<gw::HttpResponse>> response;
    auto completion = asio::co_spawn(io, collectAsyncProxyResponse(
        *proxy.value(), std::move(endpoint).value(), std::move(request).value(),
        std::chrono::seconds{2}, response), asio::use_future);
    io.run();
    ASSERT_NO_THROW(completion.get());
    ASSERT_TRUE(response && response->has_value());
    EXPECT_EQ(response->value().status(), 200);
    EXPECT_TRUE(response->value().body().empty());
    EXPECT_EQ(response->value().headers().at("content-length"), "1024");
    if (upstream.peer.joinable()) upstream.peer.join();
    EXPECT_TRUE(upstream.observedRequest);
}

TEST(BeastHttpIntegrationTest, NativeCoroutineProxySaturatesExtremeDeadline)
{
    // milliseconds::max() overflows when implicitly converted to a
    // nanosecond steady_clock duration and added to now. It must not
    // become an already-expired deadline or silently skip the upstream.
    CountingFastHandler handler;
    httpAdapter::BeastHttpServer upstream{handler, serverConfig()};
    ASSERT_TRUE(upstream.start());

    auto transport = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(transport.has_value());
    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"extreme-timeout-upstream"}, "127.0.0.1",
        upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint.has_value());
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/extreme-deadline", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"native-extreme-deadline"});
    ASSERT_TRUE(request.has_value());

    asio::io_context io;
    std::optional<fnd::Result<gw::HttpResponse>> result;
    auto completion = asio::co_spawn(
        io, collectAsyncProxyResponse(
            *transport.value(), std::move(endpoint).value(),
            std::move(request).value(), std::chrono::milliseconds::max(), result),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(completion.get());
    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->has_value());
    EXPECT_EQ(result->value().status(), 200);
    EXPECT_EQ(result->value().body(), "fast");
    EXPECT_EQ(handler.received.load(std::memory_order_relaxed), 1);
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, NativeCoroutineProxyEnforcesUpstreamDeadline)
{
    WaitingHandler handler;
    httpAdapter::BeastHttpServer upstream{handler, serverConfig()};
    ASSERT_TRUE(upstream.start());

    auto transport = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(transport.has_value());
    auto endpoint = gw::Endpoint::create(
        gw::EndpointId{"deadline-upstream"}, "127.0.0.1",
        upstream.boundPort(), false, 1U);
    ASSERT_TRUE(endpoint.has_value());
    auto request = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/slow-response", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"native-coroutine-timeout"});
    ASSERT_TRUE(request.has_value());

    asio::io_context io;
    std::optional<fnd::Result<gw::HttpResponse>> result;
    auto future = asio::co_spawn(
        io, collectAsyncProxyResponse(
            *transport.value(), std::move(endpoint).value(),
            std::move(request).value(), std::chrono::milliseconds{5}, result),
        asio::use_future);
    io.run();
    future.get();
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->has_value());
    upstream.stop();
}

TEST(BeastHttpIntegrationTest, ListenerAndReverseProxyRoundTrip)
{
    CoreFixture upstreamCore;
    gw::Router upstreamRouter;
    ASSERT_TRUE(upstreamRouter.add(route()));
    ASSERT_TRUE(upstreamCore.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"terminal"}, "127.0.0.1", 1U,
                             false, 1U).value()}));
    TerminalProxy terminal;
    gw::Gateway upstreamGateway{
        upstreamRouter, upstreamCore.sessions, upstreamCore.access, upstreamCore.limiter,
        upstreamCore.discovery, upstreamCore.balancer, upstreamCore.circuits, terminal,
        upstreamCore.signer,
        std::chrono::seconds{1}};
    httpAdapter::BeastHttpServer upstreamServer{upstreamGateway, serverConfig()};
    ASSERT_TRUE(upstreamServer.start());
    ASSERT_NE(upstreamServer.boundPort(), 0U);

    CoreFixture edgeCore;
    gw::Router edgeRouter;
    ASSERT_TRUE(edgeRouter.add(route()));
    ASSERT_TRUE(edgeCore.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"upstream"}, "127.0.0.1",
                             upstreamServer.boundPort(), false, 1U).value()}));
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway edgeGateway{
        edgeRouter, edgeCore.sessions, edgeCore.access, edgeCore.limiter,
        edgeCore.discovery, edgeCore.balancer, edgeCore.circuits, *proxy.value(),
        edgeCore.signer,
        std::chrono::seconds{2}};
    // Exercise the real Gateway authorization and context-sealing stages,
    // then suspend for the actual upstream TCP I/O rather than calling send().
    httpAdapter::CoroutineGatewayAdapter asyncGateway{edgeGateway, *proxy.value()};
    httpAdapter::BeastHttpServer edgeServer{asyncGateway, serverConfig()};
    ASSERT_TRUE(edgeServer.start());

    const auto response = sendRequest(edgeServer.boundPort(), beastHttp::verb::get,
                                      "/api/items?limit=1");
    EXPECT_EQ(response.result(), beastHttp::status::created);
    EXPECT_EQ(response.body(), "upstream:/api/items");
    EXPECT_EQ(response.at("cache-control"), "no-store");
    EXPECT_EQ(response.at("x-content-type-options"), "nosniff");
    std::vector<std::string> cookies;
    for (const auto& field : response.base()) {
        if (field.name() == beastHttp::field::set_cookie) {
            cookies.emplace_back(field.value());
        }
    }
    EXPECT_EQ(cookies, (std::vector<std::string>{
        "first=one; Secure; HttpOnly", "second=two; Secure; HttpOnly"}));

    edgeServer.stop();
    upstreamServer.stop();
}

class VerifiedProxyUpstream final : public gw::HttpHandler {
public:
    explicit VerifiedProxyUpstream(const gw::TrustedContextSigner& signer) : m_signer(&signer) {}
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
    {
        calls.fetch_add(1, std::memory_order_relaxed);
        const bool valid = m_signer->verify(request).has_value()
            && request.header("x-openproof-identity") == std::optional<std::string_view>{"native-owner"}
            && request.header("x-openproof-organization") == std::optional<std::string_view>{"tenant-a"}
            && !request.header("authorization") && !request.header("cookie");
        return gw::HttpResponse{valid ? 200 : 500, {}, valid ? "verified" : "invalid-context"};
    }
    std::atomic<int> calls{0};
private:
    const gw::TrustedContextSigner* m_signer;
};

TEST(BeastHttpIntegrationTest, NativeProtectedGatewayForwardsOnlyVerifiedPermittedRequests)
{
    namespace idp = openproof::identity::provider;
    namespace ids = openproof::identity::core;
    CoreFixture core;
    VerifiedProxyUpstream upstream{core.signer};
    httpAdapter::BeastHttpServer upstreamServer{upstream, serverConfig()};
    ASSERT_TRUE(upstreamServer.start());
    gw::Router router;
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"native-proxy"}, gw::HttpMethod::Get,
        "/proxy", gw::ServiceId{"service"}, true, ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"}, pol::Resource{"upstream:/proxy"}).value()));
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"api-proxy"}, gw::HttpMethod::Get,
        "/api", gw::ServiceId{"service"}, true, ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"}, pol::Resource{"upstream:/api"}).value()));
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"local-account"}, gw::HttpMethod::Get,
        "/account", gw::ServiceId{"service"}, true, ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"}, pol::Resource{"upstream:/account"}).value()));
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"scoped-proxy"}, gw::HttpMethod::Get,
        "/proxy/scoped", gw::ServiceId{"service"}, true, ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.scoped"}, pol::Resource{"upstream:/proxy"}, "delegated.read").value()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"upstream"}, "127.0.0.1",
            upstreamServer.boundPort(), false, 1U).value()}));
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway gateway{router, core.limiter,
        core.discovery, core.balancer, core.circuits, core.signer,
        std::chrono::seconds{2}};
    auto syncRequest=gw::HttpRequest::create(gw::HttpMethod::Get,"/proxy/item",
        {{"authorization","Bearer fixture-valid"}},{},"127.0.0.1",fnd::CorrelationId{"native-only-core"});
    ASSERT_TRUE(syncRequest);
    EXPECT_EQ(gateway.handle(std::move(syncRequest).value()).status(),503);
    EXPECT_EQ(upstream.calls.load(),0);
    SelectiveCoroutineHandler fallback;
    std::atomic<int> verifications{0};
    std::atomic<int> authorizations{0};
    httpAdapter::CoroutineProtectedGatewayAdapter native{gateway, *proxy.value(), fallback,
        [&](fnd::SecretString bearer) -> asio::awaitable<fnd::Result<sess::AuthenticatedSession>> {
            verifications.fetch_add(1, std::memory_order_relaxed);
            if (bearer.expose() != "fixture-valid" && bearer.expose() != "fixture-denied")
                co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
            const bool denied = bearer.expose() == "fixture-denied";
            co_return sess::AuthenticatedSession::fromDelegatedAccess(
                ids::IdentityId{denied ? "native-denied" : "native-owner"},
                idp::ProviderId{"fixture"}, idp::AssuranceLevel::Ial2,
                idp::AuthenticationStrength{idp::AuthenticationFactor::Possession, false},
                kNow, kNow, kNow + std::chrono::hours{1});
        },
        [&](sess::AuthenticatedSession authenticated, gw::Route matched,
            fnd::CorrelationId) -> asio::awaitable<pol::AuthorizationDecision> {
            authorizations.fetch_add(1, std::memory_order_relaxed);
            EXPECT_EQ(matched.organization().value(), "tenant-a");
            EXPECT_EQ(matched.action().value(), "proxy.read");
            if (authenticated.session().identity().value() == "native-owner")
                co_return pol::AuthorizationDecision::allow("fixture permit");
            co_return pol::AuthorizationDecision::deny("fixture denial");
        }};
    httpAdapter::BeastHttpServer server{native, serverConfig()};
    ASSERT_TRUE(server.start());
    const auto send = [&](std::string path, std::string bearer = {}) {
        return sendRequest(server.boundPort(), beastHttp::verb::get,
            std::move(path), {}, {}, {}, std::move(bearer));
    };
    EXPECT_EQ(send("/proxy/item").result_int(), 401U);
    EXPECT_EQ(send("/proxy/item", "Bearer invalid").result_int(), 401U);
    EXPECT_EQ(send("/proxy/item", "DPoP fixture-valid").result_int(), 401U);
    EXPECT_EQ(send("/proxy/item", "Bearer fixture-denied").result_int(), 403U);
    EXPECT_EQ(upstream.calls.load(), 0);
    auto accepted = send("/proxy/item?key=value", "Bearer fixture-valid");
    EXPECT_EQ(accepted.result_int(), 200U);
    EXPECT_EQ(accepted.body(), "verified");
    EXPECT_EQ(accepted.at("cache-control"), "no-store");
    EXPECT_EQ(upstream.calls.load(), 1);
    EXPECT_EQ(send("/proxy/scoped", "Bearer fixture-valid").result_int(), 403U);
    EXPECT_EQ(send("/api/item", "Bearer fixture-valid").body(), "verified");
    EXPECT_EQ(send("/account/profile", "Bearer fixture-valid").body(), "legacy");
    EXPECT_EQ(send("/proxy-other", "Bearer fixture-valid").body(), "legacy");
    EXPECT_EQ(send("/native").body(), "native");
    EXPECT_EQ(verifications.load(), 5);
    EXPECT_EQ(authorizations.load(), 3);
    EXPECT_EQ(fallback.synchronousCalls.load(), 2);
    EXPECT_EQ(fallback.asynchronousCalls.load(), 1);
    auto direct = gw::HttpRequest::create(gw::HttpMethod::Get, "/proxy/item",
        {{"authorization", "Bearer fixture-valid"}}, {}, "127.0.0.1",
        fnd::CorrelationId{"direct-sync"});
    ASSERT_TRUE(direct);
    EXPECT_EQ(native.handle(std::move(direct).value()).status(), 503);
    EXPECT_EQ(upstream.calls.load(), 2);
    server.stop();
    upstreamServer.stop();
}

TEST(BeastHttpIntegrationTest, NativeDelegatedProxyRequiresGrantsAndSenderBeforeForwarding)
{
    namespace ids=openproof::identity::core;
    namespace idp=openproof::identity::provider;
    using Kind=sess::DelegatedSenderConstraintKind;
    CoreFixture core;
    class Upstream final : public gw::HttpHandler {
    public:
        explicit Upstream(const gw::TrustedContextSigner& signer):m_signer(&signer){}
        gw::HttpResponse handle(gw::HttpRequest request) override {
            ++calls;
            const bool valid=m_signer->verify(request).has_value()
                && request.header("x-openproof-identity")=="native-owner"
                && request.header("x-openproof-client-id")=="fixture-client"
                && request.header("x-openproof-scopes")=="gateway.read"
                && !request.header("authorization") && !request.header("dpop")
                && !request.header("x-forwarded-client-cert-signature");
            return {valid?200:500,{},valid?"verified-delegated":"invalid-context"};
        }
        std::atomic<int> calls{0};
    private:
        const gw::TrustedContextSigner* m_signer;
    } upstream{core.signer};
    httpAdapter::BeastHttpServer upstreamServer{upstream,serverConfig()};
    ASSERT_TRUE(upstreamServer.start());
    gw::Router router;
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"scoped-proxy"},gw::HttpMethod::Get,
        "/proxy",gw::ServiceId{"service"},true,ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"},pol::Resource{"upstream:/proxy"},"gateway.read","https://gateway.example.test").value()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"},{
        gw::Endpoint::create(gw::EndpointId{"upstream"},"127.0.0.1",
            upstreamServer.boundPort(),false,1U).value()}));
    auto proxy=httpAdapter::BeastProxyTransport::create(httpAdapter::ProxyConfig::create(8192U,4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway gateway{router,core.limiter,core.discovery,
        core.balancer,core.circuits,core.signer,std::chrono::seconds{2}};
    SelectiveCoroutineHandler fallback;
    std::atomic<int> accessCalls{0},proofCalls{0},policyCalls{0};
    const auto accepted=[]{
        return sess::AuthenticatedSession::fromDelegatedAccess(ids::IdentityId{"native-owner"},
            idp::ProviderId{"fixture"},idp::AssuranceLevel::Ial2,
            idp::AuthenticationStrength{idp::AuthenticationFactor::Possession,false},
            kNow,kNow,kNow+std::chrono::hours{1});
    };
    httpAdapter::CoroutineProtectedGatewayAdapter native{gateway,*proxy.value(),fallback,
        [&](fnd::SecretString bearer)->asio::awaitable<fnd::Result<sess::AuthenticatedSession>>{
            if (bearer.expose()=="outage") co_return fnd::fail(fnd::ErrorCode::Unavailable);
            if (bearer.expose()=="first-party") co_return accepted();
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        },
        [&](sess::AuthenticatedSession,gw::Route,fnd::CorrelationId)->asio::awaitable<pol::AuthorizationDecision>{
            ++policyCalls;
            co_return pol::AuthorizationDecision::allow("fixture");
        },true,
        [&](fnd::SecretString bearer)->asio::awaitable<fnd::Result<sess::DelegatedAccess>>{
            ++accessCalls;
            const auto value=bearer.expose();
            if (value=="unknown") co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
            std::vector<std::string> scopes{value=="wrong-scope"?"other.read":"gateway.read"};
            std::vector<std::string> audiences{value=="wrong-audience"?"https://other.example.test":"https://gateway.example.test"};
            std::optional<sess::DelegatedSenderConstraint> sender;
            if (value=="bound") sender.emplace(Kind::Dpop,"fixture-key");
            co_return sess::DelegatedAccess{std::move(accepted()).value(),"fixture-client",
                std::move(scopes),std::move(audiences),std::move(sender)};
        },
        [&](gw::HttpRequest&,sess::DelegatedSenderConstraint constraint,
            fnd::SecretString bearer,bool scheme)->asio::awaitable<fnd::Status>{
            if (!scheme || constraint.kind()!=Kind::Dpop || constraint.value()!="fixture-key"
                || bearer.expose()!="bound")
                co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
            if (proofCalls.fetch_add(1)!=0)
                co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
            co_return fnd::ok();
        }};
    httpAdapter::BeastHttpServer server{native,serverConfig()};
    ASSERT_TRUE(server.start());
    auto send=[&](std::string credential){
        return sendRequest(server.boundPort(),beastHttp::verb::get,"/proxy",{}, {}, {},std::move(credential));
    };
    EXPECT_EQ(send("Bearer outage").result_int(),503U);
    EXPECT_EQ(accessCalls.load(),0);
    EXPECT_EQ(send("Bearer unknown").result_int(),401U);
    EXPECT_EQ(send("Bearer first-party").result_int(),403U);
    EXPECT_EQ(send("Bearer wrong-scope").result_int(),403U);
    EXPECT_EQ(send("Bearer wrong-audience").result_int(),403U);
    EXPECT_EQ(send("DPoP unbound").result_int(),401U);
    EXPECT_EQ(send("Bearer bound").result_int(),401U);
    EXPECT_EQ(policyCalls.load(),0);
    EXPECT_EQ(upstream.calls.load(),0);
    EXPECT_EQ(send("Bearer unbound").body(),"verified-delegated");
    EXPECT_EQ(send("DPoP bound").body(),"verified-delegated");
    EXPECT_EQ(send("DPoP bound").result_int(),401U);
    EXPECT_EQ(proofCalls.load(),2);
    EXPECT_EQ(policyCalls.load(),2);
    EXPECT_EQ(upstream.calls.load(),2);
    EXPECT_EQ(fallback.synchronousCalls.load(),0);
    server.stop();
    upstreamServer.stop();
}

TEST(BeastHttpIntegrationTest, NativePublicProxyDoesNotEnterProtectedAuthentication)
{
    namespace ids=openproof::identity::core;
    CoreFixture core;
    CountingFastHandler upstream;
    httpAdapter::BeastHttpServer upstreamServer{upstream,serverConfig()};
    ASSERT_TRUE(upstreamServer.start());
    gw::Router router;
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"public-proxy"},gw::HttpMethod::Get,
        "/proxy",gw::ServiceId{"service"},false,ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"},pol::Resource{"upstream:/proxy"}).value()));
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"protected-proxy"},gw::HttpMethod::Get,
        "/proxy/protected",gw::ServiceId{"service"},true,ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"},pol::Resource{"upstream:/proxy"}).value()));
    ASSERT_TRUE(router.add(gw::Route::create(gw::RouteId{"local-trust"},gw::HttpMethod::Get,
        "/trust",gw::ServiceId{"service"},false,ids::OrganizationId{"tenant-a"},
        pol::Action{"proxy.read"},pol::Resource{"upstream:/trust"}).value()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"},{
        gw::Endpoint::create(gw::EndpointId{"public-upstream"},"127.0.0.1",
            upstreamServer.boundPort(),false,1U).value()}));
    auto transport=httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U,4096U).value());
    ASSERT_TRUE(transport);
    gw::Gateway gateway{router,core.limiter,
        core.discovery,core.balancer,core.circuits,core.signer,
        std::chrono::seconds{2}};
    SelectiveCoroutineHandler fallback;
    httpAdapter::CoroutineProtectedGatewayAdapter native{gateway,*transport.value(),fallback,{},{},false};
    httpAdapter::BeastHttpServer server{native,serverConfig()};
    ASSERT_TRUE(server.start());
    auto publicResponse=sendRequest(server.boundPort(),beastHttp::verb::get,"/proxy/public");
    EXPECT_EQ(publicResponse.result_int(),200U);
    EXPECT_EQ(upstream.received.load(),1);
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/proxy/protected").body(),"legacy");
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/proxy-other").body(),"legacy");
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/trust").body(),"legacy");
    EXPECT_EQ(sendRequest(server.boundPort(),beastHttp::verb::get,"/native").body(),"native");
    EXPECT_EQ(fallback.synchronousCalls.load(),3);
    EXPECT_EQ(fallback.asynchronousCalls.load(),1);
    auto direct=gw::HttpRequest::create(gw::HttpMethod::Get,"/proxy/public",{},{},"127.0.0.1",
        fnd::CorrelationId{"native-public-sync-denial"});
    ASSERT_TRUE(direct);
    EXPECT_EQ(native.handle(std::move(direct).value()).status(),503);
    EXPECT_EQ(upstream.received.load(),1);
    server.stop();
    upstreamServer.stop();
}

TEST(BeastHttpIntegrationTest, GatewayRetrySharesOneDeadlineAcrossRealTcpUpstreams)
{
    CoroutineWaitingHandler slowUpstream;
    CountingFastHandler fastUpstream;
    httpAdapter::BeastHttpServer slowServer{slowUpstream, serverConfig()};
    httpAdapter::BeastHttpServer fastServer{fastUpstream, serverConfig()};
    ASSERT_TRUE(slowServer.start());
    ASSERT_TRUE(fastServer.start());

    CoreFixture core;
    gw::Router router;
    ASSERT_TRUE(router.add(route()));
    // WeightedRoundRobin starts at slot zero: the slow upstream is always
    // selected first, and the next attempt would select the fast endpoint.
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"first-slow"}, "127.0.0.1",
                             slowServer.boundPort(), false, 1U).value(),
        gw::Endpoint::create(gw::EndpointId{"second-fast"}, "127.0.0.1",
                             fastServer.boundPort(), false, 1U).value()}));
    auto transport = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(transport);
    gw::Gateway gatewayCore{
        router, core.sessions, core.access, core.limiter,
        core.discovery, core.balancer, core.circuits, *transport.value(),
        core.signer, std::chrono::milliseconds{35}};
    httpAdapter::CoroutineGatewayAdapter asyncGateway{gatewayCore, *transport.value()};
    httpAdapter::BeastHttpServer edgeServer{asyncGateway, serverConfig()};
    ASSERT_TRUE(edgeServer.start());

    const auto response = sendRequest(
        edgeServer.boundPort(), beastHttp::verb::get, "/api/items");
    EXPECT_EQ(response.result(), beastHttp::status::gateway_timeout);
    EXPECT_EQ(fastUpstream.received.load(std::memory_order_relaxed), 0);
    edgeServer.stop();
    fastServer.stop();
    slowServer.stop();
}

TEST(BeastHttpIntegrationTest, GatewayAsyncProxyHandlesSlowTcpUpstreamsConcurrently)
{
    // Both hops perform actual HTTP/TCP I/O. The upstream deliberately
    // suspends for 125ms, proving the gateway's async forwarding does not
    // monopolize the eight bounded handler workers.
    CoroutineWaitingHandler upstreamHandler;
    httpAdapter::BeastHttpServer upstreamServer{upstreamHandler, serverConfig()};
    ASSERT_TRUE(upstreamServer.start());

    CoreFixture edgeCore;
    gw::Router router;
    ASSERT_TRUE(router.add(route()));
    ASSERT_TRUE(edgeCore.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"slow-upstream"}, "127.0.0.1",
                             upstreamServer.boundPort(), false, 1U).value()}));
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway gatewayCore{
        router, edgeCore.sessions, edgeCore.access, edgeCore.limiter,
        edgeCore.discovery, edgeCore.balancer, edgeCore.circuits,
        *proxy.value(), edgeCore.signer, std::chrono::seconds{2}};
    httpAdapter::CoroutineGatewayAdapter asyncGateway{gatewayCore, *proxy.value()};
    httpAdapter::BeastHttpServer edgeServer{asyncGateway, serverConfig()};
    ASSERT_TRUE(edgeServer.start());

    std::latch start{17};
    std::atomic<int> successes{0};
    std::vector<std::thread> clients;
    clients.reserve(16);
    for (int index = 0; index < 16; ++index) {
        clients.emplace_back([&] {
            start.count_down();
            start.wait();
            try {
                const auto response = sendRequest(
                    edgeServer.boundPort(), beastHttp::verb::get, "/api");
                if (response.result() == beastHttp::status::ok
                    && response.body() == "async") {
                    successes.fetch_add(1, std::memory_order_relaxed);
                }
            } catch (...) {}
        });
    }
    start.count_down();
    start.wait();
    for (auto& client : clients) client.join();
    EXPECT_EQ(successes.load(), 16);
    EXPECT_GT(upstreamHandler.peak(), 8);
    edgeServer.stop();
    upstreamServer.stop();
}

TEST(BeastHttpIntegrationTest, CoroutineGatewayStillRejectsMissingIdentity)
{
    CoreFixture core;
    gw::Router router;
    ASSERT_TRUE(router.add(gw::Route::create(
        gw::RouteId{"protected"}, gw::HttpMethod::Get, "/api",
        gw::ServiceId{"service"}, true,
        openproof::identity::core::OrganizationId{"organization"},
        pol::Action{"read"}, pol::Resource{"document"}).value()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"must-not-contact"}, "127.0.0.1",
                             1U, false, 1U).value()}));
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway gatewayCore{
        router, core.sessions, core.access, core.limiter,
        core.discovery, core.balancer, core.circuits, *proxy.value(),
        core.signer, std::chrono::seconds{1}};
    httpAdapter::CoroutineGatewayAdapter asyncGateway{gatewayCore, *proxy.value()};
    httpAdapter::BeastHttpServer server{asyncGateway, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto response = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/api/document");
    EXPECT_EQ(response.result(), beastHttp::status::unauthorized);
    EXPECT_EQ(response.at("cache-control"), "no-store");
    EXPECT_EQ(response.base().find("x-openproof-identity"), response.base().end());
    server.stop();
}

TEST(BeastHttpIntegrationTest, MetricsWrapperDoesNotBypassGatewayAuthorization)
{
    CoreFixture core;
    gw::Router router;
    ASSERT_TRUE(router.add(gw::Route::create(
        gw::RouteId{"protected-with-metrics"}, gw::HttpMethod::Get, "/api",
        gw::ServiceId{"service"}, true,
        openproof::identity::core::OrganizationId{"organization"},
        pol::Action{"read"}, pol::Resource{"document"}).value()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"never-contact"}, "127.0.0.1",
                             1U, false, 1U).value()}));
    auto proxy = httpAdapter::BeastProxyTransport::create(
        httpAdapter::ProxyConfig::create(8192U, 4096U).value());
    ASSERT_TRUE(proxy);
    gw::Gateway gatewayCore{
        router, core.sessions, core.access, core.limiter,
        core.discovery, core.balancer, core.circuits, *proxy.value(),
        core.signer, std::chrono::seconds{1}};
    httpAdapter::CoroutineGatewayAdapter asyncGateway{gatewayCore, *proxy.value()};
    MetricsFacadeStub facade;
    std::atomic<int> observedProtected{0};
    httpAdapter::CoroutineMetricsAdapter middleware{
        facade, asyncGateway,
        [&observedProtected](gw::HttpMethod, int status, double) {
            if (status == 401) {
                observedProtected.fetch_add(1, std::memory_order_relaxed);
            }
        }};
    httpAdapter::BeastHttpServer server{middleware, serverConfig()};
    ASSERT_TRUE(server.start());

    const auto protectedResponse = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/api/document");
    EXPECT_EQ(protectedResponse.result(), beastHttp::status::unauthorized);
    EXPECT_EQ(protectedResponse.at("cache-control"), "no-store");
    EXPECT_EQ(protectedResponse.base().find("x-openproof-identity"),
              protectedResponse.base().end());
    EXPECT_EQ(observedProtected.load(std::memory_order_relaxed), 1);

    const auto deniedMetrics = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/metrics");
    EXPECT_EQ(deniedMetrics.result(), beastHttp::status::unauthorized);
    const auto allowedMetrics = sendRequest(
        server.boundPort(), beastHttp::verb::get, "/metrics",
        {}, {}, {}, "Bearer test-only");
    EXPECT_EQ(allowedMetrics.result(), beastHttp::status::ok);
    EXPECT_EQ(observedProtected.load(std::memory_order_relaxed), 1);
    server.stop();
}

TEST(BeastHttpIntegrationTest, ParserEnforcesBodyAndHeaderLimits)
{
    CoreFixture core;
    gw::Router router;
    ASSERT_TRUE(router.add(route(gw::HttpMethod::Post)));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"terminal"}, "127.0.0.1", 1U,
                             false, 1U).value()}));
    TerminalProxy terminal;
    gw::Gateway gateway{router, core.sessions, core.access, core.limiter,
                        core.discovery, core.balancer, core.circuits, terminal,
                        core.signer,
                        std::chrono::seconds{1}};
    httpAdapter::BeastHttpServer server{gateway, serverConfig(32U)};
    ASSERT_TRUE(server.start());

    const auto bodyRejected = sendRequest(server.boundPort(), beastHttp::verb::post,
                                          "/api", std::string(64U, 'x'));
    EXPECT_EQ(bodyRejected.result(), beastHttp::status::payload_too_large);
    const auto headerRejected = sendRequest(server.boundPort(), beastHttp::verb::post,
                                            "/api", "", std::string(9000U, 'h'));
    EXPECT_EQ(headerRejected.result(),
              beastHttp::status::request_header_fields_too_large);
    server.stop();
    EXPECT_FALSE(server.start().has_value());
}

TEST(BeastHttpIntegrationTest, ConnectionLimitIsAHardCeiling)
{
    CoreFixture core;
    gw::Router router;
    ASSERT_TRUE(router.add(route()));
    ASSERT_TRUE(core.discovery.set(gw::ServiceId{"service"}, {
        gw::Endpoint::create(gw::EndpointId{"terminal"}, "127.0.0.1", 1U,
                             false, 1U).value()}));
    TerminalProxy terminal;
    gw::Gateway gateway{router, core.sessions, core.access, core.limiter,
                        core.discovery, core.balancer, core.circuits, terminal,
                        core.signer, std::chrono::seconds{1}};
    httpAdapter::BeastHttpServer server{gateway, serverConfig(1024U, 1U)};
    ASSERT_TRUE(server.start());

    asio::io_context firstContext;
    Tcp::socket held{firstContext};
    held.connect({asio::ip::make_address("127.0.0.1"), server.boundPort()});
    std::this_thread::sleep_for(std::chrono::milliseconds{50});

    asio::io_context secondContext;
    beast::tcp_stream rejected{secondContext};
    rejected.expires_after(std::chrono::seconds{1});
    rejected.connect(Tcp::endpoint{asio::ip::make_address("127.0.0.1"),
                                   server.boundPort()});
    beastHttp::request<beastHttp::empty_body> request{
        beastHttp::verb::get, "/api", 11};
    request.set(beastHttp::field::host, "localhost");
    boost::system::error_code error;
    beastHttp::write(rejected, request, error);
    if (!error) {
        beast::flat_buffer buffer;
        beastHttp::response<beastHttp::string_body> response;
        beastHttp::read(rejected, buffer, response, error);
    }
    EXPECT_TRUE(error);
    boost::system::error_code ignored;
    held.close(ignored);
    server.stop();
}

}
