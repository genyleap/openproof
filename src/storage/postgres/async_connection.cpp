#include "../../gateway/asio_service_ids_extern.hpp"
#include "async_connection.hpp"
#include "async_fixed_catalog.hpp"

#include <boost/asio.hpp>
#include <boost/asio/cancel_after.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>

#include <libpq-fe.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <string_view>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace openproof::storage::postgres::async_detail {
namespace {
namespace asio = boost::asio;
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
// Bound the application-owned copy of a SQL result. The underlying libpq
// PGresult is still buffered; streaming large responses is a separate gate.
constexpr std::size_t kMaximumCopiedResultBytes = 8U * 1024U * 1024U;
constexpr std::size_t kMaximumResultCells = 250'000U;

struct PgDeleter final {
    void operator()(PGconn* connection) const noexcept
    {
        if (connection != nullptr) PQfinish(connection);
    }
};
using PgPointer = std::unique_ptr<PGconn, PgDeleter>;

// libpq's parsed options may contain the complete database password.
// Erase every owned copy before PQconninfoFree; malloc/libpq/OpenSSL
// internal buffers are not covered by this best-effort scrubbing.
struct ConnInfoDeleter final {
    void operator()(PQconninfoOption* options) const noexcept
    {
        if (!options) return;
        for (auto* option = options; option->keyword != nullptr; ++option) {
            if (option->val == nullptr) continue;
            volatile char* value = option->val;
            const auto size = std::strlen(option->val);
            for (std::size_t i = 0; i < size; ++i) value[i] = '\0';
        }
        PQconninfoFree(options);
    }
};
using ConnInfoPointer = std::unique_ptr<PQconninfoOption, ConnInfoDeleter>;

struct SecretBufferScrub final {
    std::string& value;
    ~SecretBufferScrub() noexcept
    {
        volatile char* bytes = value.data();
        for (std::size_t i = 0; i < value.size(); ++i) bytes[i] = '\0';
    }
};

struct SecretVectorScrub final {
    std::vector<std::string>& values;
    ~SecretVectorScrub() noexcept
    {
        for (auto& value : values) {
            volatile char* bytes = value.data();
            for (std::size_t i = 0; i < value.size(); ++i) bytes[i] = '\0';
        }
    }
};

struct ResultDeleter final {
    void operator()(PGresult* result) const noexcept
    {
        if (result != nullptr) PQclear(result);
    }
};
using ResultPointer = std::unique_ptr<PGresult, ResultDeleter>;

// libpq consumes the pointer table during PQsendQueryParams. Keep the
// small table in a synchronous stack frame (not a suspended coroutine),
// with an owned heap fallback for arbitrary larger parameter counts.
// The caller validates count and NUL boundaries before entering this helper.
int submitParameterized(PGconn* connection, const std::string& sql,
    const std::vector<std::optional<std::string>>& params,const char* preparedName=nullptr)
{
    constexpr std::size_t inlineCapacity = 16U;
    std::array<const char*, inlineCapacity> local{};
    std::vector<const char*> overflow;
    const char** values = local.data();
    if (params.size() > local.size()) {
        overflow.resize(params.size());
        values = overflow.data();
    }
    for (std::size_t i = 0; i < params.size(); ++i)
        values[i] = params[i] ? params[i]->c_str() : nullptr;
    if (preparedName)
        return PQsendQueryPrepared(connection,preparedName,static_cast<int>(params.size()),
            params.empty()?nullptr:values,nullptr,nullptr,0);
    return PQsendQueryParams(connection,sql.c_str(),static_cast<int>(params.size()),nullptr,
        params.empty()?nullptr:values,nullptr,nullptr,0);
}

[[nodiscard]] Deadline makeDeadline(std::chrono::milliseconds timeout)
{
    if (timeout <= std::chrono::milliseconds::zero()) {
        throw std::invalid_argument{"PostgreSQL deadline must be positive"};
    }
    // A caller may supply milliseconds::max(); saturate instead of
    // overflowing steady_clock::time_point (undefined behavior).
    const auto now = Clock::now();
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        Deadline::max() - now);
    if (timeout >= remaining) return Deadline::max();
    return now + timeout;
}

// A query on an already-connected PGconn owns its readiness descriptor
// for that operation only. Connect polling must not reuse it: libpq may
// replace the physical socket while trying connection addresses.
struct QuerySocketReadiness final {
    std::optional<asio::posix::stream_descriptor> descriptor;
    int originalFd{-1};
};

asio::awaitable<void> waitForSocket(
    asio::any_io_executor executor, PGconn* connection,
    asio::posix::stream_descriptor::wait_type direction, Deadline deadline,
    QuerySocketReadiness* querySocket = nullptr)
{
    // PQsocket belongs to libpq; register only a duplicate with Asio.
    if (Clock::now() >= deadline) {
        throw std::runtime_error{"PostgreSQL operation timed out"};
    }
    const int originalFd = PQsocket(connection);
    if (originalFd < 0) {
        throw std::runtime_error{"PostgreSQL socket is unavailable"};
    }
    std::optional<asio::posix::stream_descriptor> transient;
    auto& slot = querySocket ? querySocket->descriptor : transient;
    if (slot.has_value()) {
        // A connected query cannot switch sockets. Fail closed instead of
        // waiting on stale readiness or attempting a transparent reconnect.
        if (querySocket->originalFd != originalFd) {
            throw std::runtime_error{"PostgreSQL socket changed during query"};
        }
    } else {
        // Construct the Asio wrapper before duplicating the libpq descriptor.
        slot.emplace(executor);
        auto& descriptor = *slot;
        const int fd = ::dup(originalFd);
        if (fd < 0) {
            throw std::runtime_error{"Unable to duplicate PostgreSQL socket"};
        }
        boost::system::error_code assignmentError;
        descriptor.assign(fd, assignmentError);
        if (assignmentError) {
            (void)::close(fd);
            throw std::runtime_error{"Unable to adopt PostgreSQL socket"};
        }
        if (querySocket) querySocket->originalFd = originalFd;
    }
    auto& descriptor = *slot;
    boost::system::error_code error;
    // Cancellation and timeout are scoped to this one readiness wait.
    // A single absolute deadline is shared across all flush/read cycles.
    const auto remaining = deadline - Clock::now();
    co_await descriptor.async_wait(direction,
        asio::cancel_after(remaining,
            asio::redirect_error(asio::use_awaitable, error)));
    if (Clock::now() >= deadline) {
        throw std::runtime_error{"PostgreSQL operation timed out"};
    }
    if (error) {
        throw std::runtime_error{"PostgreSQL readiness wait failed or was cancelled"};
    }
}
} // namespace

struct AsyncConnection::Impl final {
    PgPointer connection;
    std::atomic<bool> busy{false};
    bool fixed=false;
    std::array<bool,static_cast<std::size_t>(FixedOperation::Count)> prepared{};

    explicit Impl(PGconn* handle) : connection(handle) {}
};

AsyncConnection::AsyncConnection(pg_conn* handle)
    : m_impl(std::make_unique<Impl>(handle)) {}

AsyncConnection::~AsyncConnection() = default;

bool AsyncConnection::fixedMode() const noexcept { return m_impl->fixed; }

std::size_t AsyncConnection::preparedOperationCount() const noexcept
{
    std::size_t count=0;
    for (const bool prepared:m_impl->prepared)
        if (prepared) ++count;
    return count;
}

void AsyncConnection::restrictToFixedOperations() noexcept
{
    // Only the pool can mark a newly opened physical connection.
    m_impl->fixed=true;
}

bool AsyncConnection::healthy() const noexcept
{
    return m_impl->connection != nullptr
        && PQstatus(m_impl->connection.get()) == CONNECTION_OK;
}

bool AsyncConnection::inTransaction() const noexcept
{
    return healthy() && PQtransactionStatus(m_impl->connection.get())==PQTRANS_INTRANS;
}

bool AsyncConnection::reusable() const noexcept
{
    return !m_impl->busy.load(std::memory_order_acquire)
        && healthy()
        && PQtransactionStatus(m_impl->connection.get()) == PQTRANS_IDLE;
}

asio::awaitable<std::unique_ptr<AsyncConnection>> AsyncConnection::connect(
    std::string connectionString, std::chrono::milliseconds timeout)
{
    const Deadline deadline = makeDeadline(timeout);
    SecretBufferScrub scrubConnectionString{connectionString};
    // cancel_after's timer and I/O completion must execute serially even
    // when the caller's io_context or thread_pool runs on several threads.
    auto executor = co_await asio::this_coro::executor;
    co_return co_await asio::co_spawn(asio::make_strand(executor),
        connectSerialized(std::move(connectionString), deadline),
        asio::use_awaitable);
}

asio::awaitable<std::unique_ptr<AsyncConnection>> AsyncConnection::connectSerialized(
    std::string connectionString, Deadline deadline)
{
    // The original conninfo may contain credentials. Preserve it across
    // asynchronous DNS resolution, then wipe on success, timeout or cancel.
    SecretBufferScrub scrubConnectionString{connectionString};
    auto executor = co_await asio::this_coro::executor;

    // PQconnectStart can resolve DNS synchronously before the PGconn exists.
    // Handle every hostname in keyword/URI multi-host connection lists on
    // Asio first, preserving per-host port and TLS hostname associations.
    // Numeric addresses, Unix sockets and explicitly pinned hostaddr lists
    // do not need a separate hostname resolver.
    char* parseError = nullptr;
    ConnInfoPointer options{PQconninfoParse(connectionString.c_str(), &parseError)};
    if (parseError) {
        volatile char* bytes = parseError;
        const auto length = std::strlen(parseError);
        for (std::size_t i = 0; i < length; ++i) bytes[i] = '\0';
        PQfreemem(parseError);
    }
    auto optionValue = [&](std::string_view key) -> std::string_view {
        if (!options) return {};
        for (const auto* option = options.get(); option->keyword; ++option) {
            if (key == option->keyword && option->val) return option->val;
        }
        return {};
    };
    // libpq can inherit connection location from PGHOST/PGHOSTADDR/PGPORT
    // when conninfo leaves these fields unspecified. Copy environment
    // values before suspension instead of holding process-env pointers.
    const auto effective = [&](std::string_view key, const char* envKey) {
        const std::string_view explicitValue = optionValue(key);
        if (!explicitValue.empty()) return std::string{explicitValue};
        const char* inherited = std::getenv(envKey);
        return inherited == nullptr ? std::string{} : std::string{inherited};
    };
    // PQconninfoParse does not expand host/port values from service files.
    // Letting PQconnectStart process a service implicitly could therefore
    // restart synchronous DNS on the coroutine reactor. Reject the service
    // indirection until the resolved host/port/TLS options can be obtained
    // without allowing libpq to connect or resolve names on this executor.
    const char* inheritedService = std::getenv("PGSERVICE");
    if (!optionValue("service").empty()
        || (inheritedService != nullptr && inheritedService[0] != '\0')) {
        throw std::runtime_error{
            "PostgreSQL service files are unsupported by the native connector"};
    }
    const std::string hostStorage = effective("host", "PGHOST");
    const std::string hostaddrStorage = effective("hostaddr", "PGHOSTADDR");
    const std::string portStorage = effective("port", "PGPORT");
    const std::string_view host{hostStorage};
    const std::string_view hostaddr{hostaddrStorage};
    const auto csv = [](std::string_view value) {
        std::vector<std::string_view> parts;
        do {
            const auto comma = value.find(',');
            parts.push_back(value.substr(0, comma));
            if (comma == std::string_view::npos) break;
            value.remove_prefix(comma + 1U);
        } while (true);
        return parts;
    };
    const auto hosts = csv(host);
    const auto ports = csv(portStorage);
    const auto pinnedAddresses = csv(hostaddr);
    const auto numeric = [](std::string_view value) {
        boost::system::error_code error;
        static_cast<void>(asio::ip::make_address(std::string{value}, error));
        return !error;
    };
    bool resolveWithAsio = false;
    for (std::size_t i = 0; i < hosts.size(); ++i) {
        const auto name = hosts[i];
        const auto address = hostaddr.empty() ? std::string_view{}
            : i < pinnedAddresses.size() ? pinnedAddresses[i] : std::string_view{};
        if (address.empty() && !name.empty() && !name.starts_with("/")
            && !numeric(name)) {
            resolveWithAsio = true;
            break;
        }
    }

    PGconn* rawConnection = nullptr;
    if (resolveWithAsio) {
        if ((ports.size() != 1U && ports.size() != hosts.size())
            || (!hostaddr.empty() && pinnedAddresses.size() != hosts.size())) {
            throw std::runtime_error{"Invalid PostgreSQL host/port configuration"};
        }
        asio::ip::tcp::resolver resolver{executor};
        std::string resolvedHosts;
        std::string resolvedAddresses;
        std::string resolvedPorts;
        std::size_t addressCount = 0U;
        const auto append = [&](std::string_view name, std::string_view address,
                                std::string_view port) {
            if (addressCount == 64U) {
                throw std::runtime_error{"PostgreSQL DNS address limit exceeded"};
            }
            if (addressCount++ > 0U) {
                resolvedHosts.push_back(',');
                resolvedAddresses.push_back(',');
                resolvedPorts.push_back(',');
            }
            resolvedHosts.append(name);
            resolvedAddresses.append(address);
            resolvedPorts.append(port);
        };
        for (std::size_t i = 0; i < hosts.size(); ++i) {
            const std::string_view name = hosts[i];
            const std::string_view port =
                ports.size() == 1U ? ports.front() : ports[i];
            const std::string_view pinned = hostaddr.empty()
                ? std::string_view{} : pinnedAddresses[i];
            if (!pinned.empty()) {
                append(name, pinned, port);
                continue;
            }
            if (name.empty() || name.starts_with("/")) {
                // An empty hostaddr element retains libpq's Unix socket
                // semantics for this slot in a mixed multi-host list.
                append(name, "", port);
                continue;
            }
            if (numeric(name)) {
                append(name, name, port);
                continue;
            }
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL DNS resolution timed out"};
            }
            boost::system::error_code error;
            const std::string service =
                port.empty() ? "5432" : std::string{port};
            auto endpoints = co_await resolver.async_resolve(
                std::string{name}, service,
                asio::cancel_after(deadline - Clock::now(),
                    asio::redirect_error(asio::use_awaitable, error)));
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL DNS resolution timed out"};
            }
            if (error == asio::error::operation_aborted
                || error == asio::error::timed_out) {
                // Cancellation is an operation-wide boundary. It must
                // never turn into another HA network attempt.
                throw std::runtime_error{"PostgreSQL DNS resolution cancelled"};
            }
            if (error || endpoints.empty()) {
                // A genuinely unresolvable HA hostname must not prevent
                // trying later hosts, but a cancelled operation must stop.
                // Never fall back to synchronous libpq DNS resolution.
                continue;
            }
            for (const auto& endpoint : endpoints) {
                append(name, endpoint.endpoint().address().to_string(), port);
            }
        }
        if (addressCount == 0U) {
            throw std::runtime_error{"PostgreSQL DNS resolved no usable hosts"};
        }
        // Passing parsed parameters instead of appending to a DSN supports
        // both keyword/value and postgres:// URI connection strings.
        std::vector<std::string> ownedKeys;
        std::vector<std::string> ownedValues;
        SecretVectorScrub scrubValues{ownedValues};
        for (const auto* option = options.get(); option->keyword; ++option) {
            if (option->val == nullptr || option->val[0] == '\0') continue;
            const std::string_view key{option->keyword};
            if (key == "host" || key == "hostaddr" || key == "port") continue;
            ownedKeys.emplace_back(option->keyword);
            ownedValues.emplace_back(option->val);
        }
        ownedKeys.emplace_back("host");
        ownedValues.emplace_back(std::move(resolvedHosts));
        if (!portStorage.empty()) {
            ownedKeys.emplace_back("port");
            ownedValues.emplace_back(ports.size() > 1U ? std::move(resolvedPorts)
                                                       : portStorage);
        }
        ownedKeys.emplace_back("hostaddr");
        ownedValues.emplace_back(std::move(resolvedAddresses));
        std::vector<const char*> keys;
        std::vector<const char*> values;
        for (std::size_t i = 0; i < ownedKeys.size(); ++i) {
            keys.push_back(ownedKeys[i].c_str());
            values.push_back(ownedValues[i].c_str());
        }
        keys.push_back(nullptr);
        values.push_back(nullptr);
        rawConnection = PQconnectStartParams(keys.data(), values.data(), 0);
        // scrubValues runs on both normal completion and exceptions.
    } else {
        rawConnection = PQconnectStart(connectionString.c_str());
    }
    PgPointer connection{rawConnection};
    // libpq has copied all necessary options. Drop and wipe the parsed
    // credential copies and caller-owned DSN *before* any socket polling.
    options.reset();
    {
        volatile char* bytes = connectionString.data();
        for (std::size_t i = 0; i < connectionString.size(); ++i) {
            bytes[i] = '\0';
        }
        connectionString.clear();
    }
    if (!connection) {
        throw std::runtime_error{"Unable to create PostgreSQL connection"};
    }

    try {
        for (;;) {
            // One absolute deadline includes all polling, including ACTIVE.
            // Without this check an unexpected libpq ACTIVE loop spins forever.
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL connection timed out"};
            }
            // libpq owns and may replace its socket during connect polling.
            const PostgresPollingStatusType step = PQconnectPoll(connection.get());
            if (step == PGRES_POLLING_OK) break;
            if (step == PGRES_POLLING_FAILED) {
                throw std::runtime_error{"PostgreSQL connection failed"};
            }
            if (step == PGRES_POLLING_READING || step == PGRES_POLLING_WRITING) {
                co_await waitForSocket(
                    executor, connection.get(),
                    step == PGRES_POLLING_READING
                        ? asio::posix::stream_descriptor::wait_read
                        : asio::posix::stream_descriptor::wait_write,
                    deadline);
            }
            // ACTIVE can be repeated; yield to other ready operations
            // instead of monopolizing one CPU thread.
            if (step == PGRES_POLLING_ACTIVE) {
                co_await asio::post(executor, asio::use_awaitable);
            }
        }
        // A successful final poll must not bypass the operation-wide deadline.
        // A slow libpq call can complete after the last pre-poll check.
        if (Clock::now() >= deadline) {
            throw std::runtime_error{"PostgreSQL connection timed out"};
        }
        if (PQsetnonblocking(connection.get(), 1) != 0) {
            throw std::runtime_error{"Unable to enable nonblocking PostgreSQL"};
        }
        if (Clock::now() >= deadline) {
            throw std::runtime_error{"PostgreSQL connection timed out"};
        }
    } catch (...) {
        // Never hand a partially connected PGconn to the repository pool.
        throw;
    }
    co_return std::unique_ptr<AsyncConnection>{
        new AsyncConnection{connection.release()}};
}

asio::awaitable<QueryRows> AsyncConnection::query(
    std::string sql, std::vector<std::optional<std::string>> params,
    std::chrono::milliseconds timeout)
{
    const Deadline deadline = makeDeadline(timeout);
    auto executor = co_await asio::this_coro::executor;
    // A pooled PGconn can move between request executors. Reuse only
    // the exact current strand type while executing inside it, never
    // assume an arbitrary erased executor or a thread pool is serialized.
    // cancel_after's timer and readiness callback still share this strand.
    using RequestStrand = asio::strand<asio::any_io_executor>;
    if (executor.target_type() == typeid(RequestStrand)) {
        const auto* strand = executor.target<RequestStrand>();
        if (strand && strand->running_in_this_thread())
            co_return co_await querySerialized(std::move(sql), std::move(params), deadline);
    }
    co_return co_await asio::co_spawn(asio::make_strand(executor),
        querySerialized(std::move(sql), std::move(params), deadline),
        asio::use_awaitable);
}

asio::awaitable<QueryRows> AsyncConnection::queryFixed(
    FixedOperation operation,std::vector<std::optional<std::string>> params,
    std::chrono::milliseconds timeout)
{
    return queryFixedImpl(operation,std::move(params),timeout);
}

asio::awaitable<QueryRows> AsyncConnection::queryFixedToken(
    FixedOperation operation,std::string digestHex,std::int64_t nowMilliseconds,
    std::optional<std::string> tenant,std::chrono::milliseconds timeout)
{
    TokenBinding token{};
    if (digestHex.size()!=64U)
        throw std::invalid_argument{"Invalid PostgreSQL digest length"};
    const auto nibble=[](char value)->unsigned char {
        if (value>='0' && value<='9') return static_cast<unsigned char>(value-'0');
        if (value>='a' && value<='f') return static_cast<unsigned char>(value-'a'+10);
        if (value>='A' && value<='F') return static_cast<unsigned char>(value-'A'+10);
        throw std::invalid_argument{"Invalid PostgreSQL digest encoding"};
    };
    for (std::size_t i=0;i<token.digest.size();++i)
        token.digest[i]=static_cast<unsigned char>((nibble(digestHex[2*i])<<4)|nibble(digestHex[2*i+1]));
    // PostgreSQL int8 binary representation is signed, network byte order.
    const auto bits=static_cast<std::uint64_t>(nowMilliseconds);
    for (std::size_t i=0;i<token.timestamp.size();++i)
        token.timestamp[i]=static_cast<unsigned char>(bits>>((7U-i)*8U));
    token.tenant=std::move(tenant);
    return queryFixedImpl(operation,{},timeout,std::move(token));
}

asio::awaitable<QueryRows> AsyncConnection::queryFixedImpl(
    FixedOperation operation,std::vector<std::optional<std::string>> params,
    std::chrono::milliseconds timeout,std::optional<TokenBinding> token)
{
    if (operation==FixedOperation::None)
        throw std::invalid_argument{"No fixed PostgreSQL operation selected"};
    const Deadline deadline=makeDeadline(timeout);
    auto executor=co_await asio::this_coro::executor;
    using RequestStrand=asio::strand<asio::any_io_executor>;
    if (executor.target_type()==typeid(RequestStrand)) {
        const auto* strand=executor.target<RequestStrand>();
        if (strand && strand->running_in_this_thread())
            co_return co_await querySerialized({},std::move(params),deadline,false,operation,std::move(token));
    }
    co_return co_await asio::co_spawn(asio::make_strand(executor),
        querySerialized({},std::move(params),deadline,false,operation,std::move(token)),asio::use_awaitable);
}

asio::awaitable<void> AsyncConnection::executeMigrationScript(
    std::string sql,std::chrono::milliseconds timeout)
{
    const auto deadline=makeDeadline(timeout);
    auto executor=co_await asio::this_coro::executor;
    static_cast<void>(co_await asio::co_spawn(asio::make_strand(executor),
        querySerialized(std::move(sql),{},deadline,true),asio::use_awaitable));
}

asio::awaitable<QueryRows> AsyncConnection::querySerialized(
    std::string sql, std::vector<std::optional<std::string>> params,
    Deadline deadline,bool migrationScript,FixedOperation operation,std::optional<TokenBinding> token)
{
    auto executor = co_await asio::this_coro::executor;
    if (m_impl->busy.exchange(true, std::memory_order_acq_rel)) {
        throw std::runtime_error{"PostgreSQL connection is already busy"};
    }
    struct BusyReset final {
        std::atomic<bool>& value;
        ~BusyReset() { value.store(false, std::memory_order_release); }
    } busyReset{m_impl->busy};
    if (!healthy()) {
        throw std::runtime_error{"PostgreSQL connection is unavailable"};
    }
    // libpq's text-parameter protocol uses NUL-terminated strings when
    // lengths are omitted. Refuse embedded NUL bytes rather than silently
    // submitting truncated identity, credential or tenant values.
    for (const auto& parameter : params) {
        if (parameter.has_value() && parameter->find('\0') != std::string::npos) {
            throw std::invalid_argument{"PostgreSQL text parameter contains NUL"};
        }
    }

    if (sql.find('\0') != std::string::npos) {
        throw std::invalid_argument{"PostgreSQL SQL text contains NUL"};
    }
    if (params.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::invalid_argument{"PostgreSQL parameter count exceeds libpq bounds"};
    }
    const FixedSpec* spec=nullptr;
    if (operation!=FixedOperation::None) {
        spec=&fixedSpec(operation);
        const bool tokenOperation=operation==FixedOperation::Access
            || operation==FixedOperation::UserInfo || operation==FixedOperation::SessionUse;
        if (tokenOperation!=token.has_value() || migrationScript || !sql.empty())
            throw std::invalid_argument{"Invalid fixed PostgreSQL operation parameters"};
        if (token) {
            if (!params.empty() || (spec->params==3U)!=token->tenant.has_value()
                || (token->tenant && token->tenant->find('\0')!=std::string::npos))
                throw std::invalid_argument{"Invalid fixed PostgreSQL token binding"};
        } else if (params.size()!=spec->params) {
            throw std::invalid_argument{"Invalid fixed PostgreSQL parameter count"};
        }
    }
    if (m_impl->fixed && !spec)
        throw std::invalid_argument{"General SQL forbidden on fixed PostgreSQL connection"};
    PGconn* connection = m_impl->connection.get();
    if (migrationScript && (!params.empty() || !inTransaction() || sql.empty()
        || sql.size()>16U*1024U*1024U))
        throw std::invalid_argument{"Invalid PostgreSQL migration script boundary"};
    try {
        // Lazily register the socket once per query; destroy the duplicate
        // before the catch handler discards a failed libpq connection.
        QuerySocketReadiness querySocket;
        // The busy guard spans both prepare and execute; cache only a
        // fully drained successful prepare on this physical PGconn.
        const auto index=static_cast<std::size_t>(operation);
        const bool usePrepared=m_impl->fixed && spec;
        for (;;) {
            const bool preparing=usePrepared && !m_impl->prepared.at(index);
            // Validation and parameter materialization consume the same absolute
            // deadline as libpq I/O; never submit an already-expired operation.
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL operation timed out"};
            }
            int submitted=0;
            if (preparing) {
                submitted=PQsendPrepare(connection,spec->name,spec->sql.c_str(),static_cast<int>(spec->params),nullptr);
            } else if (token) {
                const std::array<const char*,3> values{
                    reinterpret_cast<const char*>(token->digest.data()),
                    reinterpret_cast<const char*>(token->timestamp.data()),
                    token->tenant?token->tenant->c_str():nullptr};
                const std::array<int,3> lengths{32,8,0};
                const std::array<int,3> formats{1,1,0};
                const auto count=static_cast<int>(spec->params);
                // Explicit bytea/int8 SQL casts fix the input types in
                // both unnamed and named extended-protocol execution.
                submitted=usePrepared
                    ? PQsendQueryPrepared(connection,spec->name,count,values.data(),lengths.data(),formats.data(),0)
                    : PQsendQueryParams(connection,spec->sql.c_str(),count,nullptr,values.data(),lengths.data(),formats.data(),0);
            } else {
                submitted=migrationScript?PQsendQuery(connection,sql.c_str()):
                    submitParameterized(connection,spec?spec->sql:sql,params,usePrepared?spec->name:nullptr);
            }
            if (submitted==0) {
                throw std::runtime_error{"PostgreSQL query could not be submitted"};
            }
            // PQsendQueryParams may itself take time on the calling thread.
            // Do not accept a late send as permission to continue the query.
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL operation timed out"};
            }
            // Enable libpq's row-at-a-time protocol immediately after send.
            // Without this, libpq buffers an entire PGresult before our own
            // result-copy limit can reject oversized queries.
            // Multi-command startup artifacts may return complete tuple results
            // (for example pg_dump's set_config). No request data uses this path.
            if (!migrationScript && !preparing && PQsetSingleRowMode(connection) != 1) {
                throw std::runtime_error{"PostgreSQL single-row mode unavailable"};
            }

            for (;;) {
                if (Clock::now() >= deadline) {
                    throw std::runtime_error{"PostgreSQL operation timed out"};
                }
                const int flushStatus = PQflush(connection);
                // A synchronous libpq flush can cross the deadline even when
                // the preceding check passed. Never accept a late completion.
                if (Clock::now() >= deadline) {
                    throw std::runtime_error{"PostgreSQL operation timed out"};
                }
                if (flushStatus == 0) break;
                if (flushStatus < 0) {
                    throw std::runtime_error{"PostgreSQL query flush failed"};
                }
                co_await waitForSocket(executor, connection,
                    asio::posix::stream_descriptor::wait_write, deadline, &querySocket);
            }

            QueryRows output;
            std::size_t copiedBytes = 0U;
            std::size_t copiedCells = 0U;
            bool finished = false;
            bool needInput = true;
            for (;;) {
                if (Clock::now() >= deadline) {
                    throw std::runtime_error{"PostgreSQL operation timed out"};
                }
                // Drain complete results already buffered by libpq before
                // attempting another socket read. Single-row mode may expose
                // many rows from one receive, including the terminal result.
                // Always consume input initially and after a readiness wait;
                // PQisBusy alone cannot fetch new data from the server.
                if (needInput || PQisBusy(connection) != 0) {
                    if (PQconsumeInput(connection) == 0) {
                        throw std::runtime_error{"PostgreSQL query read failed"};
                    }
                    if (Clock::now() >= deadline) {
                        throw std::runtime_error{"PostgreSQL operation timed out"};
                    }
                    if (PQisBusy(connection) != 0) {
                        co_await waitForSocket(executor, connection,
                            asio::posix::stream_descriptor::wait_read, deadline, &querySocket);
                        needInput = true;
                        continue;
                    }
                    needInput = false;
                }
                // Parsing buffered input can also consume the operation budget.
                if (Clock::now() >= deadline) {
                    throw std::runtime_error{"PostgreSQL operation timed out"};
                }
                ResultPointer result{PQgetResult(connection)};
                if (!result) {
                    if (!finished) {
                        throw std::runtime_error{"PostgreSQL returned no complete result"};
                    }
                    break;
                }
                const ExecStatusType status = PQresultStatus(result.get());
                if (preparing && status!=PGRES_COMMAND_OK)
                    throw std::runtime_error{"PostgreSQL prepare returned an error"};
                if (status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK) {
                    if (migrationScript) {
                        const int count=PQntuples(result.get()),fields=PQnfields(result.get());
                        if (count<0 || fields<0 || static_cast<std::uint64_t>(count)*static_cast<std::uint64_t>(fields)>kMaximumResultCells-copiedCells)
                            throw std::runtime_error{"PostgreSQL migration result limit exceeded"};
                        copiedCells+=static_cast<std::size_t>(count)*static_cast<std::size_t>(fields);
                    } else if (finished || PQntuples(result.get()) != 0) {
                        throw std::runtime_error{"Unexpected PostgreSQL result completion"};
                    }
                    output.commandTag=PQcmdStatus(result.get());
                    if (migrationScript && (output.commandTag=="COMMIT" || output.commandTag=="ROLLBACK"
                        || output.commandTag=="BEGIN" || output.commandTag=="PREPARE TRANSACTION"))
                        throw std::runtime_error{"PostgreSQL migration changed transaction boundary"};
                    finished = true;
                    continue;
                }
                if (status != PGRES_SINGLE_TUPLE || (!migrationScript && finished)) {
                    // An error after partial rows discards both the rows and the
                    // connection; nothing escapes before the terminal result.
                    throw std::runtime_error{"PostgreSQL query returned an error"};
                }
                finished=false;
                const int rowCount = PQntuples(result.get());
                const int fieldCount = PQnfields(result.get());
                if (rowCount < 0 || fieldCount < 0
                    || static_cast<std::uint64_t>(rowCount)
                        * static_cast<std::uint64_t>(fieldCount)
                        > kMaximumResultCells - copiedCells) {
                    throw std::runtime_error{"PostgreSQL result cell limit exceeded"};
                }
                for (int row = 0; row < rowCount; ++row) {
                    if (Clock::now() >= deadline) {
                        throw std::runtime_error{"PostgreSQL operation timed out"};
                    }
                    std::vector<std::optional<std::string>> fields;
                    fields.reserve(static_cast<std::size_t>(fieldCount));
                    for (int column = 0; column < fieldCount; ++column) {
                        ++copiedCells;
                        if (PQgetisnull(result.get(), row, column)) {
                            fields.emplace_back(std::nullopt);
                        } else {
                            const int length = PQgetlength(result.get(), row, column);
                            if (length < 0
                                || static_cast<std::size_t>(length)
                                    > kMaximumCopiedResultBytes - copiedBytes) {
                                throw std::runtime_error{"PostgreSQL result size limit exceeded"};
                            }
                            copiedBytes += static_cast<std::size_t>(length);
                            fields.emplace_back(std::string{
                                PQgetvalue(result.get(), row, column),
                                static_cast<std::size_t>(length)});
                        }
                    }
                    if (!migrationScript) output.rows.push_back(std::move(fields));
                }
            }
            // Result extraction may complete after the final pre-read deadline
            // check. Never report a late query as successful or reuse its socket.
            if (Clock::now() >= deadline) {
                throw std::runtime_error{"PostgreSQL operation timed out"};
            }
            if (migrationScript && !inTransaction())
                throw std::runtime_error{"PostgreSQL migration did not preserve transaction"};
            if (usePrepared && (!healthy() || PQtransactionStatus(connection)!=PQTRANS_IDLE))
                throw std::runtime_error{"Fixed PostgreSQL operation did not preserve idle state"};
            if (preparing) {
                m_impl->prepared.at(index)=true;
                continue;
            }
            co_return output;
        }
    } catch (...) {
        // A lost or cancelled query may still be executing on the server.
        // Discard the connection instead of risking transaction/session reuse.
        m_impl->connection.reset();
        throw;
    }
}

} // namespace openproof::storage::postgres::async_detail
