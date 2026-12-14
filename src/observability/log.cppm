/*!
 * @file        src/observability/log.cppm
 * @brief       Structured logging boundary.
 *
 * @details
 * Defines operational log records, severity and logging interfaces.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

export module openproof.observability:log;

import openproof.foundation;

export namespace openproof::observability {

/** @brief Severity of a log record, ordered from least to most severe. */
enum class LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Critical,
};

/** @brief Returns the lowercase wire name of @p level, for example "warn".
 * @param level Level to evaluate or represent.
 * @return A non-owning view of the log level name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view logLevelName(LogLevel level) noexcept;

/**
 * @brief Parses a configured level name, case-insensitively.
 * @return The level, or std::nullopt when @p text names no level.
 * @param text Input text borrowed for this call.
 */
[[nodiscard]] std::optional<LogLevel> parseLogLevel(std::string_view text) noexcept;

/**
 * @brief One typed key/value pair attached to a log record.
 *
 * The value is a closed set of primitive types (API-004). This is the
 * mechanism that makes redaction structural rather than advisory: there is no
 * overload accepting an arbitrary type, and openproof::foundation::Secret has no
 * conversion to any of the accepted types and no formatter. A caller therefore
 * cannot log a credential by mistake -- the attempt does not compile.
 */
class LogField final {
public:
    /** @brief A string-valued field.
     * @param name Name identifying this entry.
     * @param value Input for text.
     * @return The resulting @c LogField.
     */
    [[nodiscard]] static LogField text(std::string name, std::string value);

    /** @brief A signed-integer-valued field.
     * @param name Name identifying this entry.
     * @param value Input for integer.
     * @return The resulting @c LogField.
     */
    [[nodiscard]] static LogField integer(std::string name, std::int64_t value);

    /** @brief A boolean-valued field.
     * @param name Name identifying this entry.
     * @param value Input for boolean.
     * @return The resulting @c LogField.
     */
    [[nodiscard]] static LogField boolean(std::string name, bool value);

    /** @brief A floating-point-valued field.
     * @param name Name identifying this entry.
     * @param value Input for real.
     * @return The resulting @c LogField.
     */
    [[nodiscard]] static LogField real(std::string name, double value);

    /**
     * @brief A field that is explicitly present but has no value.
     *
     * Represented by std::monostate rather than by omitting the field. "The
     * device identifier was absent" and "nobody looked for a device identifier"
     * are different facts during an incident investigation, and a log schema
     * that cannot distinguish them loses that difference permanently.
     * @param name Name identifying this entry.
     * @return The resulting @c LogField.
     */
    [[nodiscard]] static LogField null(std::string name);

    /** @return A non-owning view of the name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view name() const noexcept;

    /** @brief Returns whether this field carries no value.
     * @return True when the value represents a null field.
     */
    [[nodiscard]] bool isNull() const noexcept;

    /** @brief Appends this field to @p writer under its own name.
     * @param writer Writer.
     */
    void writeTo(foundation::JsonObjectWriter& writer) const;

private:
    // std::monostate leads the alternative list so that a default-constructed
    // Value is the explicit "no value" state rather than an empty string.
    using Value = std::variant<std::monostate, std::string, std::int64_t, bool, double>;

    LogField(std::string name, Value value);

    std::string m_name;
    Value m_value;
};

/**
 * @brief Correlation identifiers carried on every record a logger emits.
 *
 * Attached to a logger rather than passed at each call site, so that a request
 * handler cannot emit a record that is impossible to correlate.
 */
class LogContext final {
public:
    /** Construct the log context in its initial state. */
    LogContext() = default;

    /**
     * With request ID.
     * @param id Identifier of the log context.
     * @return A reference to the with request ID. Keep its owner alive while using it.
     */
    LogContext& withRequestId(foundation::RequestId id);
    /**
     * With correlation ID.
     * @param id Identifier of the log context.
     * @return A reference to the with correlation ID. Keep its owner alive while using it.
     */
    LogContext& withCorrelationId(foundation::CorrelationId id);

    /** @return A reference to the request ID. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::RequestId>& requestId() const noexcept;
    /** @return A reference to the correlation ID. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::CorrelationId>& correlationId() const noexcept;

private:
    std::optional<foundation::RequestId> m_requestId;
    std::optional<foundation::CorrelationId> m_correlationId;
};

/**
 * @brief Destination for rendered log records.
 *
 * Implementations receive one complete JSON record per call, without a trailing
 * newline. Splitting rendering from transport keeps the record format identical
 * across console, file and future collector transports.
 *
 * @note Implementations must be safe to call from multiple threads.
 */
class LogSink {
public:
    LogSink(const LogSink&) = delete;
    LogSink& operator=(const LogSink&) = delete;
    LogSink(LogSink&&) = delete;
    LogSink& operator=(LogSink&&) = delete;

    /** Release the resources held by this log sink. */
    virtual ~LogSink() = default;

    /** @brief Writes one complete record.
     * @param record Record. Borrows the underlying storage.
     */
    virtual void write(std::string_view record) = 0;

protected:
    /** Construct the log sink in its initial state. */
    LogSink() = default;
};

/**
 * @brief Writes records to standard output, one JSON object per line.
 * @note Thread-safe; writes are serialized.
 */
class ConsoleLogSink final : public LogSink {
public:
    void write(std::string_view record) override;

private:
    std::mutex m_mutex;
};

/**
 * @brief Retains records in memory so tests can assert on what was logged.
 *
 * Also useful as a diagnostic buffer. Records accumulate until @c clear().
 *
 * @note Thread-safe.
 */
class MemoryLogSink final : public LogSink {
public:
    void write(std::string_view record) override;

    /** @return Records associated with this memory log sink. */
    [[nodiscard]] std::vector<std::string> records() const;
    /** @return Number of elements currently stored. */
    [[nodiscard]] std::size_t size() const;
    /** Discard the accumulated log records. */
    void clear();

private:
    mutable std::mutex m_mutex;
    std::vector<std::string> m_records;
};

/**
 * @brief Renders structured records and hands them to a sink.
 *
 * Every record is a single JSON object with a fixed envelope -- timestamp,
 * level, message, and correlation identifiers -- plus caller-supplied fields
 * nested under "fields" so that a caller can never shadow an envelope key.
 *
 * Time comes from an injected ClockSource so that record timestamps are
 * deterministic under test.
 *
 * @note Thread-safe, given a thread-safe sink. Copies share the sink and clock.
 */
class Logger final {
public:
    /**
     * @param sink         Destination for rendered records. Must not be null.
     * @param clock        Time source for record timestamps. Must not be null.
     * @param minimumLevel Records below this level are dropped without rendering.
     */
    Logger(std::shared_ptr<LogSink> sink,
           std::shared_ptr<const foundation::ClockSource> clock,
           LogLevel minimumLevel);

    /** @brief Returns true when a record at @p level would be emitted.
     * @param level Level to evaluate or represent.
     * @return True when the configured policy enables this operation.
     */
    [[nodiscard]] bool isEnabled(LogLevel level) const noexcept;

    /** @brief Emits one record.
     * @param level Level to evaluate or represent.
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void log(LogLevel level, std::string_view message,
             std::span<const LogField> fields = {}) const;

    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void trace(std::string_view message, std::span<const LogField> fields = {}) const;
    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void debug(std::string_view message, std::span<const LogField> fields = {}) const;
    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void info(std::string_view message, std::span<const LogField> fields = {}) const;
    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void warn(std::string_view message, std::span<const LogField> fields = {}) const;
    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void error(std::string_view message, std::span<const LogField> fields = {}) const;
    /**
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void critical(std::string_view message, std::span<const LogField> fields = {}) const;

    /**
     * @brief Emits a record describing @p failure.
     *
     * The client-safe message and the operator-only detail are recorded in
     * separate fields, so an operator sees the diagnostic context that the
     * client response deliberately withholds.
     * @param level Level to evaluate or represent.
     * @param failure Failure.
     * @param fields Fields accompanying this event. Borrows the underlying storage.
     */
    void logError(LogLevel level, const foundation::Error& failure,
                  std::span<const LogField> fields = {}) const;

    /** @brief Returns a copy of this logger that stamps @p context on every record.
     * @param context Context.
     * @return The resulting @c Logger.
     */
    [[nodiscard]] Logger withContext(LogContext context) const;

    /** @return Minimum level associated with this logger. */
    [[nodiscard]] LogLevel minimumLevel() const noexcept;

private:
    std::shared_ptr<LogSink> m_sink;
    std::shared_ptr<const foundation::ClockSource> m_clock;
    LogLevel m_minimumLevel;
    LogContext m_context;
};

}
