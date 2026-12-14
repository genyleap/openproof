/*!
 * @file        src/telemetry/telemetry.cppm
 * @brief       Runtime telemetry model and service.
 *
 * @details
 * Represents runtime measurements and their collection boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.telemetry;

import openproof.foundation;

export namespace openproof::telemetry {

/** Ordered label set used to build a deterministic series key. */
using Labels = std::map<std::string, std::string, std::less<>>;

/** In-process metrics registry with a hard series-cardinality ceiling. */
class MetricRegistry final {
public:
    /** Limit the number of exported Prometheus samples per scrape.
     * @param maximumSeries Maximum number of exported series across counters and histograms.
     */
    explicit MetricRegistry(std::size_t maximumSeries);

    /** Own the name and labels. Reject conflicting families and new series over budget.
     * @param name Prometheus metric family name.
     * @param labels Label set identifying this series within its family.
     * @param amount Finite nonnegative increment.
     * @return Success, or an error for invalid input, a name conflict or exhausted capacity.
     */
    [[nodiscard]] foundation::Status increment(
        std::string name, Labels labels = {}, double amount = 1.0);

    /**
     * Own the labels and sorted finite boundaries. Equal boundaries coalesce.
     * A new label set costs one series per distinct boundary plus three.
     * Reject conflicting names, changed boundaries or insufficient capacity.
     * @param name Prometheus metric family name.
     * @param buckets Sorted finite boundaries. Equal boundaries count once.
     * @param value Finite observation to include in the cumulative counts.
     * @param labels Label set identifying this series within its family.
     * @return Success, or an error for invalid data, conflicting names or boundaries, or insufficient capacity.
     */
    [[nodiscard]] foundation::Status observe(
        std::string name, std::vector<double> buckets, double value,
        Labels labels = {});

    /** Return an owned snapshot in Prometheus text format.
     * @return An owned text snapshot with one sample per exported series.
     */
    [[nodiscard]] std::string prometheus() const;

    /** Count exported series, including histogram +Inf, sum and count.
     * @return Number of samples that a scrape would emit under the current registry state.
     */
    [[nodiscard]] std::size_t seriesCount() const;
private:
    /** One counter value and its label set. */
    struct Counter final {
        /** Name for this counter. */
        std::string name;
        /** Label set shared by all samples of this series. */
        Labels labels;
        /** Accumulated nonnegative increments. */
        double value{};
    };
    /** Sorted finite boundaries and cumulative counts for one label set. */
    struct Histogram final {
        /** Name for this histogram. */
        std::string name;
        /** Label set shared by all samples of this series. */
        Labels labels;
        /** Distinct finite upper bounds in ascending order. */
        std::vector<double> boundaries;
        /** Cumulative count at each corresponding finite upper bound. */
        std::vector<std::uint64_t> counts;
        /** Number of observations, also used for the +Inf bucket. */
        std::uint64_t totalCount{};
        /** Sum of all observed values. */
        double sum{};
    };
    enum class MetricType {
        Counter,
        Histogram,
        HistogramSample
    };
    std::size_t m_maximumSeries;
    std::size_t m_seriesCount{};
    mutable std::mutex m_mutex;
    std::map<std::string, Counter> m_counters;
    std::map<std::string, Histogram> m_histograms;
    std::map<std::string, MetricType, std::less<>> m_metricTypes;
};

/** W3C trace and span identifiers together with the sampling decision. */
class TraceContext final {
public:
    /**
     * Parse a version 00 traceparent with nonzero trace and parent identifiers.
     * @param value Incoming W3C traceparent field. Borrows the underlying storage.
     * @return @c TraceContext on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TraceContext>
    parseTraceParent(std::string_view value);
    /**
     * Generate a new trace and span identifier pair.
     * @param sampled Sampling flag propagated with the trace.
     * @return @c TraceContext on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TraceContext> generate(bool sampled);
    /**
     * Serialize the context as a version 00 W3C traceparent field.
     * @return An owned header value suitable for propagation.
     */
    [[nodiscard]] std::string traceParent() const;
    /** @return A non-owning view of the trace ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view traceId() const noexcept;
    /** @return A non-owning view of the span ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view spanId() const noexcept;
    /**
     * Check the sampling bit carried by this context.
     * @return True when the trace is marked for sampling.
     */
    [[nodiscard]] bool sampled() const noexcept;
private:
    friend class Tracer;
    TraceContext(std::string traceId, std::string spanId, bool sampled);
    std::string m_traceId;
    std::string m_spanId;
    bool m_sampled{};
};

/** Completed span with owned attributes and timestamps. */
class SpanRecord final {
public:
    /**
     * Construct the span record from the supplied values.
     * @param context Context.
     * @param parentSpanId Parent span identifier, absent for a root span.
     * @param name Name identifying this entry.
     * @param startedAt Start time measured by the trace clock.
     * @param endedAt End time measured by the trace clock.
     * @param outcome Completion category reported by the caller.
     * @param attributes Fields attached to this trace record.
     */
    SpanRecord(TraceContext context, std::optional<std::string> parentSpanId,
               std::string name, foundation::Instant startedAt,
               foundation::Instant endedAt, std::string outcome, Labels attributes);
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TraceContext& context() const noexcept;
    /** @return A reference to the parent span ID. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& parentSpanId() const noexcept;
    /** @return A non-owning view of the name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view name() const noexcept;
    /** @return Start timestamp. */
    [[nodiscard]] foundation::Instant startedAt() const noexcept;
    /** @return Completion timestamp. */
    [[nodiscard]] foundation::Instant endedAt() const noexcept;
    /** @return A non-owning view of the outcome. Keep the backing storage valid. */
    [[nodiscard]] std::string_view outcome() const noexcept;
    /** @return A reference to the attributes. Keep its owner alive while using it. */
    [[nodiscard]] const Labels& attributes() const noexcept;
private:
    TraceContext m_context;
    std::optional<std::string> m_parentSpanId;
    std::string m_name;
    foundation::Instant m_startedAt{};
    foundation::Instant m_endedAt{};
    std::string m_outcome;
    Labels m_attributes;
};

/** Receives completed span records from a tracer. */
class SpanSink {
public:
    SpanSink(const SpanSink&) = delete;
    SpanSink& operator=(const SpanSink&) = delete;
    /** Release the resources held by this span sink. */
    virtual ~SpanSink() = default;
    /**
     * Accept a completed span by value for downstream processing.
     * @param span Span.
     */
    virtual void record(SpanRecord span) = 0;
protected:
    /** Construct the span sink in its initial state. */
    SpanSink() = default;
};

/** Collects completed spans in process for inspection. */
class InMemorySpanSink final : public SpanSink {
public:
    /**
     * Append a completed span under the sink lock.
     * @param span Span.
     */
    void record(SpanRecord span) override;
    /**
     * Copy the current records under the sink lock.
     * @return An independent copy of all recorded spans.
     */
    [[nodiscard]] std::vector<SpanRecord> spans() const;
private:
    mutable std::mutex m_mutex;
    std::vector<SpanRecord> m_spans;
};

/** Move-only timing scope that finishes an abandoned span on destruction. */
class Span final {
public:
    Span(const Span&) = delete;
    Span& operator=(const Span&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Span(Span&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Span& operator=(Span&& other) noexcept;
    /** Close a still-active span with the abandoned outcome. */
    ~Span();
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TraceContext& context() const noexcept;
    /**
     * Finish the span once and record the supplied outcome.
     * @param outcome Completion category reported by the caller.
     */
    void end(std::string outcome = "ok");
private:
    friend class Tracer;
    Span(const foundation::ClockSource& clock, SpanSink& sink,
         TraceContext context, std::optional<std::string> parentSpanId,
         std::string name, foundation::Instant startedAt, Labels attributes);
    void finish(std::string outcome) noexcept;
    const foundation::ClockSource* m_clock{};
    SpanSink* m_sink{};
    std::optional<TraceContext> m_context;
    std::optional<std::string> m_parentSpanId;
    std::string m_name;
    foundation::Instant m_startedAt{};
    Labels m_attributes;
};

/** Starts spans using a borrowed clock and sink that must outlive active spans. */
class Tracer final {
public:
    /**
     * Initialize the tracer with the supplied dependencies.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param sink Sink. Keep the referenced object alive while in use.
     */
    Tracer(const foundation::ClockSource& clock, SpanSink& sink);
    /**
     * Start a span on the supplied trace or create a new trace when no parent is supplied.
     * @param name Name identifying this entry.
     * @param parent Optional parent.
     * @param attributes Fields attached to this trace record.
     * @return An active span or an error. The clock and sink must outlive the span.
     */
    [[nodiscard]] foundation::Result<Span>
    start(std::string name, std::optional<TraceContext> parent = std::nullopt,
          Labels attributes = {});
private:
    const foundation::ClockSource* m_clock;
    SpanSink* m_sink;
};

}
