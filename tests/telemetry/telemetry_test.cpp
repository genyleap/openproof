#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <vector>

import openproof.foundation;
import openproof.telemetry;

namespace fnd = openproof::foundation;

namespace telemetry = openproof::telemetry;

namespace {

constexpr fnd::Instant kNow{std::chrono::milliseconds{1'770'000'000'000}};

}

TEST(MetricRegistryTest, EnforcesSeriesCardinalityAndMetricType)
{
    telemetry::MetricRegistry metrics{6U};
    EXPECT_TRUE(metrics.increment("gateway_requests_total", {{"route", "one"}})
                    .has_value());
    EXPECT_TRUE(metrics.increment("gateway_requests_total", {{"route", "one"}}, 2.0)
                    .has_value());
    EXPECT_TRUE(metrics.observe("gateway_latency_seconds", {0.1, 1.0}, 0.2)
                    .has_value());
    EXPECT_FALSE(metrics.increment("third_series_total").has_value());
    EXPECT_FALSE(metrics.observe("gateway_requests_total", {1.0}, 0.5,
                                 {{"route", "one"}}).has_value());
    EXPECT_EQ(metrics.seriesCount(), 6U);
}

TEST(MetricRegistryTest, ReservesGeneratedNamesInBothRegistrationOrders)
{
    for (const auto* suffix : {"_bucket", "_sum", "_count"}) {
        const auto sample = std::string{"duration"} + suffix;
        telemetry::MetricRegistry firstCounter{16U};
        ASSERT_TRUE(firstCounter.increment(sample).has_value());
        const auto before = firstCounter.prometheus();
        EXPECT_FALSE(firstCounter.observe("duration", {1.0}, 0.5).has_value());
        EXPECT_EQ(firstCounter.prometheus(), before);
        EXPECT_EQ(firstCounter.seriesCount(), 1U);
        EXPECT_TRUE(firstCounter.increment("duration").has_value());

        telemetry::MetricRegistry firstHistogram{16U};
        ASSERT_TRUE(firstHistogram.observe("duration", {1.0}, 0.5).has_value());
        const auto snapshot = firstHistogram.prometheus();
        EXPECT_FALSE(firstHistogram.increment(sample).has_value());
        EXPECT_FALSE(firstHistogram.observe(sample, {2.0}, 1.0).has_value());
        EXPECT_EQ(firstHistogram.prometheus(), snapshot);
        EXPECT_TRUE(firstHistogram.observe("duration", {1.0}, 1.5, {{"kind", "b"}})
                        .has_value());
        EXPECT_EQ(firstHistogram.seriesCount(), 8U);
    }
}

TEST(MetricRegistryTest, ChargesUniqueExportedSeriesAndKeepsExistingOnesWritable)
{
    telemetry::MetricRegistry metrics{5U};
    EXPECT_FALSE(metrics.observe("duration", {1.0, 2.0, 3.0}, 0.5).has_value());
    EXPECT_EQ(metrics.seriesCount(), 0U);
    EXPECT_TRUE(metrics.prometheus().empty());
    ASSERT_TRUE(metrics.observe("duration", {1.0, 1.0, 2.0}, 0.5).has_value());
    EXPECT_EQ(metrics.seriesCount(), 5U);
    EXPECT_TRUE(metrics.observe("duration", {1.0, 2.0}, 1.5).has_value());
    EXPECT_FALSE(metrics.observe("duration", {1.0, 2.0}, 0.5, {{"kind", "b"}})
                     .has_value());
    EXPECT_FALSE(metrics.increment("other").has_value());
    const auto output = metrics.prometheus();
    EXPECT_NE(output.find("duration_count 2\n"), std::string::npos);
    EXPECT_EQ(std::count(output.begin(), output.end(), '\n'), 5);

    telemetry::MetricRegistry small{1U};
    EXPECT_FALSE(small.observe("size", {1.0}, 0.5).has_value());
    EXPECT_TRUE(small.increment("size_count").has_value());
    EXPECT_TRUE(small.increment("size_count").has_value());
}

TEST(MetricRegistryTest, ExportsCumulativePrometheusHistogramBuckets)
{
    telemetry::MetricRegistry metrics{6U};
    ASSERT_TRUE(metrics.observe("request_seconds", {0.1, 0.5, 1.0}, 0.05,
                                {{"method", "GET"}}).has_value());
    ASSERT_TRUE(metrics.observe("request_seconds", {0.1, 0.5, 1.0}, 0.8,
                                {{"method", "GET"}}).has_value());
    const std::string text = metrics.prometheus();
    EXPECT_NE(text.find("request_seconds_bucket{le=\"0.1\",method=\"GET\"} 1"),
              std::string::npos);
    EXPECT_NE(text.find("request_seconds_bucket{le=\"1\",method=\"GET\"} 2"),
              std::string::npos);
    EXPECT_NE(text.find("request_seconds_count{method=\"GET\"} 2"),
              std::string::npos);
}

TEST(MetricRegistryTest, PreservesEscapingAndLabelOrderAcrossRepeatedScrapes)
{
    telemetry::MetricRegistry registry{6U};
    const telemetry::Labels labels{{"zone", "a\\b"}, {"app", "x\"y"}};
    ASSERT_TRUE(registry.increment("calls", labels).has_value());
    ASSERT_TRUE(registry.observe("wait", {1, 2}, 2, labels).has_value());
    const std::string expected = R"(calls{app="x\"y",zone="a\\b"} 1
wait_bucket{app="x\"y",le="1",zone="a\\b"} 0
wait_bucket{app="x\"y",le="2",zone="a\\b"} 1
wait_bucket{app="x\"y",le="+Inf",zone="a\\b"} 1
wait_sum{app="x\"y",zone="a\\b"} 2
wait_count{app="x\"y",zone="a\\b"} 1
)";
    EXPECT_EQ(registry.prometheus(), expected);
    EXPECT_EQ(registry.prometheus(), expected);
}

TEST(MetricRegistryTest, RejectsInvalidPrometheusLabelsAndValues)
{
    telemetry::MetricRegistry metrics{4U};
    EXPECT_FALSE(metrics.increment("counter", {{"bad:label", "value"}}).has_value());
    EXPECT_FALSE(metrics.increment("counter", {{"__reserved", "value"}}).has_value());
    EXPECT_FALSE(metrics.increment("counter", {}, -1.0).has_value());
    EXPECT_FALSE(metrics.observe("latency", {1.0, 0.5}, 0.2).has_value());
    EXPECT_FALSE(metrics.observe("latency", {1.0}, 0.2, {{"le", "forged"}}).has_value());
}

TEST(TraceContextTest, StrictlyParsesW3CTraceParent)
{
    const auto parsed = telemetry::TraceContext::parseTraceParent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    ASSERT_TRUE(parsed.has_value());
    EXPECT_TRUE(parsed->sampled());
    EXPECT_EQ(parsed->traceParent(),
              "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    EXPECT_FALSE(telemetry::TraceContext::parseTraceParent(
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01").has_value());
    EXPECT_FALSE(telemetry::TraceContext::parseTraceParent(
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").has_value());
}

TEST(TracerTest, ChildSpanPreservesTraceAndRecordsItsParent)
{
    fnd::ManualClockSource clock{kNow};
    telemetry::InMemorySpanSink sink;
    telemetry::Tracer tracer{clock, sink};
    auto parent = telemetry::TraceContext::parseTraceParent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").value();
    auto span = tracer.start("gateway.proxy", parent, {{"route", "api"}});
    ASSERT_TRUE(span.has_value());
    EXPECT_EQ(span->context().traceId(), parent.traceId());
    EXPECT_NE(span->context().spanId(), parent.spanId());
    clock.advance(std::chrono::milliseconds{12});
    span->end("ok");

    const auto recorded = sink.spans();
    ASSERT_EQ(recorded.size(), 1U);
    EXPECT_EQ(recorded.front().parentSpanId(),
              std::optional<std::string>{std::string{parent.spanId()}});
    EXPECT_EQ(recorded.front().endedAt() - recorded.front().startedAt(),
              std::chrono::milliseconds{12});
}

TEST(TracerTest, DestructorClosesAnAbandonedSpan)
{
    fnd::ManualClockSource clock{kNow};
    telemetry::InMemorySpanSink sink;
    telemetry::Tracer tracer{clock, sink};
    {
        auto span = tracer.start("authentication.complete");
        ASSERT_TRUE(span.has_value());
    }
    ASSERT_EQ(sink.spans().size(), 1U);
    EXPECT_EQ(sink.spans().front().outcome(), "abandoned");
}
