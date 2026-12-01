/*!
 * @file        src/trust/engine.cpp
 * @brief       Trust assessment engine (implementation).
 *
 * @details
 * Evaluates evidence through the trust assessment boundary.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <algorithm>
#include <cstdint>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

module openproof.trust;

namespace openproof::trust {
namespace {

[[nodiscard]] bool validEvidenceKind(std::string_view value) noexcept {
    if (value.empty() || value.size() > 128U) {
        return false;
    }

    return std::ranges::none_of(value, [](char character) {
        const auto byte = static_cast<unsigned char>(character);
        return byte < 0x20U || byte == 0x7FU;
    });
}

} // namespace

foundation::Status TrustPolicy::setWeight(std::string kind,
                                          unsigned int weight) {
    if (!validEvidenceKind(kind) || weight > 100U) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "The trust weight is invalid.");
    }

    m_weights.insert_or_assign(std::move(kind), weight);
    return foundation::ok();
}

unsigned int TrustPolicy::weight(std::string_view kind) const noexcept {
    const auto found = m_weights.find(kind);
    return found == m_weights.end() ? 0U : found->second;
}

TrustEngine::TrustEngine(evidence::EvidenceRepository& evidence,
                         const foundation::ClockSource& clock,
                         TrustPolicy policy)
    : m_evidence(&evidence), m_clock(&clock), m_policy(std::move(policy)) {}

foundation::Result<TrustAssessment> TrustEngine::assess(
    const identity::core::IdentityId& identity,
    std::vector<RiskSignal> risks) const {
    if (identity.empty()) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument);
    }

    auto records = m_evidence->forIdentity(identity);
    if (!records) {
        return foundation::fail(records.error());
    }

    return assessEvidence(identity,records.value(),m_policy,m_clock->now(),std::move(risks));
}

foundation::Result<TrustAssessment> assessEvidence(
    const identity::core::IdentityId& identity,const std::vector<evidence::Evidence>& records,
    const TrustPolicy& policy,foundation::Instant now,std::vector<RiskSignal> risks)
{
    if (identity.empty()) return foundation::fail(foundation::ErrorCode::InvalidArgument);
    std::uint64_t weightedConfidence = 0U;
    std::uint64_t totalWeight = 0U;
    std::uint64_t confidenceTotal = 0U;
    std::uint64_t evidenceCount = 0U;
    std::vector<std::string> evidenceIds;

    for (const auto& record : records) {
        if (!record.activeAt(now)) {
            continue;
        }

        const auto evidenceWeight = policy.weight(record.kind());
        if (evidenceWeight == 0U) {
            continue;
        }

        weightedConfidence +=
            static_cast<std::uint64_t>(evidenceWeight) * record.confidence();
        totalWeight += evidenceWeight;
        confidenceTotal += record.confidence();
        ++evidenceCount;
        evidenceIds.emplace_back(record.id().value());
    }

    auto trustScore = totalWeight == 0U
                          ? 0U
                          : static_cast<unsigned int>(weightedConfidence /
                                                      totalWeight);
    const auto confidence = evidenceCount == 0U
                                ? 0U
                                : static_cast<unsigned int>(confidenceTotal /
                                                            evidenceCount);

    unsigned int riskScore = 0U;
    for (const auto& risk : risks) {
        riskScore = std::max(riskScore, risk.severity());
    }

    trustScore = trustScore > riskScore ? trustScore - riskScore : 0U;
    return TrustAssessment::create(identity, trustScore, riskScore, confidence,
                                   std::move(evidenceIds), std::move(risks));
}

} // namespace openproof::trust
