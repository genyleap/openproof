/*!
 * @file        src/identity/provider/assurance.cpp
 * @brief       Authentication assurance vocabulary (implementation).
 *
 * @details
 * Represents assurance levels and authentication factor strength.
 *
 * @author      OpenProof contributors
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <bit>
#include <cstdint>
#include <string_view>

module openproof.identity.provider;

namespace openproof::identity::provider {

std::string_view assuranceLevelName(AssuranceLevel level) noexcept
{
    switch (level) {
    case AssuranceLevel::Ial0:
        return "ial0";
    case AssuranceLevel::Ial1:
        return "ial1";
    case AssuranceLevel::Ial2:
        return "ial2";
    case AssuranceLevel::Ial3:
        return "ial3";
    case AssuranceLevel::Ial4:
        return "ial4";
    }
    return "ial0";
}

AuthenticationStrength::AuthenticationStrength(AuthenticationFactor factors,
                                               bool phishingResistant) noexcept
    : m_factors(factors)
    , m_phishingResistant(phishingResistant)
{
}

AuthenticationFactor AuthenticationStrength::factors() const noexcept
{
    return m_factors;
}

bool AuthenticationStrength::isMultiFactor() const noexcept
{
    return std::popcount(static_cast<std::uint8_t>(m_factors)) >= 2;
}

bool AuthenticationStrength::isPhishingResistant() const noexcept
{
    return m_phishingResistant;
}

}
