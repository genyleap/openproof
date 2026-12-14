/*!
 * @file        src/providers/enterprise/presentation.hpp
 * @brief       Enterprise profile presentation helpers.
 *
 * @details
 * Maps enterprise provider presentation attributes.
 *
 * @author      Kambiz Asadzadeh
 * @since       20 Sep 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <algorithm>
#include <cstddef>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

namespace openproof::provider::enterprise::detail {

/** K display name maximum for this detail. */
inline constexpr std::size_t kDisplayNameMaximum = 256U;

/**
 * Safe presentation text.
 * @param value Input for safe presentation text. Borrows the underlying storage.
 * @param maximum Maximum.
 * @return True when the text satisfies the presentation constraints.
 */
[[nodiscard]] inline bool safePresentationText(
    std::string_view value, std::size_t maximum = kDisplayNameMaximum) noexcept
{
    return !value.empty() && value.size() <= maximum
        && std::ranges::none_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte < 0x20U || byte == 0x7FU;
           });
}

/**
 * Saml audience restrictions permit.
 * @param restrictions Restrictions.
 * @param expectedAudience Expected audience. Borrows the underlying storage.
 * @return True when the restrictions permit this audience.
 */
[[nodiscard]] inline bool samlAudienceRestrictionsPermit(
    const std::vector<std::vector<std::string>>& restrictions,
    std::string_view expectedAudience) noexcept
{
    if (restrictions.empty() || expectedAudience.empty()) return false;
    return std::ranges::all_of(restrictions, [&](const auto& audiences) {
        return std::ranges::any_of(audiences, [&](const std::string& audience) {
            return audience == expectedAudience;
        });
    });
}

/**
 * Valid saml entity issuer.
 * @param issuer Issuer. Borrows the underlying storage.
 * @param format Format.
 * @param expectedIssuer Expected issuer. Borrows the underlying storage.
 * @return True when the supplied saml entity issuer satisfies the format constraints.
 */
[[nodiscard]] inline bool validSamlEntityIssuer(
    std::string_view issuer,
    const std::optional<std::string>& format,
    std::string_view expectedIssuer) noexcept
{
    constexpr std::string_view kEntityFormat{
        "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"};
    return issuer == expectedIssuer
        && (!format || *format == kEntityFormat);
}

} // namespace openproof::provider::enterprise::detail
