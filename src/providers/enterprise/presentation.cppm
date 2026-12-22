/*!
 * @file        src/providers/enterprise/presentation.cppm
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

module;

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.provider.enterprise.presentation;

export namespace openproof::provider::enterprise::presentation {

inline constexpr std::size_t kDisplayNameMaximum = 256U;

[[nodiscard]] bool safePresentationText(
    std::string_view value, std::size_t maximum = kDisplayNameMaximum) noexcept;

[[nodiscard]] bool samlAudienceRestrictionsPermit(
    const std::vector<std::vector<std::string>>& restrictions,
    std::string_view expectedAudience) noexcept;

[[nodiscard]] bool validSamlEntityIssuer(
    std::string_view issuer,
    const std::optional<std::string>& format,
    std::string_view expectedIssuer) noexcept;

} // namespace openproof::provider::enterprise::presentation
