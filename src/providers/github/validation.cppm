/*!
 * @file        src/providers/github/validation.cppm
 * @brief       GitHub provider response validation.
 *
 * @details
 * Checks provider response data before it is used by authentication.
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
#include <boost/json.hpp>

export module openproof.provider.github.validation;

export namespace openproof::provider::github::validation {

inline constexpr std::size_t kPreferredUsernameMaximum = 128U;

inline constexpr std::size_t kDisplayNameMaximum = 256U;

inline constexpr std::size_t kPictureUrlMaximum = 2048U;

inline constexpr std::size_t kAccessTokenMaximum = 4096U;

[[nodiscard]] bool safeProfileText(
    std::string_view value, std::size_t maximum) noexcept;

[[nodiscard]] bool validBearerCredential(std::string_view value) noexcept;

[[nodiscard]] bool validScopeResponse(std::string_view value) noexcept;

[[nodiscard]] bool hasEmailScope(std::string_view granted) noexcept;

[[nodiscard]] bool plausibleEmail(std::string_view value) noexcept;

[[nodiscard]] std::optional<std::string> uniqueVerifiedPrimaryEmail(
    const boost::json::array& values);

} // namespace openproof::provider::github::validation
