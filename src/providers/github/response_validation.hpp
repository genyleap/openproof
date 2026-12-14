/*!
 * @file        src/providers/github/response_validation.hpp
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

#pragma once

#include <cctype>
#include <cstddef>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>

#include <boost/json.hpp>

namespace openproof::provider::github::detail {

/** K preferred username maximum for this detail. */
constexpr std::size_t kPreferredUsernameMaximum = 128U;

/** K display name maximum for this detail. */
constexpr std::size_t kDisplayNameMaximum = 256U;

/** K email maximum for this detail. */
constexpr std::size_t kEmailMaximum = 320U;

/** K picture URL maximum for this detail. */
constexpr std::size_t kPictureUrlMaximum = 2048U;

/** K access token maximum for this detail. */
constexpr std::size_t kAccessTokenMaximum = 4096U;

/** K scope maximum for this detail. */
constexpr std::size_t kScopeMaximum = 4096U;

/**
 * Safe profile text.
 * @param value Input for safe profile text. Borrows the underlying storage.
 * @param maximum Maximum.
 * @return True when the text satisfies the profile field constraints.
 */
[[nodiscard]] inline bool safeProfileText(
    std::string_view value, std::size_t maximum) noexcept
{
    return !value.empty() && value.size() <= maximum
        && std::ranges::none_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte < 0x20U || byte == 0x7FU;
           });
}

/**
 * Valid bearer credential.
 * @param value Input for valid bearer credential. Borrows the underlying storage.
 * @return True when the supplied bearer credential satisfies the format constraints.
 */
[[nodiscard]] inline bool validBearerCredential(std::string_view value) noexcept
{
    if (value.empty() || value.size() > kAccessTokenMaximum) return false;

    bool padding = false;
    for (char symbol : value) {
        if (symbol == '=') {
            padding = true;
            continue;
        }
        if (padding) return false;
        const auto byte = static_cast<unsigned char>(symbol);
        const bool allowed = std::isalnum(byte) != 0
            || symbol == '-' || symbol == '.' || symbol == '_'
            || symbol == '~' || symbol == '+' || symbol == '/';
        if (!allowed) return false;
    }
    return true;
}

/**
 * Valid scope response.
 * @param value Input for valid scope response. Borrows the underlying storage.
 * @return True when the supplied scope response satisfies the format constraints.
 */
[[nodiscard]] inline bool validScopeResponse(std::string_view value) noexcept
{
    return value.size() <= kScopeMaximum
        && std::ranges::all_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte >= 0x20U && byte <= 0x7EU;
           });
}

/**
 * Has email scope.
 * @param granted Granted. Borrows the underlying storage.
 * @return True when the requested scopes include email.
 */
[[nodiscard]] inline bool hasEmailScope(std::string_view granted) noexcept
{
    std::size_t begin = 0U;
    while (begin <= granted.size()) {
        const auto end = granted.find_first_of(", ", begin);
        const auto scope = granted.substr(
            begin, end == std::string_view::npos ? granted.size() - begin : end - begin);
        if (scope == "user:email" || scope == "user") return true;
        if (end == std::string_view::npos) break;
        begin = end + 1U;
    }
    return false;
}

/**
 * @param value Input for plausible email. Borrows the underlying storage.
 * @return True when the text passes the email format checks.
 */
[[nodiscard]] inline bool plausibleEmail(std::string_view value) noexcept
{
    if (!safeProfileText(value, kEmailMaximum)
        || std::ranges::any_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte <= 0x20U || byte == 0x7FU;
           })) {
        return false;
    }
    const auto firstAt = value.find('@');
    return firstAt != std::string_view::npos
        && firstAt != 0U
        && firstAt + 1U < value.size()
        && firstAt == value.rfind('@');
}

/**
 * Unique verified primary email.
 * @param values Values.
 * @return The unique verified primary email when available, otherwise an empty optional.
 */
[[nodiscard]] inline std::optional<std::string> uniqueVerifiedPrimaryEmail(
    const boost::json::array& values)
{
    std::optional<std::string> selected;
    for (const auto& item : values) {
        if (!item.is_object()) continue;
        const auto& object = item.as_object();
        const auto* primary = object.if_contains("primary");
        const auto* verified = object.if_contains("verified");
        if (primary == nullptr || verified == nullptr
            || !primary->is_bool() || !verified->is_bool()
            || !primary->as_bool() || !verified->as_bool()) {
            continue;
        }

        const auto* email = object.if_contains("email");
        if (email == nullptr || !email->is_string()) return std::nullopt;
        const std::string_view address{email->as_string().data(), email->as_string().size()};
        if (!plausibleEmail(address) || selected) return std::nullopt;
        selected = std::string{address};
    }
    return selected;
}

} // namespace openproof::provider::github::detail
