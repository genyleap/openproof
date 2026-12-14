/*!
 * @file        src/providers/oidc/profile_claims.hpp
 * @brief       OIDC profile claim extraction.
 *
 * @details
 * Maps upstream profile claims to provider-neutral presentation data.
 *
 * @author      Kambiz Asadzadeh
 * @since       20 Sep 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <algorithm>
#include <charconv>
#include <cctype>
#include <cstddef>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>

#include <boost/json.hpp>

namespace openproof::provider::oidc::detail {

/** K display name maximum for this detail. */
inline constexpr std::size_t kDisplayNameMaximum = 256U;

/** K preferred username maximum for this detail. */
inline constexpr std::size_t kPreferredUsernameMaximum = 128U;

/** K picture URL maximum for this detail. */
inline constexpr std::size_t kPictureUrlMaximum = 2048U;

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
 * @param name Name identifying this entry. Borrows the underlying storage.
 * @param givenName Optional given name. Borrows the underlying storage.
 * @param familyName Optional family name. Borrows the underlying storage.
 * @return The display name when available, otherwise an empty optional.
 */
[[nodiscard]] inline std::optional<std::string> displayName(
    std::optional<std::string_view> name,
    std::optional<std::string_view> givenName,
    std::optional<std::string_view> familyName)
{
    if (name && safeProfileText(*name, kDisplayNameMaximum)) {
        return std::string{*name};
    }

    const bool givenSafe = givenName && safeProfileText(*givenName, kDisplayNameMaximum);
    const bool familySafe = familyName && safeProfileText(*familyName, kDisplayNameMaximum);
    if (!givenSafe && !familySafe) return std::nullopt;

    std::string combined;
    if (givenSafe) combined.assign(*givenName);
    if (familySafe) {
        if (!combined.empty()) combined.push_back(' ');
        combined.append(*familyName);
    }
    if (!safeProfileText(combined, kDisplayNameMaximum)) return std::nullopt;
    return combined;
}

/**
 * Valid HTTPS profile URL.
 * @param value Input for valid HTTPS profile URL. Borrows the underlying storage.
 * @return True when the supplied HTTPS profile URL satisfies the format constraints.
 */
[[nodiscard]] inline bool validHttpsProfileUrl(std::string_view value) noexcept
{
    constexpr std::string_view scheme{"https://"};
    if (!value.starts_with(scheme) || value.size() > kPictureUrlMaximum
        || value.contains('#') || value.contains('\\')
        || std::ranges::any_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte <= 0x20U || byte == 0x7FU;
           })) {
        return false;
    }

    value.remove_prefix(scheme.size());
    const auto slash = value.find('/');
    const auto query = value.find('?');
    const auto authorityEnd = std::min(
        slash == std::string_view::npos ? value.size() : slash,
        query == std::string_view::npos ? value.size() : query);
    const auto authority = value.substr(0U, authorityEnd);
    if (authority.empty() || authority.contains('@')
        || authority.contains('[') || authority.contains(']')) {
        return false;
    }

    std::string_view host = authority;
    if (const auto colon = authority.rfind(':'); colon != std::string_view::npos) {
        host = authority.substr(0U, colon);
        const auto portText = authority.substr(colon + 1U);
        unsigned int port{};
        const auto parsed = std::from_chars(
            portText.data(), portText.data() + portText.size(), port);
        if (portText.empty() || parsed.ec != std::errc{}
            || parsed.ptr != portText.data() + portText.size()
            || port == 0U || port > 65535U) {
            return false;
        }
    }

    if (!safeProfileText(host, 253U) || host.contains(':')) return false;
    return authorityEnd == value.size()
        || value[authorityEnd] == '/' || value[authorityEnd] == '?';
}

/**
 * Known credentialed profile picture URL.
 * @param value Input for known credentialed profile picture URL. Borrows the underlying storage.
 * @return True when the URL belongs to a recognized credentialed picture route.
 */
[[nodiscard]] inline bool knownCredentialedProfilePictureUrl(
    std::string_view value) noexcept
{
    constexpr std::string_view scheme{"https://"};
    if (!value.starts_with(scheme)) return false;
    value.remove_prefix(scheme.size());

    const auto authorityEnd = value.find_first_of("/?");
    auto authority = value.substr(
        0U, authorityEnd == std::string_view::npos ? value.size() : authorityEnd);
    if (const auto colon = authority.rfind(':'); colon != std::string_view::npos) {
        authority = authority.substr(0U, colon);
    }
    constexpr std::string_view graphHost{"graph.microsoft.com"};
    if (authority.size() != graphHost.size()) return false;
    for (std::size_t index = 0U; index < authority.size(); ++index) {
        if (static_cast<char>(
                std::tolower(static_cast<unsigned char>(authority[index])))
            != graphHost[index]) {
            return false;
        }
    }
    return true;
}

/**
 * Valid presentation picture URL.
 * @param value Input for valid presentation picture URL. Borrows the underlying storage.
 * @return True when the supplied presentation picture URL satisfies the format constraints.
 */
[[nodiscard]] inline bool validPresentationPictureUrl(
    std::string_view value) noexcept
{
    return validHttpsProfileUrl(value)
        && !knownCredentialedProfilePictureUrl(value);
}

/**
 * Valid bearer access token.
 * @param value Input for valid bearer access token. Borrows the underlying storage.
 * @return True when the supplied bearer access token satisfies the format constraints.
 */
[[nodiscard]] inline bool validBearerAccessToken(std::string_view value) noexcept
{
    if (value.empty() || value.size() > 4096U) return false;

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
 * Bearer token type.
 * @param value Input for bearer token type. Borrows the underlying storage.
 * @return True when the type denotes a bearer token.
 */
[[nodiscard]] inline bool bearerTokenType(std::string_view value) noexcept
{
    constexpr std::string_view expected{"bearer"};
    if (value.size() != expected.size()) return false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (static_cast<char>(
                std::tolower(static_cast<unsigned char>(value[index])))
            != expected[index]) {
            return false;
        }
    }
    return true;
}

/**
 * User info subject matches.
 * @param userInfo User info.
 * @param expectedSubject Expected subject. Borrows the underlying storage.
 * @return True when the user info subject matches the expected subject.
 */
[[nodiscard]] inline bool userInfoSubjectMatches(
    const boost::json::object& userInfo, std::string_view expectedSubject) noexcept
{
    const auto* value = userInfo.if_contains("sub");
    if (value == nullptr || !value->is_string()) return false;
    const std::string_view subject{
        value->as_string().data(), value->as_string().size()};
    return subject == expectedSubject;
}

} // namespace openproof::provider::oidc::detail
