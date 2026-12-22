/*!
 * @file        src/providers/oidc/profile.cppm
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

module;

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <boost/json.hpp>

export module openproof.provider.oidc.profile;

export namespace openproof::provider::oidc::profile {

inline constexpr std::size_t kPreferredUsernameMaximum = 128U;

[[nodiscard]] bool safeProfileText(
    std::string_view value, std::size_t maximum) noexcept;

[[nodiscard]] std::optional<std::string> displayName(
    std::optional<std::string_view> name,
    std::optional<std::string_view> givenName,
    std::optional<std::string_view> familyName);

[[nodiscard]] bool validHttpsProfileUrl(std::string_view value) noexcept;

[[nodiscard]] bool knownCredentialedProfilePictureUrl(
    std::string_view value) noexcept;

[[nodiscard]] bool validPresentationPictureUrl(
    std::string_view value) noexcept;

[[nodiscard]] bool validBearerAccessToken(std::string_view value) noexcept;

[[nodiscard]] bool bearerTokenType(std::string_view value) noexcept;

[[nodiscard]] bool userInfoSubjectMatches(
    const boost::json::object& userInfo, std::string_view expectedSubject) noexcept;

} // namespace openproof::provider::oidc::profile
