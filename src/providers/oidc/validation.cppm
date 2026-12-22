/*!
 * @file        src/providers/oidc/validation.cppm
 * @brief       OIDC identity-token validation.
 *
 * @details
 * Defines checks for signed upstream identity tokens.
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

export module openproof.provider.oidc.validation;

export namespace openproof::provider::oidc::validation {

struct Rs256VerificationKey final {
    std::string modulus;
    std::string exponent;
};

[[nodiscard]] bool authorizedPartyMatches(
    std::optional<std::string_view> authorizedParty,
    std::string_view clientId) noexcept;

[[nodiscard]] bool validSubjectIdentifier(std::string_view subject) noexcept;

[[nodiscard]] bool audienceMatchesClientExclusively(
    const boost::json::object& payload, std::string_view clientId);

[[nodiscard]] bool jwkPermitsRs256Verification(
    const boost::json::object& key, std::string_view expectedKeyId);

[[nodiscard]] bool discoveryAdvertisesRs256IdTokens(
    const boost::json::object& metadata);

[[nodiscard]] bool discoverySupportsAuthorizationCodeFlow(
    const boost::json::object& metadata);

[[nodiscard]] bool discoveryOptionalArraySupports(
    const boost::json::object& metadata, std::string_view fieldName,
    std::string_view required);

[[nodiscard]] bool discoverySupportsResponseMode(
    const boost::json::object& metadata, std::string_view required);

[[nodiscard]] bool discoveryHasSupportedSubjectType(
    const boost::json::object& metadata);

[[nodiscard]] bool accessTokenHashClaimMatches(
    const boost::json::object& payload, std::string_view expected) noexcept;

[[nodiscard]] bool joseHeaderUsesSupportedExtensions(
    const boost::json::object& header) noexcept;

[[nodiscard]] std::optional<Rs256VerificationKey>
uniqueRs256VerificationKey(const boost::json::array& keys,
                           std::string_view expectedKeyId);

} // namespace openproof::provider::oidc::validation
