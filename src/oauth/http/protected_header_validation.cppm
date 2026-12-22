/*!
 * @file        src/oauth/http/protected_header_validation.cppm
 * @brief       Protected OAuth header validation.
 *
 * @details
 * Validates security-sensitive request header representations.
 *
 * @author      Kambiz Asadzadeh
 * @since       20 Sep 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <boost/json.hpp>

export module openproof.oauth.http.protected_header_validation;

export namespace openproof::oauth::http::detail {

[[nodiscard]] inline bool joseProtectedHeaderUsesSupportedExtensions(
    const boost::json::object& header) noexcept
{
    return !header.contains("crit") && !header.contains("b64");
}

} // namespace openproof::oauth::http::detail
