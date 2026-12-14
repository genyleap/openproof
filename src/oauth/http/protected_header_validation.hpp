/*!
 * @file        src/oauth/http/protected_header_validation.hpp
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

#pragma once

#include <boost/json.hpp>

namespace openproof::oauth::http::detail {

/**
 * Jose protected header uses supported extensions.
 * @param header Header.
 * @return True when all protected JOSE header extensions are supported.
 */
[[nodiscard]] inline bool joseProtectedHeaderUsesSupportedExtensions(
    const boost::json::object& header) noexcept
{
    return !header.contains("crit") && !header.contains("b64");
}

} // namespace openproof::oauth::http::detail
