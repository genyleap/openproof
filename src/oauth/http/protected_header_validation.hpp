/*!
 * @file        src/oauth/http/protected_header_validation.hpp
 * @brief       Protected OAuth header validation.
 *
 * @details
 * Validates security-sensitive request header representations.
 *
 * @author      OpenProof contributors
 * @since       20 Sep 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

#pragma once

#include <boost/json.hpp>

namespace openproof::oauth::http::detail {

[[nodiscard]] inline bool joseProtectedHeaderUsesSupportedExtensions(
    const boost::json::object& header) noexcept
{
    return !header.contains("crit") && !header.contains("b64");
}

} // namespace openproof::oauth::http::detail
