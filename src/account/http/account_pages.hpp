/*!
 * @file        src/account/http/account_pages.hpp
 * @brief       Account browser pages.
 *
 * @details
 * Builds first-party account navigation and HTML responses.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <optional>
#include <string_view>

import openproof.gateway;

namespace openproof::account::http {

/** @return Render recovery page associated with this HTTP. */
[[nodiscard]] gateway::HttpResponse renderRecoveryPage();

/**
 * Render security page.
 * @param enabled Optional enabled.
 * @param ial2 Ial2.
 * @param assuranceName Assurance name. Borrows the underlying storage.
 * @return An owned HTTP response.
 */
[[nodiscard]] gateway::HttpResponse renderSecurityPage(std::optional<bool> enabled,bool ial2,std::string_view assuranceName);
}
