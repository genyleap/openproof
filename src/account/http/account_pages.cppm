/*!
 * @file        src/account/http/account_pages.cppm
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

module;

#include <optional>
#include <string_view>

export module openproof.account.http.pages;

import openproof.gateway;

export namespace openproof::account::http::pages {

[[nodiscard]] gateway::HttpResponse renderRecoveryPage();

[[nodiscard]] gateway::HttpResponse renderSecurityPage(std::optional<bool> enabled, bool ial2, std::string_view assuranceName);
}
