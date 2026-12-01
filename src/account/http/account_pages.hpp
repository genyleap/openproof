/*!
 * @file        src/account/http/account_pages.hpp
 * @brief       Account browser pages.
 *
 * @details
 * Builds first-party account navigation and HTML responses.
 *
 * @author      OpenProof contributors
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

#pragma once
#include <optional>
#include <string_view>
import openproof.gateway;
namespace openproof::account::http {
[[nodiscard]] gateway::HttpResponse renderRecoveryPage();
[[nodiscard]] gateway::HttpResponse renderSecurityPage(std::optional<bool> enabled,bool ial2,std::string_view assuranceName);
}
