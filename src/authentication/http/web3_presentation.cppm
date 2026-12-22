/*!
 * @file        src/authentication/http/web3_presentation.cppm
 * @brief       Web3 presentation metadata validation.
 *
 * @details
 * Bounds untrusted display text and validates presentation URLs.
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

export module openproof.authentication.web3.presentation;

export namespace openproof::authentication::web3::presentation {

[[nodiscard]] bool safePresentationText(
    std::string_view value, std::size_t maximum) noexcept;

[[nodiscard]] std::optional<std::string> presentationText(
    std::optional<std::string> value, std::size_t maximum);

[[nodiscard]] bool validHttpsPresentationUrl(std::string_view value) noexcept;

[[nodiscard]] std::optional<std::string> presentationPictureUrl(
    std::optional<std::string> value);

} // namespace openproof::authentication::web3::presentation
