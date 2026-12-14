/*!
 * @file        src/foundation/encoding.cppm
 * @brief       Wire encoding primitives.
 *
 * @details
 * Provides shared binary and textual encoding operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

export module openproof.foundation:encoding;

import :result;

export namespace openproof::foundation {

/**
 * @brief Encodes @p bytes as lowercase hexadecimal.
 * @param bytes Input bytes borrowed for encoding.
 * @return Lowercase hexadecimal text, two characters per byte.
 */
[[nodiscard]] std::string toHex(std::span<const std::byte> bytes);

/**
 * @brief Decodes lowercase or uppercase hexadecimal @p text.
 *
 * @return The decoded bytes, or ErrorCode::InvalidArgument when @p text has an
 *         odd length or contains a non-hexadecimal character.
 * @param text Input text borrowed for this call.
 */
[[nodiscard]] Result<std::vector<std::byte>> fromHex(std::string_view text);

/**
 * @brief Encodes @p bytes using base64url without padding (RFC 4648 section 5).
 *
 * The unpadded URL-safe alphabet is what the platform's tokens, challenges and
 * JOSE structures require, so it is the default rather than standard base64.
 * @param bytes Input bytes borrowed for encoding.
 * @return Base64url text without trailing padding.
 */
[[nodiscard]] std::string toBase64Url(std::span<const std::byte> bytes);

/**
 * @brief Decodes base64url @p text, with or without trailing padding.
 *
 * The decoder is strict: an invalid character, an impossible length, or non-zero
 * unused trailing bits are all rejected. Accepting non-canonical encodings would
 * let the same logical value be presented in several textual forms, which
 * defeats replay caches and single-use nonce checks that key on the string.
 *
 * @return The decoded bytes, or ErrorCode::InvalidArgument.
 * @param text Input text borrowed for this call.
 */
[[nodiscard]] Result<std::vector<std::byte>> fromBase64Url(std::string_view text);

}
