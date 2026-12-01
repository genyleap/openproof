/*!
 * @file        src/foundation/invariant.cpp
 * @brief       Invariant enforcement (implementation).
 *
 * @details
 * Centralizes handling of violated programming contracts.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Kambiz Asadzadeh.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstdio>
#include <cstdlib>
#include <string_view>

module openproof.foundation;

namespace openproof::foundation {

void requireInvariant(bool condition, std::string_view detail) noexcept
{
    if (condition) {
        return;
    }

    std::fputs("OpenProof invariant violation", stderr);
    if (!detail.empty()) {
        std::fputs(": ", stderr);
        std::fwrite(detail.data(), 1U, detail.size(), stderr);
    }
    std::fputc('\n', stderr);
    std::fflush(stderr);
    std::abort();
}

}
