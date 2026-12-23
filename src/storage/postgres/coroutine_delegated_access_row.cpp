/*!
 * @file        src/storage/postgres/coroutine_delegated_access_row.cpp
 * @brief       Decode trusted PostgreSQL access result values.
 *
 * @details
 * Shared validation of bounded sender and grant state; never accepts credential or connection authority.
 *
 * @author      Kambiz Asadzadeh
 * @since       23 Dec 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

module openproof.storage.postgres.delegated_access_row;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

namespace openproof::storage::postgres {
namespace core = identity::core;
namespace idp = identity::provider;
namespace {
[[nodiscard]] std::string required(const std::optional<std::string>& field)
{
    if (!field) throw std::runtime_error{"Malformed canonical identity row"};
    return *field;
}

[[nodiscard]] std::int64_t milliseconds(const std::optional<std::string>& field)
{
    const auto value = required(field);
    std::int64_t parsed{};
    const auto [end, error] = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size()
        || parsed < 0)
        throw std::runtime_error{"Malformed canonical profile timestamp"};
    return parsed;
}

[[nodiscard]] bool boolean(const std::optional<std::string>& field)
{
    const auto value = required(field);
    if (value == "t") return true;
    if (value == "f") return false;
    throw std::runtime_error{"Malformed canonical profile boolean"};
}

} // namespace

foundation::Result<DecodedDelegatedAccess> decodeDelegatedAccessRow(
    std::span<const std::optional<std::string>> row,foundation::Instant now)
{
    constexpr std::size_t maximumGrants=256U;
    if (row.size()!=13U) return foundation::fail(foundation::ErrorCode::Unavailable);
    try {
        const auto assurance=milliseconds(row[2]);
        const auto factors=milliseconds(row[3]);
        if (assurance>4 || factors>7 || row[8].has_value()!=row[9].has_value())
            return foundation::fail(foundation::ErrorCode::AuthenticationFailed);
        std::optional<session::DelegatedSenderConstraint> sender;
        if (row[8]) {
            const auto kind=milliseconds(row[8]);
            if (kind>1 || row[9]->empty() || row[9]->size()>256U)
                return foundation::fail(foundation::ErrorCode::AuthenticationFailed);
            sender.emplace(kind==0?session::DelegatedSenderConstraintKind::Dpop
                :session::DelegatedSenderConstraintKind::Mtls,*row[9]);
        }
        std::vector<std::string> scopes,audiences;
        std::size_t grantCount=0;
        const auto decodeGrants=[&](const std::optional<std::string>& field,
            std::vector<std::string>& output,bool scope) {
            if (!field) return true;
            std::string_view remainingGrants{*field};
            for (;;) {
                const auto separator=remainingGrants.find('\x1f');
                const auto value=remainingGrants.substr(0,separator);
                if (++grantCount>maximumGrants || value.empty()
                    || value.size()>(scope?128U:2048U)) return false;
                const bool valid=std::ranges::all_of(value,[scope](char ch){
                    const auto byte=static_cast<unsigned char>(ch);
                    if (scope) return byte==0x21U || (byte>=0x23U && byte<=0x5BU)
                        || (byte>=0x5DU && byte<=0x7EU);
                    return byte>=0x20U && byte!=0x7fU;
                });
                if (!valid) return false;
                output.emplace_back(value);
                if (separator==std::string_view::npos) return true;
                remainingGrants.remove_prefix(separator+1U);
            }
        };
        // SQL bounds each input to 257 rows; the shared counter rejects
        // either overflow or a combined scope/audience count above 256.
        // Domain construction sorts and deduplicates the validated values.
        if (!decodeGrants(row[10],scopes,true) || !decodeGrants(row[11],audiences,false))
            return foundation::fail(foundation::ErrorCode::Unavailable);
        auto authorized=session::AuthenticatedSession::fromDelegatedAccess(
            core::IdentityId{required(row[0])},idp::ProviderId{required(row[1])},
            static_cast<idp::AssuranceLevel>(assurance),
            idp::AuthenticationStrength{static_cast<idp::AuthenticationFactor>(factors),boolean(row[4])},
            foundation::Instant{foundation::Duration{milliseconds(row[5])}},now,
            foundation::Instant{foundation::Duration{milliseconds(row[6])}});
        if (!authorized) return foundation::fail(authorized.error());
        const auto issued=foundation::Instant{foundation::Duration{milliseconds(row[12])}};
        if (issued>now || issued>=foundation::Instant{foundation::Duration{milliseconds(row[6])}})
            return foundation::fail(foundation::ErrorCode::Unavailable);
        auto access=session::DelegatedAccess{std::move(authorized).value(),required(row[7]),
            std::move(scopes),std::move(audiences),std::move(sender)};
        return DecodedDelegatedAccess{std::move(access),issued};
    } catch (const std::exception&) {
        return foundation::fail(foundation::ErrorCode::Unavailable);
    }
}

} // namespace openproof::storage::postgres
