/*!
 * @file        src/consent/service.cppm
 * @brief       Consent lifecycle service.
 *
 * @details
 * Coordinates consent grant and revocation operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.consent:service;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import :model;
import :repository;

export namespace openproof::consent {

/** Coordinates grant and withdrawal of consent for a client and subject. */
class ConsentService final {
public:
    /**
     * Initialize the consent service with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    ConsentService(
        ConsentRepository& repository,
        const foundation::ClockSource& clock);

    /**
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @param scopes Scope names participating in this operation.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool> covers(
        const identity::core::IdentityId& identity,
        const client::ClientId& client,
        std::string_view audience,
        const std::vector<std::string>& scopes) const;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token.
     * @param scopes Scope names participating in this operation.
     * @param lifetime Duration of the validity interval.
     * @return @c ConsentGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ConsentGrant> grant(
        const identity::core::IdentityId& identity,
        const client::ClientId& client,
        std::string audience,
        std::vector<std::string> scopes,
        std::optional<foundation::Duration> lifetime = std::nullopt);
    /**
     * List consent data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c ConsentGrant values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<ConsentGrant>> list(
        const identity::core::IdentityId& identity) const;
    /**
     * @param grant Grant.
     * @return True when the record is active.
     */
    [[nodiscard]] bool active(const ConsentGrant& grant) const noexcept;
    /**
     * Revoke consent data.
     * @param id Identifier of the consent.
     * @param identity Canonical identity to which the operation applies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(
        const ConsentId& id,
        const identity::core::IdentityId& identity);

private:
    ConsentRepository* m_repository;
    const foundation::ClockSource* m_clock;
};

} // namespace openproof::consent
