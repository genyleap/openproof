/*!
 * @file        src/consent/model.cppm
 * @brief       Consent grant model.
 *
 * @details
 * Represents delegated permissions approved for a subject and client.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.consent:model;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;

export namespace openproof::consent {

/** Distinguishes consent ID values from other strongly typed identifiers. */
struct ConsentIdTag {};

/** Strongly typed identifier for consent records. */
using ConsentId = foundation::StrongId<ConsentIdTag>;

/** @brief Remembered end-user authorization grant for one client/resource pair. */
class ConsentGrant final {
public:
    /**
     * Validate the inputs and construct the consent grant.
     * @param id Identifier of the consent grant.
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token.
     * @param scopes Scope names participating in this operation.
     * @param grantedAt Granted at.
     * @param expiresAt Time at which the record ceases to be valid.
     * @return @c ConsentGrant on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ConsentGrant> create(
        ConsentId id, identity::core::IdentityId identity, client::ClientId client,
        std::string audience, std::vector<std::string> scopes,
        foundation::Instant grantedAt, std::optional<foundation::Instant> expiresAt = std::nullopt);
    /**
     * @param id Identifier of the consent grant.
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token.
     * @param scopes Scope names participating in this operation.
     * @param grantedAt Granted at.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param revokedAt Optional revoked at.
     * @return @c ConsentGrant on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ConsentGrant> restore(
        ConsentId id, identity::core::IdentityId identity, client::ClientId client,
        std::string audience, std::vector<std::string> scopes,
        foundation::Instant grantedAt, std::optional<foundation::Instant> expiresAt,
        std::optional<foundation::Instant> revokedAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const ConsentId& id() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& client() const noexcept;
    /** @return A non-owning view of the audience. Keep the backing storage valid. */
    [[nodiscard]] std::string_view audience() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return Granted at associated with this consent grant. */
    [[nodiscard]] foundation::Instant grantedAt() const noexcept;
    /** @return A reference to the expires at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& expiresAt() const noexcept;
    /** @return A reference to the revoked at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& revokedAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the record is active at the supplied time.
     */
    [[nodiscard]] bool activeAt(foundation::Instant now) const noexcept;
    /**
     * @param scopes Scope names participating in this operation.
     * @return True when the requested set is covered.
     */
    [[nodiscard]] bool covers(const std::vector<std::string>& scopes) const noexcept;
    /**
     * Revoke consent grant data.
     * @param now Reference time used for this decision.
     */
    void revoke(foundation::Instant now);

private:
    struct State;
    explicit ConsentGrant(std::shared_ptr<State> state);
    std::shared_ptr<State> m_state;
    void detach();
};

}
