/*!
 * @file        src/consent/repository.cppm
 * @brief       Consent persistence boundary.
 *
 * @details
 * Defines storage and retrieval of consent grants.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

export module openproof.consent:repository;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import :model;

export namespace openproof::consent {

/** Persistence boundary for consent records. */
class ConsentRepository {
public:
    ConsentRepository(const ConsentRepository&) = delete;
    ConsentRepository& operator=(const ConsentRepository&) = delete;
    /** Release the resources held by this consent repository. */
    virtual ~ConsentRepository() = default;

    /**
     * Save consent data.
     * @param grant Grant.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(ConsentGrant grant) = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @param now Reference time used for this decision.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<ConsentGrant>> findActive(
        const identity::core::IdentityId& identity,
        const client::ClientId& client,
        std::string_view audience,
        foundation::Instant now) const = 0;
    /**
     * List consent data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c ConsentGrant values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<ConsentGrant>> list(
        const identity::core::IdentityId& identity) const = 0;
    /**
     * Revoke consent data.
     * @param id Identifier of the consent.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status revoke(
        const ConsentId& id,
        const identity::core::IdentityId& identity,
        foundation::Instant now) = 0;

protected:
    /** Construct the consent repository in its initial state. */
    ConsentRepository() = default;
};

/** Keeps consent records in memory for the lifetime of this instance. */
class InMemoryConsentRepository final : public ConsentRepository {
public:
    /** Construct the in memory consent repository in its initial state. */
    InMemoryConsentRepository();
    /** Release the resources held by this in memory consent repository. */
    ~InMemoryConsentRepository() override;

    /**
     * Save in memory consent data.
     * @param grant Grant.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status save(ConsentGrant grant) override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @param now Reference time used for this decision.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<ConsentGrant>> findActive(
        const identity::core::IdentityId& identity,
        const client::ClientId& client,
        std::string_view audience,
        foundation::Instant now) const override;
    /**
     * List in memory consent data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c ConsentGrant values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<ConsentGrant>> list(
        const identity::core::IdentityId& identity) const override;
    /**
     * Revoke in memory consent data.
     * @param id Identifier of the in memory consent.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(
        const ConsentId& id,
        const identity::core::IdentityId& identity,
        foundation::Instant now) override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::consent
