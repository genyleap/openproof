/*!
 * @file        src/identity/profile/repository.cppm
 * @brief       Profile persistence boundary.
 *
 * @details
 * Defines profile retrieval and persistence operations.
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

export module openproof.identity.profile:repository;

import openproof.foundation;
import openproof.identity.core;
import :model;

export namespace openproof::identity::profile {

/** Persistence boundary for identity profile records. */
class IdentityProfileRepository {
public:
    IdentityProfileRepository(const IdentityProfileRepository&) = delete;
    IdentityProfileRepository& operator=(const IdentityProfileRepository&) = delete;
    /** Release the resources held by this identity profile repository. */
    virtual ~IdentityProfileRepository() = default;

    /**
     * Save identity profile data.
     * @param profile Profile.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(const IdentityProfile& profile) = 0;
    /**
     * Look up the requested identity profile record.
     * @param identity Canonical identity to which the operation applies.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<IdentityProfile>>
    find(const core::IdentityId& identity) const = 0;
    /**
     * Find verified by email.
     * @param email Email. Borrows the underlying storage.
     * @return A list of @c IdentityId values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<core::IdentityId>>
    findVerifiedByEmail(std::string_view email) const = 0;

protected:
    /** Construct the identity profile repository in its initial state. */
    IdentityProfileRepository() = default;
};

/** Keeps identity profile records in memory for the lifetime of this instance. */
class InMemoryIdentityProfileRepository final : public IdentityProfileRepository {
public:
    /** Construct the in memory identity profile repository in its initial state. */
    InMemoryIdentityProfileRepository();
    /** Release the resources held by this in memory identity profile repository. */
    ~InMemoryIdentityProfileRepository() override;
    InMemoryIdentityProfileRepository(const InMemoryIdentityProfileRepository&) = delete;
    InMemoryIdentityProfileRepository& operator=(const InMemoryIdentityProfileRepository&) = delete;
    InMemoryIdentityProfileRepository(InMemoryIdentityProfileRepository&&) = delete;
    InMemoryIdentityProfileRepository& operator=(InMemoryIdentityProfileRepository&&) = delete;

    /**
     * Save in memory identity profile data.
     * @param profile Profile.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status save(const IdentityProfile& profile) override;
    /**
     * Look up the requested in memory identity profile record.
     * @param identity Canonical identity to which the operation applies.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<IdentityProfile>>
    find(const core::IdentityId& identity) const override;
    /**
     * Find verified by email.
     * @param email Email. Borrows the underlying storage.
     * @return A list of @c IdentityId values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<core::IdentityId>>
    findVerifiedByEmail(std::string_view email) const override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
