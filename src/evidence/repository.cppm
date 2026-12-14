/*!
 * @file        src/evidence/repository.cppm
 * @brief       Evidence persistence boundary.
 *
 * @details
 * Defines storage and retrieval of evidence records.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <vector>

export module openproof.evidence:repository;

import openproof.foundation;
import openproof.identity.core;
import :model;

export namespace openproof::evidence {

/** Persistence boundary for evidence records. */
class EvidenceRepository {
public:
    EvidenceRepository(const EvidenceRepository&) = delete;
    EvidenceRepository& operator=(const EvidenceRepository&) = delete;
    /** Release the resources held by this evidence repository. */
    virtual ~EvidenceRepository() = default;

    /**
     * Add evidence data.
     * @param evidence Evidence.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(Evidence evidence) = 0;
    /** @brief Atomically persists one verifier result set.
     * @param evidence Evidence.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status addBatch(std::vector<Evidence> evidence) = 0;
    /**
     * Revoke evidence data.
     * @param id Identifier of the evidence.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status revoke(const EvidenceId& id) = 0;
    /**
     * Look up the requested evidence record.
     * @param id Identifier of the evidence.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<Evidence>>
    find(const EvidenceId& id) const = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Evidence>>
    forIdentity(const identity::core::IdentityId& identity) const = 0;

protected:
    /** Construct the evidence repository in its initial state. */
    EvidenceRepository() = default;
};

/** Keeps evidence records in memory for the lifetime of this instance. */
class InMemoryEvidenceRepository final : public EvidenceRepository {
public:
    /** Construct the in memory evidence repository in its initial state. */
    InMemoryEvidenceRepository();
    /** Release the resources held by this in memory evidence repository. */
    ~InMemoryEvidenceRepository() override;
    InMemoryEvidenceRepository(const InMemoryEvidenceRepository&) = delete;
    InMemoryEvidenceRepository& operator=(const InMemoryEvidenceRepository&) = delete;
    InMemoryEvidenceRepository(InMemoryEvidenceRepository&&) = delete;
    InMemoryEvidenceRepository& operator=(InMemoryEvidenceRepository&&) = delete;

    /**
     * Add in memory evidence data.
     * @param evidence Evidence.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(Evidence evidence) override;
    [[nodiscard]] foundation::Status addBatch(std::vector<Evidence> evidence) override;
    /**
     * Revoke in memory evidence data.
     * @param id Identifier of the in memory evidence.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(const EvidenceId& id) override;
    /**
     * Look up the requested in memory evidence record.
     * @param id Identifier of the in memory evidence.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<Evidence>>
    find(const EvidenceId& id) const override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c Evidence values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Evidence>>
    forIdentity(const identity::core::IdentityId& identity) const override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::evidence
