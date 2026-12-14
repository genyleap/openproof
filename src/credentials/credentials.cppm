/*!
 * @file        src/credentials/credentials.cppm
 * @brief       Local credential primitives and services.
 *
 * @details
 * Provides password, second-factor and recovery credential operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.credentials;

import openproof.foundation;
import openproof.identity.core;
import openproof.security;

export namespace openproof::credentials {

/** Parameters for the memory-hard password derivation. */
class PasswordPolicy final {
public:
    /**
     * Validate the inputs and construct the password policy.
     * @param cost Cost.
     * @param blockSize Block size.
     * @param parallelism Parallelism.
     * @param saltBytes Salt bytes.
     * @param derivedBytes Derived bytes.
     * @param maximumMemoryBytes Maximum memory bytes.
     * @return @c PasswordPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PasswordPolicy>
    create(std::uint64_t cost, std::uint64_t blockSize, std::uint64_t parallelism,
           std::size_t saltBytes, std::size_t derivedBytes, std::uint64_t maximumMemoryBytes);

    /** 32 MiB scrypt work factor with a 64 MiB hard memory ceiling.
     * @return Recommended associated with this password policy.
     */
    [[nodiscard]] static PasswordPolicy recommended() noexcept;

    /** @return Cost associated with this password policy. */
    [[nodiscard]] std::uint64_t cost() const noexcept;
    /** @return Block size associated with this password policy. */
    [[nodiscard]] std::uint64_t blockSize() const noexcept;
    /** @return Parallelism associated with this password policy. */
    [[nodiscard]] std::uint64_t parallelism() const noexcept;
    /** @return Salt bytes associated with this password policy. */
    [[nodiscard]] std::size_t saltBytes() const noexcept;
    /** @return Derived bytes associated with this password policy. */
    [[nodiscard]] std::size_t derivedBytes() const noexcept;
    /** @return Maximum memory bytes associated with this password policy. */
    [[nodiscard]] std::uint64_t maximumMemoryBytes() const noexcept;

private:
    PasswordPolicy(std::uint64_t cost, std::uint64_t blockSize,
                   std::uint64_t parallelism, std::size_t saltBytes,
                   std::size_t derivedBytes, std::uint64_t maximumMemoryBytes) noexcept;

    std::uint64_t m_cost{};
    std::uint64_t m_blockSize{};
    std::uint64_t m_parallelism{};
    std::size_t m_saltBytes{};
    std::size_t m_derivedBytes{};
    std::uint64_t m_maximumMemoryBytes{};
};

/** Versioned scrypt or standard libsodium Argon2id encoding; never stores plaintext. */
class PasswordHash final {
public:
    /**
     * @param encoded Encoded.
     * @return @c PasswordHash on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PasswordHash> parse(std::string encoded);
    /** @return A non-owning view of the encoded. Keep the backing storage valid. */
    [[nodiscard]] std::string_view encoded() const noexcept;

private:
    friend class PasswordHasher;
    explicit PasswordHash(std::string encoded);
    std::string m_encoded;
};

/** Pepper-bound password hashing. New hashes use the configured algorithm; verification dispatches by stored hash. */
class PasswordHasher final {
public:
    /**
     * Validate the inputs and construct the password hasher.
     * @param pepper Pepper.
     * @param policy Rules governing this operation.
     * @param algorithm Algorithm.
     * @return @c PasswordHasher on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PasswordHasher>
    create(foundation::SecretString pepper, PasswordPolicy policy,
           std::string algorithm = "scrypt");

    PasswordHasher(const PasswordHasher&) = delete;
    PasswordHasher& operator=(const PasswordHasher&) = delete;
    /** Transfer state from the source object. */
    PasswordHasher(PasswordHasher&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    PasswordHasher& operator=(PasswordHasher&&) noexcept = default;
    /** Release the resources held by this password hasher. */
    ~PasswordHasher() = default;

    /**
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return @c PasswordHash on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<PasswordHash>
    hash(const foundation::SecretString& password) const;
    /**
     * Verify password hasher data.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param expected Reference value for the comparison.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool>
    verify(const foundation::SecretString& password, const PasswordHash& expected) const;
    /** True when a successfully verified hash should be upgraded to the selected policy.
     * @param hash Hash.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool> needsRehash(const PasswordHash& hash) const;
    /** @return True when the configured backend provides Argon2id. */
    [[nodiscard]] static bool supportsArgon2id() noexcept;
    /** @return True when Argon2id is the preferred algorithm. */
    [[nodiscard]] bool prefersArgon2id() const noexcept { return m_algorithm == "argon2id"; }

private:
    PasswordHasher(foundation::SecretString pepper, PasswordPolicy policy,
                   std::string algorithm);
    foundation::SecretString m_pepper;
    PasswordPolicy m_policy;
    std::string m_algorithm;
};

/** Parameters for time-based one-time codes and their acceptance window. */
class TotpPolicy final {
public:
    /**
     * Validate the inputs and construct the TOTP policy.
     * @param step Step.
     * @param digits Digits.
     * @param pastWindow Past window.
     * @param futureWindow Future window.
     * @return @c TotpPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TotpPolicy>
    create(foundation::Duration step, unsigned int digits,
           unsigned int pastWindow, unsigned int futureWindow);
    /** @return Recommended associated with this TOTP policy. */
    [[nodiscard]] static TotpPolicy recommended() noexcept;

    /** @return Step associated with this TOTP policy. */
    [[nodiscard]] foundation::Duration step() const noexcept;
    /** @return Digits associated with this TOTP policy. */
    [[nodiscard]] unsigned int digits() const noexcept;
    /** @return Past window associated with this TOTP policy. */
    [[nodiscard]] unsigned int pastWindow() const noexcept;
    /** @return Future window associated with this TOTP policy. */
    [[nodiscard]] unsigned int futureWindow() const noexcept;

private:
    TotpPolicy(foundation::Duration step, unsigned int digits,
               unsigned int pastWindow, unsigned int futureWindow) noexcept;
    foundation::Duration m_step{};
    unsigned int m_digits{};
    unsigned int m_pastWindow{};
    unsigned int m_futureWindow{};
};

/** Raw TOTP seed. It is move-only, wiped on destruction and never printable. */
class TotpSecret final {
public:
    /**
     * Validate the inputs and construct the TOTP secret.
     * @param bytes Bytes.
     * @return @c TotpSecret on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TotpSecret>
    create(foundation::SecretString bytes);
    /**
     * @param byteCount Byte count.
     * @return @c TotpSecret on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TotpSecret> generate(std::size_t byteCount = 20U);

    TotpSecret(const TotpSecret&) = delete;
    TotpSecret& operator=(const TotpSecret&) = delete;
    /** Transfer state from the source object. */
    TotpSecret(TotpSecret&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    TotpSecret& operator=(TotpSecret&&) noexcept = default;
    /** Release the resources held by this TOTP secret. */
    ~TotpSecret() = default;

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& bytes() const noexcept;
    /** Base32 is returned only at explicit enrollment time. Treat it as a credential.
     * @return Enrollment base32 associated with this TOTP secret.
     */
    [[nodiscard]] foundation::SecretString enrollmentBase32() const;

private:
    explicit TotpSecret(foundation::SecretString bytes);
    foundation::SecretString m_bytes;
};

/**
 * @param secret Sensitive input. Do not log its contents.
 * @param policy Rules governing this operation.
 * @param now Reference time used for this decision.
 * @return The resulting string on success, or an error.
 */
[[nodiscard]] foundation::Result<std::string>
totpAt(const TotpSecret& secret, const TotpPolicy& policy, foundation::Instant now);

/** Returns the accepted time step; rejects malformed, stale and replayed codes uniformly.
 * @param secret Sensitive input. Do not log its contents.
 * @param policy Rules governing this operation.
 * @param presented Caller-supplied value to check. Borrows the underlying storage.
 * @param now Reference time used for this decision.
 * @param lastAcceptedStep Optional last accepted step.
 * @return The value on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<std::uint64_t>
verifyTotp(const TotpSecret& secret, const TotpPolicy& policy,
           std::string_view presented, foundation::Instant now,
           std::optional<std::uint64_t> lastAcceptedStep);

/** Recovery code digest type used by the credentials interface. */
using RecoveryCodeDigest = security::Sha256Digest;

/** One-time display material returned to the owner after code issuance. */
class RecoveryCodeBatch final {
public:
    RecoveryCodeBatch(const RecoveryCodeBatch&) = delete;
    RecoveryCodeBatch& operator=(const RecoveryCodeBatch&) = delete;
    /** Transfer state from the source object. */
    RecoveryCodeBatch(RecoveryCodeBatch&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    RecoveryCodeBatch& operator=(RecoveryCodeBatch&&) noexcept = default;
    /** Release the resources held by this recovery code batch. */
    ~RecoveryCodeBatch() = default;

    /** @return A reference to the codes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<foundation::SecretString>& codes() const noexcept;

private:
    friend class RecoveryCodeService;
    explicit RecoveryCodeBatch(std::vector<foundation::SecretString> codes);
    std::vector<foundation::SecretString> m_codes;
};

/** Persistence boundary for recovery code records. */
class RecoveryCodeRepository {
public:
    RecoveryCodeRepository(const RecoveryCodeRepository&) = delete;
    RecoveryCodeRepository& operator=(const RecoveryCodeRepository&) = delete;
    RecoveryCodeRepository(RecoveryCodeRepository&&) = delete;
    RecoveryCodeRepository& operator=(RecoveryCodeRepository&&) = delete;
    /** Release the resources held by this recovery code repository. */
    virtual ~RecoveryCodeRepository() = default;

    /** Replaces every previous code in one operation; an empty set revokes all codes.
     * @param identity Canonical identity to which the operation applies.
     * @param digests Digests.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status
    replace(const identity::core::IdentityId& identity,
            std::vector<RecoveryCodeDigest> digests) = 0;
    /** Atomically checks and consumes exactly one matching code.
     * @param identity Canonical identity to which the operation applies.
     * @param digest Digest used to identify or compare the stored value.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status
    consume(const identity::core::IdentityId& identity,
            const RecoveryCodeDigest& digest) = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return The value on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::size_t>
    remaining(const identity::core::IdentityId& identity) const = 0;

protected:
    /** Construct the recovery code repository in its initial state. */
    RecoveryCodeRepository() = default;
};

/** Keeps recovery code records in memory for the lifetime of this instance. */
class InMemoryRecoveryCodeRepository final : public RecoveryCodeRepository {
public:
    [[nodiscard]] foundation::Status
    replace(const identity::core::IdentityId& identity,
            std::vector<RecoveryCodeDigest> digests) override;
    [[nodiscard]] foundation::Status
    consume(const identity::core::IdentityId& identity,
            const RecoveryCodeDigest& digest) override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @return The value on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::size_t>
    remaining(const identity::core::IdentityId& identity) const override;

private:
    mutable std::mutex m_mutex;
    std::map<identity::core::IdentityId, std::vector<RecoveryCodeDigest>> m_codes;
};

/** Coordinates issuance and single use of recovery codes. */
class RecoveryCodeService final {
public:
    /**
     * Validate the inputs and construct the recovery code service.
     * @param repository Persistence interface used by the service.
     * @param pepper Pepper.
     * @return @c RecoveryCodeService on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RecoveryCodeService>
    create(RecoveryCodeRepository& repository, foundation::SecretString pepper);

    RecoveryCodeService(const RecoveryCodeService&) = delete;
    RecoveryCodeService& operator=(const RecoveryCodeService&) = delete;
    /** Transfer state from the source object. */
    RecoveryCodeService(RecoveryCodeService&&) noexcept = default;
    RecoveryCodeService& operator=(RecoveryCodeService&&) = delete;
    /** Release the resources held by this recovery code service. */
    ~RecoveryCodeService() = default;

    /**
     * Issue recovery code data.
     * @param identity Canonical identity to which the operation applies.
     * @param count Count.
     * @return @c RecoveryCodeBatch on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<RecoveryCodeBatch>
    issue(const identity::core::IdentityId& identity, std::size_t count);
    /**
     * Consume recovery code data.
     * @param identity Canonical identity to which the operation applies.
     * @param presented Caller-supplied value to check.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    consume(const identity::core::IdentityId& identity,
            const foundation::SecretString& presented);
    /** Invalidates every outstanding recovery code for the identity.
     * @param identity Canonical identity to which the operation applies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    revoke(const identity::core::IdentityId& identity);

private:
    RecoveryCodeService(RecoveryCodeRepository& repository,
                        foundation::SecretString pepper);
    [[nodiscard]] foundation::Result<RecoveryCodeDigest>
    digest(const foundation::SecretString& code) const;

    RecoveryCodeRepository* m_repository;
    foundation::SecretString m_pepper;
};

}
