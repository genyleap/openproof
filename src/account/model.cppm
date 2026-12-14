/*!
 * @file        src/account/model.cppm
 * @brief       Verification challenge and delivery models.
 *
 * @details
 * Represents single-use contact verification state and move-only delivery
 * secrets.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

export module openproof.account:model;

import openproof.foundation;
import openproof.identity.core;

export namespace openproof::account {

/** Distinguishes verification ID values from other strongly typed identifiers. */
struct VerificationIdTag {};

/** Strongly typed identifier for verification records. */
using VerificationId = foundation::StrongId<VerificationIdTag>;

/** Operation for which a verification challenge was issued. */
enum class VerificationPurpose : std::uint8_t {
    SignupEmail,
    ChangeEmail,
    VerifyPhone,
    PasswordReset,
};

/**
 * Verification purpose name.
 * @param purpose Purpose.
 * @return A non-owning view of the verification purpose name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view verificationPurposeName(VerificationPurpose purpose) noexcept;

/** Destination channel used to deliver a verification challenge. */
enum class VerificationChannel : std::uint8_t {
    Email,
    Sms,
};

/**
 * Verification channel name.
 * @param channel Channel.
 * @return A non-owning view of the verification channel name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view verificationChannelName(VerificationChannel channel) noexcept;

/** @brief Keyed digest of a one-time verification secret. */
class VerificationDigest final {
public:
    /**
     * Construct the verification digest from the supplied values.
     * @param bytes Bytes.
     */
    explicit VerificationDigest(std::array<std::byte, 32> bytes) noexcept
        : m_bytes(bytes)
    {
    }

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept
    {
        return m_bytes;
    }

    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    [[nodiscard]] friend bool operator==(const VerificationDigest&, const VerificationDigest&) = default;

private:
    std::array<std::byte, 32> m_bytes{};
};

/** @brief Persisted single-use verification ceremony. */
class VerificationChallenge final {
public:
    /**
     * Validate the inputs and construct the verification challenge.
     * @param id Identifier of the verification challenge.
     * @param identity Canonical identity to which the operation applies.
     * @param purpose Purpose.
     * @param channel Channel.
     * @param destination Destination.
     * @param digest Digest used to identify or compare the stored value.
     * @param createdAt Original creation time.
     * @param lifetime Duration of the validity interval.
     * @return @c VerificationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<VerificationChallenge> create(
        VerificationId id, identity::core::IdentityId identity,
        VerificationPurpose purpose, VerificationChannel channel,
        std::string destination, VerificationDigest digest,
        foundation::Instant createdAt, foundation::Duration lifetime);

    /**
     * @param id Identifier of the verification challenge.
     * @param identity Canonical identity to which the operation applies.
     * @param purpose Purpose.
     * @param channel Channel.
     * @param destination Destination.
     * @param digest Digest used to identify or compare the stored value.
     * @param createdAt Original creation time.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param attempts Attempts.
     * @return @c VerificationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<VerificationChallenge> restore(
        VerificationId id, identity::core::IdentityId identity,
        VerificationPurpose purpose, VerificationChannel channel,
        std::string destination, VerificationDigest digest,
        foundation::Instant createdAt, foundation::Instant expiresAt,
        std::uint32_t attempts);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const VerificationId& id() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return Purpose associated with this verification challenge. */
    [[nodiscard]] VerificationPurpose purpose() const noexcept;
    /** @return Channel associated with this verification challenge. */
    [[nodiscard]] VerificationChannel channel() const noexcept;
    /** @return A non-owning view of the destination. Keep the backing storage valid. */
    [[nodiscard]] std::string_view destination() const noexcept;
    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const VerificationDigest& digest() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /** @return Attempts associated with this verification challenge. */
    [[nodiscard]] std::uint32_t attempts() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool expiredAt(foundation::Instant now) const noexcept;

private:
    VerificationChallenge(VerificationId id, identity::core::IdentityId identity,
                          VerificationPurpose purpose, VerificationChannel channel,
                          std::string destination, VerificationDigest digest,
                          foundation::Instant createdAt,
                          foundation::Instant expiresAt,
                          std::uint32_t attempts);

    struct State;
    std::shared_ptr<const State> m_state;
};

/** @brief Move-only secret that must be sent through the configured delivery adapter. */
class VerificationDispatch final {
public:
    VerificationDispatch(const VerificationDispatch&) = delete;
    VerificationDispatch& operator=(const VerificationDispatch&) = delete;
    /** Transfer state from the source object. */
    VerificationDispatch(VerificationDispatch&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    VerificationDispatch& operator=(VerificationDispatch&&) noexcept = default;
    /** Release the resources held by this verification dispatch. */
    ~VerificationDispatch() = default;

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const VerificationId& id() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return Purpose associated with this verification dispatch. */
    [[nodiscard]] VerificationPurpose purpose() const noexcept;
    /** @return Channel associated with this verification dispatch. */
    [[nodiscard]] VerificationChannel channel() const noexcept;
    /** @return A non-owning view of the destination. Keep the backing storage valid. */
    [[nodiscard]] std::string_view destination() const noexcept;
    /** @return A reference to the secret. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& secret() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;

private:
    friend class AccountService;
    friend class VerificationPreparation;
    VerificationDispatch(VerificationId id, identity::core::IdentityId identity,
                         VerificationPurpose purpose, VerificationChannel channel,
                         std::string destination, foundation::SecretString secret,
                         foundation::Instant expiresAt);

    VerificationId m_id;
    identity::core::IdentityId m_identity;
    VerificationPurpose m_purpose{VerificationPurpose::SignupEmail};
    VerificationChannel m_channel{VerificationChannel::Email};
    std::string m_destination;
    foundation::SecretString m_secret;
    foundation::Instant m_expiresAt{};
};

}
