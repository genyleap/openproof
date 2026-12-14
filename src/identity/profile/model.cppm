/*!
 * @file        src/identity/profile/model.cppm
 * @brief       Canonical profile model.
 *
 * @details
 * Represents user-facing profile claims independently of external proof
 * identity.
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

export module openproof.identity.profile:model;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::identity::profile {

/**
 * @brief Canonical profile attributes exposed only when an OAuth scope permits them.
 *
 * Authentication provider subjects never become canonical identity keys. Profile
 * attributes are mutable presentation/communication data keyed by IdentityId.
 */
class IdentityProfile final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    IdentityProfile(const IdentityProfile& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    IdentityProfile(IdentityProfile&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    IdentityProfile& operator=(const IdentityProfile& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    IdentityProfile& operator=(IdentityProfile&& other);
    /** Release the resources held by this identity profile. */
    ~IdentityProfile();

    /**
     * Validate the inputs and construct the identity profile.
     * @param identity Canonical identity to which the operation applies.
     * @param createdAt Original creation time.
     * @return @c IdentityProfile on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<IdentityProfile>
    create(core::IdentityId identity, foundation::Instant createdAt);

    /**
     * @param identity Canonical identity to which the operation applies.
     * @param displayName Human-readable name for presentation.
     * @param preferredUsername Optional preferred username.
     * @param email Optional email.
     * @param emailVerified Email verified.
     * @param phoneNumber Optional phone number.
     * @param phoneNumberVerified Phone number verified.
     * @param locale Optional locale.
     * @param pictureUrl Optional picture URL.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @param avatarSource Avatar source.
     * @return @c IdentityProfile on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<IdentityProfile>
    restore(core::IdentityId identity, std::optional<std::string> displayName,
            std::optional<std::string> preferredUsername,
            std::optional<std::string> email, bool emailVerified,
            std::optional<std::string> phoneNumber, bool phoneNumberVerified,
            std::optional<std::string> locale,
            std::optional<std::string> pictureUrl,
            foundation::Instant createdAt, foundation::Instant updatedAt,
            std::string avatarSource = "auto");

    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const core::IdentityId& identity() const noexcept;
    /** @return A reference to the display name. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& displayName() const noexcept;
    /** @return A reference to the preferred username. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& preferredUsername() const noexcept;
    /** @return A reference to the email. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& email() const noexcept;
    /** @return True when the email address has been verified. */
    [[nodiscard]] bool emailVerified() const noexcept;
    /** @return A reference to the phone number. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& phoneNumber() const noexcept;
    /** @return True when the phone number has been verified. */
    [[nodiscard]] bool phoneNumberVerified() const noexcept;
    /** @return A reference to the locale. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& locale() const noexcept;
    /** @return A reference to the picture URL. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& pictureUrl() const noexcept;
    /** @return A non-owning view of the avatar source. Keep the backing storage valid. */
    [[nodiscard]] std::string_view avatarSource() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;

    /**
     * Apply verified claims.
     * @param claims Claims.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status applyVerifiedClaims(
        const provider::VerifiedClaims& claims, foundation::Instant now);

    /**
     * @brief Refreshes non-security presentation data from an authenticated provider.
     *
     * Existing user-chosen display name, username and locale win. A verified provider
     * picture may refresh so the account can follow the connected profile avatar.
     * Email and phone claims are deliberately ignored by this path.
     * @param claims Claims.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status refreshPresentationClaims(
        const provider::VerifiedClaims& claims, foundation::Instant now);

    /** @brief Updates subject-controlled non-verified presentation fields.
     * @param displayName Human-readable name for presentation.
     * @param preferredUsername Optional preferred username.
     * @param locale Optional locale.
     * @param pictureUrl Optional picture URL.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status updateSelfService(
        std::optional<std::string> displayName,
        std::optional<std::string> preferredUsername,
        std::optional<std::string> locale,
        std::optional<std::string> pictureUrl,
        foundation::Instant now);

    /** @brief Chooses which attached profile supplies the public account avatar.
     * @param avatarSource Avatar source.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status setAvatarSource(
        std::string avatarSource, foundation::Instant now);

    /** @brief Records an email claim; verified must come from a completed ceremony.
     * @param email Email.
     * @param verified Verified.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status setEmail(
        std::string email, bool verified, foundation::Instant now);

    /** @brief Records a phone claim; verified must come from a completed ceremony.
     * @param phoneNumber Phone number.
     * @param verified Verified.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status setPhoneNumber(
        std::string phoneNumber, bool verified, foundation::Instant now);

private:
    IdentityProfile(core::IdentityId identity, foundation::Instant createdAt);

    core::IdentityId m_identity;
    std::optional<std::string> m_displayName;
    std::optional<std::string> m_preferredUsername;
    std::optional<std::string> m_email;
    bool m_emailVerified{};
    std::optional<std::string> m_phoneNumber;
    bool m_phoneNumberVerified{};
    std::optional<std::string> m_locale;
    std::optional<std::string> m_pictureUrl;
    std::string m_avatarSource{"auto"};
    foundation::Instant m_createdAt{};
    foundation::Instant m_updatedAt{};
};

}
