/*!
 * @file        src/security/aead.cppm
 * @brief       Authenticated encryption boundary.
 *
 * @details
 * Provides authenticated encryption and decryption through cryptographic
 * adapters.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

export module openproof.security:aead;

import openproof.foundation;

export namespace openproof::security {

/** Exact 256-bit key for authenticated encryption of credentials at rest. */
class AeadKey final {
public:
    /**
     * Validate the inputs and construct the aead key.
     * @param key Key selected by the caller for this operation.
     * @return @c AeadKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AeadKey>
    create(foundation::SecretString key);
    AeadKey(const AeadKey&) = delete;
    AeadKey& operator=(const AeadKey&) = delete;
    /** Transfer state from the source object. */
    AeadKey(AeadKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    AeadKey& operator=(AeadKey&&) noexcept = default;
    /** Constant-time comparison for rejecting accidental no-op rotations.
     * @param other Source object for this operation.
     * @return True when the supplied value matches this instance.
     */
    [[nodiscard]] bool matches(const AeadKey& other) const noexcept;
private:
    friend foundation::Result<std::vector<std::byte>> sealAes256Gcm(
        const AeadKey&, const foundation::SecretString&, std::string_view);
    friend foundation::Result<foundation::SecretString> openAes256Gcm(
        const AeadKey&, std::span<const std::byte>, std::string_view);
    explicit AeadKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/** Envelope is nonce(12) || ciphertext || authentication-tag(16).
 * @param key Key selected by the caller for this operation.
 * @param plaintext Plaintext.
 * @param associatedData Associated data. Borrows the underlying storage.
 * @return A list of @c byte values on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<std::vector<std::byte>>
sealAes256Gcm(const AeadKey& key, const foundation::SecretString& plaintext,
              std::string_view associatedData);

/**
 * Open aes256 gcm.
 * @param key Key selected by the caller for this operation.
 * @param envelope Envelope. Borrows the underlying storage.
 * @param associatedData Associated data. Borrows the underlying storage.
 * @return @c SecretString on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<foundation::SecretString>
openAes256Gcm(const AeadKey& key, std::span<const std::byte> envelope,
              std::string_view associatedData);

}
