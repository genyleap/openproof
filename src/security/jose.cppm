/*!
 * @file        src/security/jose.cppm
 * @brief       JOSE cryptographic boundary.
 *
 * @details
 * Provides key and signature operations for JSON-based security tokens.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string>
#include <string_view>

export module openproof.security:jose;

import openproof.foundation;

export namespace openproof::security {

/**
 * @brief OpenSSL-backed RSA SHA-256 signer for OIDC ID Tokens.
 *
 * The private key never crosses this cryptographic adapter as a general string.
 * Callers provide it as SecretString and only compact JWS plus the public JWK
 * are exposed. RSA keys shorter than 2048 bits are rejected.
 */
class RsaSha256Signer final {
public:
    /**
     * Validate the inputs and construct the rsa sha256 signer.
     * @param privateKeyPem Private key pem.
     * @param keyId Key ID.
     * @return @c RsaSha256Signer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RsaSha256Signer>
    create(foundation::SecretString privateKeyPem, std::string keyId);

    RsaSha256Signer(const RsaSha256Signer&) = delete;
    RsaSha256Signer& operator=(const RsaSha256Signer&) = delete;
    /** Transfer state from the source object. */
    RsaSha256Signer(RsaSha256Signer&&) noexcept;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    RsaSha256Signer& operator=(RsaSha256Signer&&) noexcept;
    /** Release the resources held by this rsa sha256 signer. */
    ~RsaSha256Signer();

    /**
     * @param payloadJson Payload JSON. Borrows the underlying storage.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string>
    signJwt(std::string_view payloadJson) const;
    /** @return The resulting string on success, or an error. */
    [[nodiscard]] foundation::Result<std::string> publicJwkJson() const;
    /** @return A non-owning view of the key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyId() const noexcept;

private:
    class Implementation;
    explicit RsaSha256Signer(std::unique_ptr<Implementation> implementation);
    std::unique_ptr<Implementation> m_implementation;
};

/** @brief RFC 9964 Pure ML-DSA-65 signer; requires an OpenSSL provider supporting ML-DSA. */
class MlDsa65Signer final {
public:
    /**
     * Validate the inputs and construct the ml dsa65 signer.
     * @param privateKeyPem Private key pem.
     * @param keyId Key ID.
     * @return @c MlDsa65Signer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<MlDsa65Signer>
    create(foundation::SecretString privateKeyPem, std::string keyId);
    MlDsa65Signer(const MlDsa65Signer&) = delete;
    MlDsa65Signer& operator=(const MlDsa65Signer&) = delete;
    /** Transfer state from the source object. */
    MlDsa65Signer(MlDsa65Signer&&) noexcept;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    MlDsa65Signer& operator=(MlDsa65Signer&&) noexcept;
    /** Release the resources held by this ml dsa65 signer. */
    ~MlDsa65Signer();
    /**
     * @param payloadJson Payload JSON. Borrows the underlying storage.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string> signJwt(std::string_view payloadJson) const;
    /** @return The resulting string on success, or an error. */
    [[nodiscard]] foundation::Result<std::string> publicJwkJson() const;
    /** @return A non-owning view of the key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyId() const noexcept;
private:
    class Implementation;
    explicit MlDsa65Signer(std::unique_ptr<Implementation> implementation);
    std::unique_ptr<Implementation> m_implementation;
};

/**
 * @brief OpenSSL-backed P-256 ECDSA SHA-256 signer for ES256 compact JWTs.
 *
 * The signer validates that the private key uses the NIST P-256 curve and
 * converts OpenSSL's DER ECDSA signature into the 64-byte JOSE r||s encoding.
 */
class Es256Signer final {
public:
    /**
     * Validate the inputs and construct the es256 signer.
     * @param privateKeyPem Private key pem.
     * @param keyId Key ID.
     * @return @c Es256Signer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Es256Signer>
    create(foundation::SecretString privateKeyPem, std::string keyId);

    Es256Signer(const Es256Signer&) = delete;
    Es256Signer& operator=(const Es256Signer&) = delete;
    /** Transfer state from the source object. */
    Es256Signer(Es256Signer&&) noexcept;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    Es256Signer& operator=(Es256Signer&&) noexcept;
    /** Release the resources held by this es256 signer. */
    ~Es256Signer();

    /**
     * @param payloadJson Payload JSON. Borrows the underlying storage.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string>
    signJwt(std::string_view payloadJson) const;
    /** @return A non-owning view of the key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyId() const noexcept;

private:
    class Implementation;
    explicit Es256Signer(std::unique_ptr<Implementation> implementation);
    std::unique_ptr<Implementation> m_implementation;
};

/** @brief Decoded components of a compact JWS after a successful RS256 verification. */
class VerifiedCompactJws final {
public:
    /**
     * Construct the verified compact JWS from the supplied values.
     * @param headerJson Header JSON.
     * @param payloadJson Payload JSON.
     */
    VerifiedCompactJws(std::string headerJson, std::string payloadJson);
    /** @return A non-owning view of the header JSON. Keep the backing storage valid. */
    [[nodiscard]] std::string_view headerJson() const noexcept;
    /** @return A non-owning view of the payload JSON. Keep the backing storage valid. */
    [[nodiscard]] std::string_view payloadJson() const noexcept;
private:
    std::string m_headerJson;
    std::string m_payloadJson;
};

/**
 * @brief Verifies a compact JWS with a pinned RSA public key using RSASSA-PKCS1-v1_5 SHA-256.
 *
 * Algorithm and key-id policy remain the caller's responsibility; this primitive
 * never selects a key from attacker-controlled JOSE metadata.
 */
/**
 * @brief Validates that a PEM value is an RSA public key suitable for RS256 verification.
 *
 * The key must parse as a public key and contain at least 2048 RSA bits.
 * @param publicKeyPem Public key pem. Borrows the underlying storage.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status validateRs256PublicKey(std::string_view publicKeyPem);

/** Converts a validated RSA public PEM into one publishable RS256 JWK.
 * @param publicKeyPem Public key pem. Borrows the underlying storage.
 * @param keyId Key ID.
 * @return The resulting string on success, or an error.
 */
[[nodiscard]] foundation::Result<std::string> rsaPublicJwkJson(
    std::string_view publicKeyPem, std::string keyId);

/** Converts a public ML-DSA-65 PEM into a verification-only RFC 9964 AKP JWK.
 * @param publicKeyPem Public key pem. Borrows the underlying storage.
 * @param keyId Key ID.
 * @return The resulting string on success, or an error.
 */
[[nodiscard]] foundation::Result<std::string> mlDsa65PublicJwkJson(
    std::string_view publicKeyPem, std::string keyId);

/**
 * Verify rs256 JWT.
 * @param publicKeyPem Public key pem. Borrows the underlying storage.
 * @param compactJwt Compact JWT. Borrows the underlying storage.
 * @return @c VerifiedCompactJws on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<VerifiedCompactJws> verifyRs256Jwt(
    std::string_view publicKeyPem, std::string_view compactJwt);

/**
 * @brief Verifies an RS256 compact JWS with an inline RSA JWK.
 *
 * The modulus and exponent must use canonical base64url encoding. The function
 * validates the RSA key before signature verification and never accepts private
 * JWK material.
 * @param modulusBase64Url Modulus base64 URL. Borrows the underlying storage.
 * @param exponentBase64Url Exponent base64 URL. Borrows the underlying storage.
 * @param compactJwt Compact JWT. Borrows the underlying storage.
 * @return @c VerifiedCompactJws on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<VerifiedCompactJws> verifyRs256Jwk(
    std::string_view modulusBase64Url, std::string_view exponentBase64Url,
    std::string_view compactJwt);

/** @brief Computes the RFC 7638 SHA-256 thumbprint of a canonical RSA JWK.
 * @param modulusBase64Url Modulus base64 URL. Borrows the underlying storage.
 * @param exponentBase64Url Exponent base64 URL. Borrows the underlying storage.
 * @return The resulting string on success, or an error.
 */
[[nodiscard]] foundation::Result<std::string> rsaJwkThumbprint(
    std::string_view modulusBase64Url, std::string_view exponentBase64Url);

}
