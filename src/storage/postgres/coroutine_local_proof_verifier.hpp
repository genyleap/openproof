/*!
 * @file        src/storage/postgres/coroutine_local_proof_verifier.hpp
 * @brief       Native local proof verification adapter.
 *
 * @details
 * Connects local credential proof checks to the asynchronous authentication
 * boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <boost/asio/awaitable.hpp>
#include <optional>
#include "coroutine_local_provider.hpp"
#include "coroutine_local_credential_store.hpp"
#include "bounded_password_executor.hpp"

import openproof.security;

namespace openproof::storage::postgres {

/** Checks local proofs against credential state held in PostgreSQL. */
class CoroutinePostgresLocalProofVerifier final : public provider::local::CoroutineLocalProofVerifier {
public:
    /**
     * Initialize the coroutine postgres local proof verifier with the supplied dependencies.
     * @param store Store. Keep the referenced object alive while in use.
     * @param passwords Passwords. Keep the referenced object alive while in use.
     * @param totpPolicy TOTP policy.
     * @param totpKey TOTP key.
     * @param keyVersion Key version.
     * @param recoveryPepper Recovery pepper.
     */
    CoroutinePostgresLocalProofVerifier(CoroutineLocalCredentialStore& store,
        credentials::BoundedPasswordExecutor& passwords, credentials::TotpPolicy totpPolicy,
        security::AeadKey totpKey, unsigned int keyVersion, foundation::SecretString recoveryPepper);
    /**
     * Verify asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP.
     * @param recovery Optional recovery.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c LocalCredentialProof or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<provider::local::LocalCredentialProof>>
    verifyAsync(identity::provider::ExternalSubject subject, foundation::SecretString password,
        std::optional<foundation::SecretString> totp,
        std::optional<foundation::SecretString> recovery, foundation::Instant now) override;
private:
    CoroutineLocalCredentialStore& m_store;
    credentials::BoundedPasswordExecutor& m_passwords;
    credentials::TotpPolicy m_totpPolicy;
    security::AeadKey m_totpKey;
    unsigned int m_keyVersion;
    foundation::SecretString m_recoveryPepper;
};
}
