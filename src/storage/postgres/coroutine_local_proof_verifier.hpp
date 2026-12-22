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
#include "coroutine_local_credential_store.hpp"

import openproof.credentials.password_executor;
import openproof.provider.local.async;
import openproof.provider.local;
import openproof.security;

namespace openproof::storage::postgres {

class CoroutinePostgresLocalProofVerifier final : public provider::local::CoroutineLocalProofVerifier {
public:
    CoroutinePostgresLocalProofVerifier(CoroutineLocalCredentialStore& store,
        credentials::BoundedPasswordExecutor& passwords, credentials::TotpPolicy totpPolicy,
        security::AeadKey totpKey, unsigned int keyVersion, foundation::SecretString recoveryPepper);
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
