/*!
 * @file        src/storage/postgres/coroutine_local_proof_verifier.cppm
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

module;
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <optional>

export module openproof.storage.postgres.local_proof_verifier;

import openproof.storage.postgres.local_credential_store;
import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.credentials.password_executor;
import openproof.provider.local.async;
import openproof.provider.local;
import openproof.security;

export namespace openproof::storage::postgres {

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
