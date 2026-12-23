/*!
 * @file        src/credentials/coroutine_recovery_codes.cpp
 * @brief       Native recovery-code service (implementation).
 *
 * @details
 * Coordinates recovery-code issuance and consumption with asynchronous
 * persistence.
 *
 * @author      Kambiz Asadzadeh
 * @since       08 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include "../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../gateway/asio_thread_context_extern.hpp"

#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <utility>
#include <vector>


module openproof.credentials.recovery_async;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.security;

namespace openproof::credentials {

namespace asio = boost::asio;

foundation::Result<CoroutineRecoveryCodeService>
CoroutineRecoveryCodeService::create(
    CoroutineRecoveryCodeRepository& repository,
    foundation::SecretString pepper)
{
    if (pepper.expose().size() < 32U) {
        return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "A recovery-code pepper must contain at least 32 bytes.");
    }
    return CoroutineRecoveryCodeService{repository, std::move(pepper)};
}

asio::awaitable<foundation::Result<std::vector<foundation::SecretString>>>
CoroutineRecoveryCodeService::issue(
    identity::core::IdentityId identity, std::size_t count,std::optional<RecoveryIssuanceFence> fence)
{
    if (identity.empty() || count == 0U || count > 32U) {
        co_return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "Recovery-code issuance parameters are invalid.");
    }
    std::vector<foundation::SecretString> codes;
    std::vector<RecoveryCodeDigest> digests;
    codes.reserve(count);
    digests.reserve(count);
    for (std::size_t index = 0U; index < count; ++index) {
        auto generated = security::randomTokenBase64Url(20U);
        if (!generated) co_return foundation::fail(generated.error());
        foundation::SecretString code{std::move(generated).value()};
        auto fingerprint = security::hmacSha256(m_pepper, code.expose());
        if (!fingerprint) co_return foundation::fail(fingerprint.error());
        digests.emplace_back(fingerprint.value());
        codes.emplace_back(std::move(code));
    }

    // On any persistence failure none of the plaintext codes escape to HTTP.
    foundation::Status saved=foundation::ok();
    if (fence) saved=co_await m_repository->replaceFencedAsync(
        std::move(identity),std::move(digests),std::move(*fence));
    else saved = co_await m_repository->replaceAsync(
        std::move(identity), std::move(digests));
    if (!saved) co_return foundation::fail(saved.error());
    co_return foundation::Result<std::vector<foundation::SecretString>>{
        std::move(codes)};
}

asio::awaitable<foundation::Result<std::vector<foundation::SecretString>>>
CoroutineRecoveryCodeService::issueFenced(identity::core::IdentityId identity,std::size_t count)
{
    if (identity.empty() || count==0U || count>32U)
        co_return foundation::fail(foundation::ErrorCode::InvalidArgument);
    auto fence=co_await m_repository->captureIssuanceAsync(identity);
    if (!fence) co_return foundation::fail(fence.error());
    co_return co_await issue(std::move(identity),count,std::move(fence).value());
}

asio::awaitable<foundation::Status>
CoroutineRecoveryCodeService::consume(
    identity::core::IdentityId identity,
    foundation::SecretString presented)
{
    if (identity.empty() || presented.empty()) {
        co_return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "Recovery-code redemption is invalid.");
    }
    auto fingerprint = security::hmacSha256(m_pepper, presented.expose());
    if (!fingerprint) co_return foundation::fail(fingerprint.error());
    // presented is a scoped SecretString: its bytes are scrubbed whether
    // repository redemption succeeds, denies a replay or throws.
    co_return co_await m_repository->consumeAsync(
        std::move(identity), std::move(fingerprint).value());
}

asio::awaitable<foundation::Status>
CoroutineRecoveryCodeService::revoke(identity::core::IdentityId identity)
{
    if (identity.empty()) {
        co_return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "Recovery-code revocation requires an identity.");
    }
    co_return co_await m_repository->replaceAsync(std::move(identity), {});
}

asio::awaitable<foundation::Result<std::size_t>>
CoroutineRecoveryCodeService::remaining(identity::core::IdentityId identity)
{
    if (identity.empty()) {
        co_return foundation::fail(
            foundation::ErrorCode::InvalidArgument,
            "Recovery-code enumeration requires an identity.");
    }
    co_return co_await m_repository->remainingAsync(std::move(identity));
}

} // namespace openproof::credentials
