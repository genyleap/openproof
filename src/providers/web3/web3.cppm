/*!
 * @file        src/providers/web3/web3.cppm
 * @brief       Web3 authentication providers.
 *
 * @details
 * Defines Ethereum and Farcaster proof verification and provider contracts.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <optional>
#include <string>
#include <string_view>

export module openproof.provider.web3;

import openproof.foundation;
import openproof.identity.provider;

export namespace openproof::provider::web3 {

/** @brief Validated SIWE configuration for an Ethereum wallet authentication provider. */
class WalletProviderConfig final {
public:
    [[nodiscard]] static foundation::Result<WalletProviderConfig> create(
        std::string domain, std::string uri,
        std::map<std::uint64_t, std::string> rpcEndpoints,
        foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime, std::string caFile = {},
        foundation::SecretString authorizationHeader = {});

    // Backward-compatible single-chain configuration. The configured RPC is
    // used only when an ERC-1271/ERC-6492 smart account needs chain state.
    [[nodiscard]] static foundation::Result<WalletProviderConfig> create(
        std::string domain, std::string uri, std::uint64_t chainId,
        std::string rpcEndpoint, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime, std::string caFile = {},
        foundation::SecretString authorizationHeader = {});

    WalletProviderConfig(const WalletProviderConfig&) = delete;
    WalletProviderConfig& operator=(const WalletProviderConfig&) = delete;
    WalletProviderConfig(WalletProviderConfig&&) noexcept = default;
    WalletProviderConfig& operator=(WalletProviderConfig&&) noexcept = default;

    [[nodiscard]] std::string_view domain() const noexcept;
    [[nodiscard]] std::string_view uri() const noexcept;
    [[nodiscard]] std::optional<std::string_view> rpcEndpoint(std::uint64_t chainId) const noexcept;
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    [[nodiscard]] std::string_view caFile() const noexcept;
    [[nodiscard]] const foundation::SecretString& authorizationHeader() const noexcept;

private:
    WalletProviderConfig(std::string domain, std::string uri,
                         std::map<std::uint64_t, std::string> rpcEndpoints,
                         foundation::SecretString derivationKey,
                         foundation::Duration challengeLifetime, std::string caFile,
                         foundation::SecretString authorizationHeader);

    std::string m_domain;
    std::string m_uri;
    std::map<std::uint64_t, std::string> m_rpcEndpoints;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
    std::string m_caFile;
    foundation::SecretString m_authorizationHeader;
};

/** @brief ERC-4361 Sign-In with Ethereum provider supporting EOAs and ERC-1271 wallets. */
class WalletAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                           public identity::provider::CoroutineAuthenticationProvider {
public:
    WalletAuthenticationProvider(WalletProviderConfig config,
                                 const foundation::ClockSource& clock);
    ~WalletAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

/** @brief Validated Farcaster FIP-11 signer-authentication configuration. */
class FarcasterProviderConfig final {
public:
    [[nodiscard]] static foundation::Result<FarcasterProviderConfig> create(
        std::string domain, std::string uri, std::uint64_t optimismChainId,
        std::string optimismRpcEndpoint, std::string idRegistryAddress,
        foundation::SecretString derivationKey, foundation::Duration challengeLifetime,
        std::string caFile = {}, foundation::SecretString authorizationHeader = {},
        std::string keyRegistryAddress = {}, bool trustedLoopbackRpc = false);

    FarcasterProviderConfig(const FarcasterProviderConfig&) = delete;
    FarcasterProviderConfig& operator=(const FarcasterProviderConfig&) = delete;
    FarcasterProviderConfig(FarcasterProviderConfig&&) noexcept = default;
    FarcasterProviderConfig& operator=(FarcasterProviderConfig&&) noexcept = default;

    [[nodiscard]] std::string_view domain() const noexcept;
    [[nodiscard]] std::string_view uri() const noexcept;
    [[nodiscard]] std::uint64_t chainId() const noexcept;
    [[nodiscard]] std::string_view rpcEndpoint() const noexcept;
    [[nodiscard]] std::string_view idRegistryAddress() const noexcept;
    [[nodiscard]] std::string_view keyRegistryAddress() const noexcept;
    /** True only after explicit operator opt-in with a literal loopback
     * HTTPS RPC endpoint and an independently configured CA certificate. */
    [[nodiscard]] bool trustedLoopbackRpc() const noexcept;
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    [[nodiscard]] std::string_view caFile() const noexcept;
    [[nodiscard]] const foundation::SecretString& authorizationHeader() const noexcept;

private:
    FarcasterProviderConfig(std::string domain, std::string uri,
                            std::uint64_t optimismChainId,
                            std::string optimismRpcEndpoint,
                            std::string idRegistryAddress,
                            foundation::SecretString derivationKey,
                            foundation::Duration challengeLifetime,
                            std::string caFile,
                            foundation::SecretString authorizationHeader,
                            std::string keyRegistryAddress, bool trustedLoopbackRpc);

    std::string m_domain;
    std::string m_uri;
    std::uint64_t m_chainId{};
    std::string m_rpcEndpoint;
    std::string m_idRegistryAddress;
    std::string m_keyRegistryAddress;
    bool m_trustedLoopbackRpc{};
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
    std::string m_caFile;
    foundation::SecretString m_authorizationHeader;
};

/** @brief How a SIWF signer is currently authorized for an FID. */
enum class FarcasterSignerKind : std::uint8_t {
    Custody,
    AuthAddress,
};

/**
 * @brief Narrow Optimism verification boundary used by the Farcaster adapter.
 *
 * The production implementation uses authenticated HTTPS JSON-RPC. Tests and
 * embedded deployments may inject an equivalent verifier without weakening
 * the provider's SIWF message and challenge validation.
 */
class FarcasterChainVerifier {
public:
    FarcasterChainVerifier(const FarcasterChainVerifier&) = delete;
    FarcasterChainVerifier& operator=(const FarcasterChainVerifier&) = delete;
    virtual ~FarcasterChainVerifier() = default;

    [[nodiscard]] virtual foundation::Result<bool> chainMatches() = 0;
    [[nodiscard]] virtual foundation::Result<bool> verifySignature(
        std::string_view address, std::string_view message,
        std::string_view signature) = 0;
    [[nodiscard]] virtual foundation::Result<std::optional<FarcasterSignerKind>>
    authorizeSigner(std::uint64_t fid, std::string_view address) = 0;

protected:
    FarcasterChainVerifier() = default;
};

/** Native Farcaster on-chain verifier: independent of any RPC vendor.
 * One monotonic deadline is shared across every verification hop. Injected
 * verifiers that do not expose this capability fail closed in coroutine mode.
 */
class CoroutineFarcasterChainVerifier {
public:
    CoroutineFarcasterChainVerifier(const CoroutineFarcasterChainVerifier&) = delete;
    CoroutineFarcasterChainVerifier& operator=(const CoroutineFarcasterChainVerifier&) = delete;
    virtual ~CoroutineFarcasterChainVerifier() = default;

    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<bool>>
    chainMatchesAsync(std::chrono::steady_clock::time_point deadline) = 0;

    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<bool>>
    verifySignatureAsync(std::string_view address, std::string_view message,
                         std::string_view signature,
                         std::chrono::steady_clock::time_point deadline) = 0;

    [[nodiscard]] virtual boost::asio::awaitable<
        foundation::Result<std::optional<FarcasterSignerKind>>>
    authorizeSignerAsync(std::uint64_t fid, std::string_view address,
                         std::chrono::steady_clock::time_point deadline) = 0;

protected:
    CoroutineFarcasterChainVerifier() = default;
};

/** @brief Farcaster provider proving a FID through its current on-chain custody address. */
class FarcasterAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                              public identity::provider::CoroutineAuthenticationProvider {
public:
    FarcasterAuthenticationProvider(FarcasterProviderConfig config,
                                    const foundation::ClockSource& clock,
                                    std::unique_ptr<FarcasterChainVerifier> verifier = {});
    ~FarcasterAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

} // namespace openproof::provider::web3
