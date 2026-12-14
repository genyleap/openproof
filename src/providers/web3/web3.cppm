/*!
 * @file        src/providers/web3/web3.cppm
 * @brief       Web3 authentication providers.
 *
 * @details
 * Defines Ethereum and Farcaster proof verification and provider contracts.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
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
    /**
     * Validate the inputs and construct the wallet provider config.
     * @param domain Domain.
     * @param uri URI.
     * @param rpcEndpoints RPC endpoints.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @param caFile Ca file.
     * @param authorizationHeader Authorization header.
     * @return @c WalletProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<WalletProviderConfig> create(
        std::string domain, std::string uri,
        std::map<std::uint64_t, std::string> rpcEndpoints,
        foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime, std::string caFile = {},
        foundation::SecretString authorizationHeader = {});

    // Backward-compatible single-chain configuration. The configured RPC is
    // used only when an ERC-1271/ERC-6492 smart account needs chain state.
    /**
     * Validate the inputs and construct the wallet provider config.
     * @param domain Domain.
     * @param uri URI.
     * @param chainId Chain ID.
     * @param rpcEndpoint RPC endpoint.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @param caFile Ca file.
     * @param authorizationHeader Authorization header.
     * @return @c WalletProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<WalletProviderConfig> create(
        std::string domain, std::string uri, std::uint64_t chainId,
        std::string rpcEndpoint, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime, std::string caFile = {},
        foundation::SecretString authorizationHeader = {});

    WalletProviderConfig(const WalletProviderConfig&) = delete;
    WalletProviderConfig& operator=(const WalletProviderConfig&) = delete;
    /** Transfer state from the source object. */
    WalletProviderConfig(WalletProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    WalletProviderConfig& operator=(WalletProviderConfig&&) noexcept = default;

    /** @return A non-owning view of the domain. Keep the backing storage valid. */
    [[nodiscard]] std::string_view domain() const noexcept;
    /** @return A non-owning view of the URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view uri() const noexcept;
    /**
     * @param chainId Chain ID.
     * @return A non-owning view of the RPC endpoint. Keep the backing storage valid.
     */
    [[nodiscard]] std::optional<std::string_view> rpcEndpoint(std::uint64_t chainId) const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Challenge lifetime associated with this wallet provider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    /** @return A non-owning view of the ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view caFile() const noexcept;
    /** @return A reference to the authorization header. Keep its owner alive while using it. */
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
    /**
     * Initialize the wallet authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    WalletAuthenticationProvider(WalletProviderConfig config,
                                 const foundation::ClockSource& clock);
    /** Release the resources held by this wallet authentication provider. */
    ~WalletAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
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
    /**
     * Validate the inputs and construct the farcaster provider config.
     * @param domain Domain.
     * @param uri URI.
     * @param optimismChainId Optimism chain ID.
     * @param optimismRpcEndpoint Optimism RPC endpoint.
     * @param idRegistryAddress ID registry address.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @param caFile Ca file.
     * @param authorizationHeader Authorization header.
     * @param keyRegistryAddress Key registry address.
     * @param trustedLoopbackRpc Trusted loopback RPC.
     * @return @c FarcasterProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<FarcasterProviderConfig> create(
        std::string domain, std::string uri, std::uint64_t optimismChainId,
        std::string optimismRpcEndpoint, std::string idRegistryAddress,
        foundation::SecretString derivationKey, foundation::Duration challengeLifetime,
        std::string caFile = {}, foundation::SecretString authorizationHeader = {},
        std::string keyRegistryAddress = {}, bool trustedLoopbackRpc = false);

    FarcasterProviderConfig(const FarcasterProviderConfig&) = delete;
    FarcasterProviderConfig& operator=(const FarcasterProviderConfig&) = delete;
    /** Transfer state from the source object. */
    FarcasterProviderConfig(FarcasterProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    FarcasterProviderConfig& operator=(FarcasterProviderConfig&&) noexcept = default;

    /** @return A non-owning view of the domain. Keep the backing storage valid. */
    [[nodiscard]] std::string_view domain() const noexcept;
    /** @return A non-owning view of the URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view uri() const noexcept;
    /** @return Chain ID associated with this farcaster provider config. */
    [[nodiscard]] std::uint64_t chainId() const noexcept;
    /** @return A non-owning view of the RPC endpoint. Keep the backing storage valid. */
    [[nodiscard]] std::string_view rpcEndpoint() const noexcept;
    /** @return A non-owning view of the ID registry address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view idRegistryAddress() const noexcept;
    /** @return A non-owning view of the key registry address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyRegistryAddress() const noexcept;
    /** True only after explicit operator opt-in with a literal loopback
     * HTTPS RPC endpoint and an independently configured CA certificate.
     * @return True when trusted loopback RPC is enabled.
     */
    [[nodiscard]] bool trustedLoopbackRpc() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Challenge lifetime associated with this farcaster provider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    /** @return A non-owning view of the ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view caFile() const noexcept;
    /** @return A reference to the authorization header. Keep its owner alive while using it. */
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
    /** Release the resources held by this farcaster chain verifier. */
    virtual ~FarcasterChainVerifier() = default;

    /** @return The decision on success, or an error if evaluation failed. */
    [[nodiscard]] virtual foundation::Result<bool> chainMatches() = 0;
    /**
     * @param address Address. Borrows the underlying storage.
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param signature Signature. Borrows the underlying storage.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual foundation::Result<bool> verifySignature(
        std::string_view address, std::string_view message,
        std::string_view signature) = 0;
    /**
     * @param fid Fid.
     * @param address Address. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<FarcasterSignerKind>>
    authorizeSigner(std::uint64_t fid, std::string_view address) = 0;

protected:
    /** Construct the farcaster chain verifier in its initial state. */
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
    /** Release the resources held by this coroutine farcaster chain verifier. */
    virtual ~CoroutineFarcasterChainVerifier() = default;

    /**
     * Chain matches asynchronously. Keep the receiver alive through completion.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<bool>>
    chainMatchesAsync(std::chrono::steady_clock::time_point deadline) = 0;

    /**
     * Verify signature asynchronously. Keep the receiver alive through completion.
     * @param address Address. Borrows the underlying storage.
     * @param message Message text supplied by the caller. Borrows the underlying storage.
     * @param signature Signature. Borrows the underlying storage.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<bool>>
    verifySignatureAsync(std::string_view address, std::string_view message,
                         std::string_view signature,
                         std::chrono::steady_clock::time_point deadline) = 0;

    /**
     * Authorize signer asynchronously. Keep the receiver alive through completion.
     * @param fid Fid.
     * @param address Address. Borrows the underlying storage.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<
        foundation::Result<std::optional<FarcasterSignerKind>>>
    authorizeSignerAsync(std::uint64_t fid, std::string_view address,
                         std::chrono::steady_clock::time_point deadline) = 0;

protected:
    /** Construct the coroutine farcaster chain verifier in its initial state. */
    CoroutineFarcasterChainVerifier() = default;
};

/** @brief Farcaster provider proving a FID through its current on-chain custody address. */
class FarcasterAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                              public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the farcaster authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param verifier Verifier. Transfers ownership.
     */
    FarcasterAuthenticationProvider(FarcasterProviderConfig config,
                                    const foundation::ClockSource& clock,
                                    std::unique_ptr<FarcasterChainVerifier> verifier = {});
    /** Release the resources held by this farcaster authentication provider. */
    ~FarcasterAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

} // namespace openproof::provider::web3
