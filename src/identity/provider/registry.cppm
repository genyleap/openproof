/*!
 * @file        src/identity/provider/registry.cppm
 * @brief       Authentication provider registry.
 *
 * @details
 * Defines registration and retrieval of configured provider capabilities.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <shared_mutex>
#include <vector>

export module openproof.identity.provider:registry;

import openproof.foundation;

import :authenticator;
import :outcome;

export namespace openproof::identity::provider {

/**
 * @brief The set of authentication providers this deployment offers.
 *
 * Providers are registered once during composition and then only read, which is
 * why lookup takes a shared lock. The registry owns each provider for the
 * lifetime of the process.
 *
 * Registration rejects a duplicate identifier rather than replacing the existing
 * provider. Silent replacement would let a later, possibly misconfigured,
 * registration take over an identifier that sessions and audit records already
 * refer to.
 *
 * @note Thread-safe.
 */
class ProviderRegistry final {
public:
    /** Construct the provider registry in its initial state. */
    ProviderRegistry() = default;

    ProviderRegistry(const ProviderRegistry&) = delete;
    ProviderRegistry& operator=(const ProviderRegistry&) = delete;
    ProviderRegistry(ProviderRegistry&&) = delete;
    ProviderRegistry& operator=(ProviderRegistry&&) = delete;

    /** Release the resources held by this provider registry. */
    ~ProviderRegistry() = default;

    /**
     * @brief Takes ownership of @p provider and registers it under its own identifier.
     * @return ErrorCode::InvalidArgument when @p provider is null or its
     *         identifier is empty; ErrorCode::AlreadyExists when the identifier
     *         is already registered.
     * @param provider Identity provider involved in this exchange. Transfers ownership.
     */
    [[nodiscard]] foundation::Status
    registerProvider(std::unique_ptr<AuthenticationProvider> provider);

    /**
     * @brief Looks up a registered provider.
     * @return A non-owning observer pointer, or nullptr when @p id is unknown.
     *         The registry retains ownership; the pointer stays valid as long as
     *         the registry does.
     * @param id Identifier of the provider registry.
     */
    [[nodiscard]] AuthenticationProvider* find(const ProviderId& id) const;

    /** @brief Returns whether @p id is registered.
     * @param id Identifier of the provider registry.
     * @return True when the requested entry is present.
     */
    [[nodiscard]] bool contains(const ProviderId& id) const;

    /** @brief Returns every registered identifier, in identifier order.
     * @return IDs associated with this provider registry.
     */
    [[nodiscard]] std::vector<ProviderId> ids() const;

    /** @return Number of elements currently stored. */
    [[nodiscard]] std::size_t size() const;

private:
    mutable std::shared_mutex m_mutex;
    std::map<ProviderId, std::unique_ptr<AuthenticationProvider>> m_providers;
};

}
