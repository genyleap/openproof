/*!
 * @file        src/client/model.cppm
 * @brief       OAuth client configuration model.
 *
 * @details
 * Represents registered clients, redirect constraints and lifecycle state.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <compare>
#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.client:model;

import openproof.application;
import openproof.foundation;

export namespace openproof::client {

/** Distinguishes client ID values from other strongly typed identifiers. */
struct ClientIdTag {};

/** Strongly typed identifier for client records. */
using ClientId = foundation::StrongId<ClientIdTag>;

/** Selects the client kind used by client. */
enum class ClientKind {
    Web,
    Native,
    Browser,
    Service,
};

/**
 * Client kind name.
 * @param kind Variant selecting the operation's interpretation.
 * @return A non-owning view of the client kind name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view clientKindName(ClientKind kind) noexcept;

/**
 * Client is public.
 * @param kind Variant selecting the operation's interpretation.
 * @return True when the client is registered as a public client.
 */
[[nodiscard]] bool clientIsPublic(ClientKind kind) noexcept;
// Shared exact/loopback matching policy for native SQL authorization.

/**
 * Matches registered redirect.
 * @param kind Variant selecting the operation's interpretation.
 * @param registered Registered. Borrows the underlying storage.
 * @param presented Caller-supplied value to check. Borrows the underlying storage.
 * @return True when the redirect URI matches a registered destination.
 */
[[nodiscard]] bool matchesRegisteredRedirect(ClientKind kind,std::string_view registered,
    std::string_view presented) noexcept;

/** Selects the client status used by client. */
enum class ClientStatus {
    Active,
    Suspended,
    Revoked,
};

/**
 * Client status name.
 * @param status Lifecycle or response status to apply.
 * @return A non-owning view of the client status name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view clientStatusName(ClientStatus status) noexcept;

/**
 * Client permits authorization.
 * @param status Lifecycle or response status to apply.
 * @return True when the client state permits authorization.
 */
[[nodiscard]] bool clientPermitsAuthorization(ClientStatus status) noexcept;

/** @brief Canonical OAuth scope token. */
class Scope final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    Scope(const Scope& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Scope(Scope&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    Scope& operator=(const Scope& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Scope& operator=(Scope&& other);
    /** Release the resources held by this scope. */
    ~Scope();

    /**
     * Validate the inputs and construct the scope.
     * @param value Input for scope.
     * @return @c Scope on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Scope> create(std::string value);
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    [[nodiscard]] friend bool operator==(const Scope&, const Scope&) = default;
    /**
     * Order the two values for sorted lookup.
     * @return Relative ordering of the operands.
     */
    [[nodiscard]] friend std::strong_ordering operator<=>(const Scope&, const Scope&) = default;
private:
    explicit Scope(std::string value);
    std::string m_value;
};

/** @brief Pre-registered redirect URI compared by exact string match. */
class RedirectUri final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    RedirectUri(const RedirectUri& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    RedirectUri(RedirectUri&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    RedirectUri& operator=(const RedirectUri& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    RedirectUri& operator=(RedirectUri&& other);
    /** Release the resources held by this redirect URI. */
    ~RedirectUri();

    /**
     * Validate the inputs and construct the redirect URI.
     * @param value Input for redirect URI.
     * @param clientKind Client kind.
     * @return @c RedirectUri on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RedirectUri>
    create(std::string value, ClientKind clientKind);
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
    /**
     * Compare the two values for equality.
     * @return True when both operands compare equal.
     */
    [[nodiscard]] friend bool operator==(const RedirectUri&, const RedirectUri&) = default;
    /**
     * Order the two values for sorted lookup.
     * @return Relative ordering of the operands.
     */
    [[nodiscard]] friend std::strong_ordering operator<=>(const RedirectUri&, const RedirectUri&) = default;
private:
    explicit RedirectUri(std::string value);
    std::string m_value;
};

/** Stored verifier for a client credential. */
class ClientSecretDigest final {
public:
    /**
     * Construct the client secret digest from the supplied values.
     * @param digest Digest used to identify or compare the stored value.
     */
    explicit ClientSecretDigest(std::array<std::byte, 32> digest) noexcept
        : m_digest(digest)
    {
    }

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept
    {
        return m_digest;
    }

    /**
     * Compare the two values for equality.
     * @param left First operand.
     * @param right Second operand.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const ClientSecretDigest& left,
                           const ClientSecretDigest& right) noexcept
    {
        return left.m_digest == right.m_digest;
    }

private:
    std::array<std::byte, 32> m_digest{};
};

/** Selects the management mutation used by client. */
enum class ManagementMutation { Create, Suspend, Activate, Revoke, RotateSecret };

/** Requested client change together with the scope in which it may be applied. */
struct ManagementMutationCommand final {
    /** Operation for this management mutation command. */
    ManagementMutation operation;
    /** ID for this management mutation command. */
    ClientId id;
    /** Application ID for this management mutation command. */
    std::optional<application::ApplicationId> applicationId;
    /** Name for this management mutation command. */
    std::string name;
    /** Kind for this management mutation command. */
    ClientKind kind=ClientKind::Web;
    /** Redirects for this management mutation command. */
    std::vector<RedirectUri> redirects;
    /** Scopes for this management mutation command. */
    std::vector<Scope> scopes;
    /** Digest for this management mutation command. */
    std::optional<ClientSecretDigest> digest;
};

/**
 * @brief One independently revocable OAuth/OIDC client registration.
 */
class Client final {
public:
    /**
     * Validate the inputs and construct the client.
     * @param id Identifier of the client.
     * @param applicationId Application ID.
     * @param displayName Human-readable name for presentation.
     * @param kind Variant selecting the operation's interpretation.
     * @param redirectUris Redirect uris.
     * @param scopes Scope names participating in this operation.
     * @param secretDigest Optional secret digest.
     * @param createdAt Original creation time.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Client>
    create(ClientId id, application::ApplicationId applicationId,
           std::string displayName, ClientKind kind,
           std::vector<RedirectUri> redirectUris, std::vector<Scope> scopes,
           std::optional<ClientSecretDigest> secretDigest,
           foundation::Instant createdAt);

    /**
     * @param id Identifier of the client.
     * @param applicationId Application ID.
     * @param displayName Human-readable name for presentation.
     * @param kind Variant selecting the operation's interpretation.
     * @param status Lifecycle or response status to apply.
     * @param redirectUris Redirect uris.
     * @param scopes Scope names participating in this operation.
     * @param secretDigest Optional secret digest.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Client>
    restore(ClientId id, application::ApplicationId applicationId,
            std::string displayName, ClientKind kind, ClientStatus status,
            std::vector<RedirectUri> redirectUris, std::vector<Scope> scopes,
            std::optional<ClientSecretDigest> secretDigest,
            foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const ClientId& id() const noexcept;
    /** @return A reference to the application ID. Keep its owner alive while using it. */
    [[nodiscard]] const application::ApplicationId& applicationId() const noexcept;
    /** @return A non-owning view of the display name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view displayName() const noexcept;
    /** @return Kind associated with this client. */
    [[nodiscard]] ClientKind kind() const noexcept;
    /** @return Status associated with this client. */
    [[nodiscard]] ClientStatus status() const noexcept;
    /** @return True when the resource is classified as public. */
    [[nodiscard]] bool isPublic() const noexcept;
    /** @return True when the decision permits authorization. */
    [[nodiscard]] bool permitsAuthorization() const noexcept;
    /** @return A reference to the redirect uris. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<RedirectUri>& redirectUris() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<Scope>& scopes() const noexcept;
    /** @return A reference to the secret digest. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<ClientSecretDigest>& secretDigest() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;

    /**
     * @param redirectUri Client callback URI for this exchange. Borrows the underlying storage.
     * @return True when the redirect URI is registered.
     */
    [[nodiscard]] bool permitsRedirect(std::string_view redirectUri) const noexcept;
    /**
     * @param scope Scope requested by the caller. Borrows the underlying storage.
     * @return True when the scope is allowed.
     */
    [[nodiscard]] bool permitsScope(std::string_view scope) const noexcept;
    /**
     * @param requested Requested.
     * @return True when all requested scopes are allowed.
     */
    [[nodiscard]] bool permitsScopes(const std::vector<Scope>& requested) const noexcept;

    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status suspend(foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status activate(foundation::Instant now);
    /**
     * Revoke client data.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(foundation::Instant now);
    /**
     * @param digest Digest used to identify or compare the stored value.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status replaceSecret(ClientSecretDigest digest,
                                                   foundation::Instant now);

private:
    Client(ClientId id, application::ApplicationId applicationId,
           std::string displayName, ClientKind kind,
           std::vector<RedirectUri> redirectUris, std::vector<Scope> scopes,
           std::optional<ClientSecretDigest> secretDigest,
           foundation::Instant createdAt);

    struct State;
    std::shared_ptr<State> m_state;

    void detach();
};

}
