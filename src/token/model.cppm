/*!
 * @file        src/token/model.cppm
 * @brief       Delegated token model.
 *
 * @details
 * Represents access and refresh credentials, claims and grant context.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <array>
#include <cstddef>

#include <compare>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.token:model;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::token {

/** Distinguishes token family ID values from other strongly typed identifiers. */
struct TokenFamilyIdTag {};

/** Strongly typed identifier for token family records. */
using TokenFamilyId = foundation::StrongId<TokenFamilyIdTag>;

/** @brief Server-keyed fingerprint of an opaque OAuth bearer credential. */
class TokenDigest final {
public:
    /**
     * Construct the token digest from the supplied values.
     * @param bytes Bytes.
     */
    explicit TokenDigest(std::array<std::byte, 32> bytes) noexcept
        : m_bytes(bytes)
    {
    }

    /** @return A reference to the bytes. Keep its owner alive while using it. */
    [[nodiscard]] const std::array<std::byte, 32>& bytes() const noexcept
    {
        return m_bytes;
    }

    /**
     * Compare the two values for equality.
     * @param left First operand.
     * @param right Second operand.
     * @return True when both operands compare equal.
     */
    friend bool operator==(const TokenDigest& left, const TokenDigest& right) noexcept
    {
        return left.m_bytes == right.m_bytes;
    }

    /**
     * Order the two values for sorted lookup.
     * @param left First operand.
     * @param right Second operand.
     * @return Relative ordering of the operands.
     */
    friend std::strong_ordering
    operator<=>(const TokenDigest& left, const TokenDigest& right) noexcept
    {
        return left.m_bytes <=> right.m_bytes;
    }

private:
    std::array<std::byte, 32> m_bytes{};
};

/** @brief Proof-of-possession mechanism bound to an OAuth token family. */
enum class SenderConstraintKind { Dpop, Mtls };

/** @brief Immutable RFC 9449 or RFC 8705 sender binding. */
class SenderConstraint final {
public:
    /**
     * Validate the inputs and construct the sender constraint.
     * @param kind Variant selecting the operation's interpretation.
     * @param value Input for sender constraint.
     * @return @c SenderConstraint on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<SenderConstraint> create(
        SenderConstraintKind kind, std::string value);
    /** @return Kind associated with this sender constraint. */
    [[nodiscard]] SenderConstraintKind kind() const noexcept;
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
private:
    SenderConstraint(SenderConstraintKind kind, std::string value);
    SenderConstraintKind m_kind{SenderConstraintKind::Dpop};
    std::string m_value;
};

/** @brief Immutable authorization context carried by access and refresh tokens. */
class TokenContext final {
public:
    /**
     * Construct the token context from the supplied values.
     * @param client Client context associated with the request.
     * @param identity Canonical identity to which the operation applies.
     * @param provider Identity provider involved in this exchange.
     * @param assurance Assurance.
     * @param strength Strength.
     * @param scopes Scope names participating in this operation.
     * @param authenticatedAt Authenticated at.
     * @param audiences Audiences.
     * @param senderConstraint Optional sender constraint.
     */
    TokenContext(client::ClientId client, identity::core::IdentityId identity,
                 identity::provider::ProviderId provider,
                 identity::provider::AssuranceLevel assurance,
                 identity::provider::AuthenticationStrength strength,
                 std::vector<std::string> scopes,
                 foundation::Instant authenticatedAt,
                 std::vector<std::string> audiences = {},
                 std::optional<SenderConstraint> senderConstraint = std::nullopt);

    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& client() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return Assurance associated with this token context. */
    [[nodiscard]] identity::provider::AssuranceLevel assurance() const noexcept;
    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::AuthenticationStrength& strength() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return A reference to the audiences. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& audiences() const noexcept;
    /** @return A reference to the sender constraint. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<SenderConstraint>& senderConstraint() const noexcept;
    /** @return Authenticated at associated with this token context. */
    [[nodiscard]] foundation::Instant authenticatedAt() const noexcept;
    /**
     * @param scope Scope requested by the caller. Borrows the underlying storage.
     * @return True when the requested operation is permitted.
     */
    [[nodiscard]] bool permits(std::string_view scope) const noexcept;
    /**
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return True when the requested audience is allowed.
     */
    [[nodiscard]] bool permitsAudience(std::string_view audience) const noexcept;

private:
    struct StateData;
    std::shared_ptr<const StateData> m_data;
};

/** Selects the access token state used by token. */
enum class AccessTokenState { Active, Revoked };

/** Selects the refresh token state used by token. */
enum class RefreshTokenState { Active, Used, Revoked };

/** @brief Persistable access token record. The raw bearer value is never stored. */
class AccessTokenRecord final {
public:
    /**
     * Construct the access token record from the supplied values.
     * @param digest Digest used to identify or compare the stored value.
     * @param family Family.
     * @param context Context.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param state State associated with the current exchange.
     * @param revokedAt Optional revoked at.
     */
    AccessTokenRecord(TokenDigest digest, TokenFamilyId family, TokenContext context,
                      foundation::Instant issuedAt, foundation::Instant expiresAt,
                      AccessTokenState state = AccessTokenState::Active,
                      std::optional<foundation::Instant> revokedAt = std::nullopt);

    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const TokenDigest& digest() const noexcept;
    /** @return A reference to the family. Keep its owner alive while using it. */
    [[nodiscard]] const TokenFamilyId& family() const noexcept;
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TokenContext& context() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /** @return State associated with this access token record. */
    [[nodiscard]] AccessTokenState state() const noexcept;
    /** @return A reference to the revoked at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& revokedAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the record can be used at the supplied time.
     */
    [[nodiscard]] bool usableAt(foundation::Instant now) const noexcept;
    /**
     * Revoke access token record data.
     * @param now Reference time used for this decision.
     */
    void revoke(foundation::Instant now) noexcept;

private:
    struct StateData;
    std::shared_ptr<StateData> m_data;
    void detach();
};

/** @brief Persistable rotating refresh-token record. */
class RefreshTokenRecord final {
public:
    /**
     * Construct the refresh token record from the supplied values.
     * @param digest Digest used to identify or compare the stored value.
     * @param family Family.
     * @param sequence Sequence.
     * @param context Context.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param state State associated with the current exchange.
     * @param changedAt Optional changed at.
     */
    RefreshTokenRecord(TokenDigest digest, TokenFamilyId family, std::uint64_t sequence,
                       TokenContext context, foundation::Instant issuedAt,
                       foundation::Instant expiresAt,
                       RefreshTokenState state = RefreshTokenState::Active,
                       std::optional<foundation::Instant> changedAt = std::nullopt);

    /** @return A reference to the digest. Keep its owner alive while using it. */
    [[nodiscard]] const TokenDigest& digest() const noexcept;
    /** @return A reference to the family. Keep its owner alive while using it. */
    [[nodiscard]] const TokenFamilyId& family() const noexcept;
    /** @return Sequence associated with this refresh token record. */
    [[nodiscard]] std::uint64_t sequence() const noexcept;
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TokenContext& context() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
    /** @return State associated with this refresh token record. */
    [[nodiscard]] RefreshTokenState state() const noexcept;
    /** @return A reference to the changed at. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::Instant>& changedAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return True when the record can be used at the supplied time.
     */
    [[nodiscard]] bool usableAt(foundation::Instant now) const noexcept;
    /** @param now Reference time used for this decision. */
    void markUsed(foundation::Instant now) noexcept;
    /**
     * Revoke refresh token record data.
     * @param now Reference time used for this decision.
     */
    void revoke(foundation::Instant now) noexcept;

private:
    struct StateData;
    std::shared_ptr<StateData> m_data;
    void detach();
};

/** @brief Public introspection result for an access token. */
class TokenClaims final {
public:
    /**
     * Construct the token claims from the supplied values.
     * @param active Active.
     * @param context Context.
     * @param issuedAt Time at which the record was issued.
     * @param expiresAt Time at which the record ceases to be valid.
     */
    TokenClaims(bool active, TokenContext context, foundation::Instant issuedAt,
                foundation::Instant expiresAt);
    /** @return True when the record is active. */
    [[nodiscard]] bool active() const noexcept;
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TokenContext& context() const noexcept;
    /** @return Issuance timestamp. */
    [[nodiscard]] foundation::Instant issuedAt() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;
private:
    struct StateData;
    std::shared_ptr<const StateData> m_data;
};

}
