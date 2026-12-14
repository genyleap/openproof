/*!
 * @file        src/providers/enterprise/async_ldaps.hpp
 * @brief       Asynchronous LDAPS transport.
 *
 * @details
 * Implements LDAP message framing and TLS-protected asynchronous directory
 * operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       08 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace openproof::provider::enterprise::async_detail {

// Passwords are heap-owned so transferring a coroutine request cannot leave
// a moved-from small-string-optimized plaintext copy in the caller's frame.

/** Owns sensitive text whose copies and lifetime must be limited. */
class SensitiveString final {
public:
    /**
     * Construct the sensitive string from the supplied values.
     * @param value Input for sensitive string. Borrows the underlying storage.
     */
    explicit SensitiveString(std::string_view value)
        : m_value(std::make_unique<std::string>(value)) {}
    SensitiveString(const SensitiveString&) = delete;
    SensitiveString& operator=(const SensitiveString&) = delete;
    /** Transfer state from the source object. */
    SensitiveString(SensitiveString&&) noexcept = default;
    SensitiveString& operator=(SensitiveString&&) = delete;
    /** Release the resources held by this sensitive string. */
    ~SensitiveString() noexcept;

    /** @return A non-owning view of the view. Keep the backing storage valid. */
    [[nodiscard]] std::string_view view() const noexcept {
        return m_value ? std::string_view{*m_value} : std::string_view{};
    }

private:
    std::unique_ptr<std::string> m_value;
};

// A startup-prepared TLS context. The object exposes no mutation after
// construction; each request gets its own SSL stream and hostname check.
// Explicit CA files are loaded once, never opened from authenticate().

/** Trust configuration used to validate a directory server. */
class LdapsTrust final {
public:
    /**
     * Load LDAPS trust data.
     * @param caFile Ca file. Borrows the underlying storage.
     * @return The loaded data.
     */
    [[nodiscard]] static std::shared_ptr<const LdapsTrust>
    load(std::string_view caFile) noexcept;
    /** Release the resources held by this LDAPS trust. */
    ~LdapsTrust();
    LdapsTrust(const LdapsTrust&) = delete;
    LdapsTrust& operator=(const LdapsTrust&) = delete;

private:
    friend class AsyncLdapsClient;
    class Impl;
    explicit LdapsTrust(std::unique_ptr<Impl> implementation) noexcept;
    std::unique_ptr<Impl> m_implementation;
};

/** Inputs retained for one directory operation over TLS. */
struct LdapsRequest final {
    // A previously validated ldaps:// endpoint, not supplied by HTTP users.
    /** URI for this LDAPS request. */
    std::string uri;
    /** Base dn for this LDAPS request. */
    std::string baseDn;
    /** Username attribute for this LDAPS request. */
    std::string usernameAttribute;
    /** Subject attribute for this LDAPS request. */
    std::string subjectAttribute;
    /** Display name attribute for this LDAPS request. */
    std::string displayNameAttribute;
    /** Email attribute for this LDAPS request. */
    std::string emailAttribute;
    /** Service bind dn for this LDAPS request. */
    std::string serviceBindDn;
    /** Service password for this LDAPS request. */
    SensitiveString servicePassword;
    /** Username for this LDAPS request. */
    std::string username;
    /** User password for this LDAPS request. */
    SensitiveString userPassword;
    /** Trust for this LDAPS request. */
    std::shared_ptr<const LdapsTrust> trust;
    // Trusted internal budget; production uses 10s and tests may tighten it.
    /** Timeout for this LDAPS request. */
    std::chrono::milliseconds timeout{10000};

};

/** Selects the LDAPS failure used by asynchronous detail. */
enum class LdapsFailure {
    None,
    InvalidConfiguration,
    Connection,
    Certificate,
    Timeout,
    BindRejected,
    Unresolved,
    Protocol
};

/** Outcome of the directory operation, including its failure category. */
struct LdapsResult final {
    /**
     * Construct the LDAPS result from the supplied values.
     * @param code Code.
     */
    explicit LdapsResult(LdapsFailure code = LdapsFailure::Protocol) noexcept
        : failure(code) {}
    /** Failure for this LDAPS result. */
    LdapsFailure failure;
    /** Subject for this LDAPS result. */
    std::string subject;
    /** Display name for this LDAPS result. */
    std::optional<std::string> displayName;
    /** Email for this LDAPS result. */
    std::optional<std::string> email;

    /** @return True when the operation succeeded. */
    [[nodiscard]] bool success() const noexcept {
        return failure == LdapsFailure::None;
    }
};

// Strict LDAPv3 simple bind -> equality search -> user rebind over one
// certificate/hostname-verified LDAPS connection. All DNS/TCP/TLS/BER I/O is
// awaited on the calling Asio executor. No OpenLDAP sync APIs, blocking
// worker offload, referral chasing, StartTLS downgrade or reused connection.
// A single 10s steady-clock deadline bounds every network phase.

/** Performs asynchronous directory operations over TLS. */
class AsyncLdapsClient final {
public:
    /**
     * Authenticate asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable. The resulting @c LdapsResult.
     */
    [[nodiscard]] static boost::asio::awaitable<LdapsResult>
    authenticate(LdapsRequest request);
private:
    static boost::asio::awaitable<LdapsResult> authenticateSerialized(
        LdapsRequest request, std::chrono::steady_clock::time_point deadline);
};

} // namespace openproof::provider::enterprise::async_detail
