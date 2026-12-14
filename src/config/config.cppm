/*!
 * @file        src/config/config.cppm
 * @brief       Runtime configuration model and loading.
 *
 * @details
 * Represents deployment settings and validates configuration inputs.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.config;

import openproof.foundation;
import openproof.observability;

export namespace openproof::config {

/**
 * @brief How a configuration value must be handled (brief section 42).
 *
 * The classification is part of the configuration contract, not a comment:
 * a Secret value may never be written to a log, a diagnostic dump, or an
 * administrative API response, and is represented in this layer by
 * openproof::foundation::Secret so the type system enforces that.
 */
enum class ConfigClassification {
    Public,  ///< Safe to expose, including to unauthenticated clients.
    Private, ///< Operational detail; operators only.
    Secret,  ///< Credential material; never logged, never returned.
    Runtime, ///< Derived at startup; not written by an operator.
};

/**
 * @brief Read access to process environment variables.
 *
 * Abstracted so that configuration loading is testable without mutating global
 * process state, which would make tests order-dependent (TST-004).
 */
class Environment {
public:
    Environment(const Environment&) = delete;
    Environment& operator=(const Environment&) = delete;
    Environment(Environment&&) = delete;
    Environment& operator=(Environment&&) = delete;

    /** Release the resources held by this environment. */
    virtual ~Environment() = default;

    /** @brief Returns the value of @p name, or std::nullopt when unset.
     * @param name Name identifying this entry. Borrows the underlying storage.
     * @return The get when available, otherwise an empty optional.
     */
    [[nodiscard]] virtual std::optional<std::string> get(std::string_view name) const = 0;

protected:
    /** Construct the environment in its initial state. */
    Environment() = default;
};

/** @brief Reads the real process environment. */
class SystemEnvironment final : public Environment {
public:
    [[nodiscard]] std::optional<std::string> get(std::string_view name) const override;
};

/** @brief An in-memory environment for tests and for embedding defaults. */
class MapEnvironment final : public Environment {
public:
    /** Construct the map environment in its initial state. */
    MapEnvironment() = default;

    /** @brief Sets @p name to @p value, replacing any previous value.
     * @param name Name identifying this entry.
     * @param value Input for set.
     */
    void set(std::string name, std::string value);

    [[nodiscard]] std::optional<std::string> get(std::string_view name) const override;

private:
    std::map<std::string, std::string, std::less<>> m_values;
};

/**
 * @brief Resolves a secret reference into the secret it names.
 *
 * A secret is never written literally in a configuration file. The file holds a
 * reference, and this function dereferences it:
 *
 *   - `env:NAME`   reads the environment variable NAME.
 *   - `file:/path` reads the contents of /path, stripping one trailing newline.
 *   - `hexfile:/path` decodes an even-length hexadecimal file after stripping
 *     one trailing newline; this is used for binary derived-key material.
 *
 * Any other form is rejected with ErrorCode::InvalidArgument, including a plain
 * literal. Rejecting literals is the point: a configuration file is routinely
 * committed, copied into an image, attached to a ticket and printed during
 * debugging, and a scheme that merely discourages inline secrets eventually
 * gets one anyway.
 *
 * @param reference   The reference text from configuration.
 * @param environment Environment used to resolve `env:` references.
 * @return The resolved secret, or an error. The error message never echoes the
 *         reference value.
 */
[[nodiscard]] foundation::Result<foundation::SecretString>
resolveSecretReference(std::string_view reference, const Environment& environment);

/** @brief Network listener settings. */
class ServerConfig final {
public:
    /**
     * @brief Validates and constructs listener settings.
     * @return ErrorCode::InvalidArgument when the address is empty or the port is 0.
     * @param bindAddress Bind address.
     * @param port Destination or listener port number.
     * @param trustProxyClientIp Trust proxy client IP.
     */
    [[nodiscard]] static foundation::Result<ServerConfig> create(
        std::string bindAddress, std::uint16_t port,
        bool trustProxyClientIp = false);

    /** @return A non-owning view of the bind address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view bindAddress() const noexcept;
    /** @return Port associated with this server config. */
    [[nodiscard]] std::uint16_t port() const noexcept;
    /** Whether one proxy-supplied X-Forwarded-For IP replaces the loopback peer.
     * @return True when the listener trusts the forwarded client address.
     */
    [[nodiscard]] bool trustProxyClientIp() const noexcept;

private:
    ServerConfig(std::string bindAddress, std::uint16_t port,
                 bool trustProxyClientIp);

    std::string m_bindAddress;
    std::uint16_t m_port;
    bool m_trustProxyClientIp{};
};

/** @brief Logging settings. */
class LoggingConfig final {
public:
    /** Construct the logging config in its initial state. */
    LoggingConfig() = default;
    /**
     * Construct the logging config from the supplied values.
     * @param level Level to evaluate or represent.
     * @param console Console.
     */
    LoggingConfig(observability::LogLevel level, bool console);

    /** @return Level associated with this logging config. */
    [[nodiscard]] observability::LogLevel level() const noexcept;

    /** @brief Whether records are written to standard output.
     * @return True when console logging is enabled.
     */
    [[nodiscard]] bool console() const noexcept;

private:
    observability::LogLevel m_level{observability::LogLevel::Info};
    bool m_console{true};
};

/** @brief Authenticated operational metrics settings. */
class OperationsConfig final {
public:
    /**
     * Validate the inputs and construct the operations config.
     * @param metricsEnabled Metrics enabled.
     * @param metricsBearerToken Metrics bearer token.
     * @param metricsMaximumSeries Metrics maximum series.
     * @return @c OperationsConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<OperationsConfig>
    create(bool metricsEnabled, foundation::SecretString metricsBearerToken,
           std::size_t metricsMaximumSeries = 512U);
    OperationsConfig(const OperationsConfig&) = delete;
    OperationsConfig& operator=(const OperationsConfig&) = delete;
    /** Transfer state from the source object. */
    OperationsConfig(OperationsConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    OperationsConfig& operator=(OperationsConfig&&) noexcept = default;
    /** Release the resources held by this operations config. */
    ~OperationsConfig() = default;

    /** @return True when metrics is enabled. */
    [[nodiscard]] bool metricsEnabled() const noexcept;
    /** @return A reference to the metrics bearer token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& metricsBearerToken() const noexcept;
    /** @return Metrics maximum series associated with this operations config. */
    [[nodiscard]] std::size_t metricsMaximumSeries() const noexcept;

private:
    OperationsConfig(bool metricsEnabled,
                     foundation::SecretString metricsBearerToken,
                     std::size_t metricsMaximumSeries);
    bool m_metricsEnabled{};
    foundation::SecretString m_metricsBearerToken;
    std::size_t m_metricsMaximumSeries{512U};
};

/** @brief Secret material required at startup. */
class SecurityConfig final {
public:
    /** Construct the security config in its initial state. */
    SecurityConfig() = default;
    /**
     * Construct the security config from the supplied values.
     * @param tokenSigningKey Token signing key.
     * @param credentialEncryptionKey Credential encryption key.
     * @param credentialEncryptionKeyVersion Credential encryption key version.
     * @param masterKeyVersion Master key version.
     * @param passwordPepper Password pepper.
     * @param recoveryCodePepper Recovery code pepper.
     * @param auditChainKey Audit chain key.
     * @param oauthClientSecretKey OAuth client secret key.
     * @param passwordHashAlgorithm Password hash algorithm.
     */
    explicit SecurityConfig(
        foundation::SecretString tokenSigningKey,
        foundation::SecretString credentialEncryptionKey = {},
        unsigned int credentialEncryptionKeyVersion = 1U,
        unsigned int masterKeyVersion = 1U,
        foundation::SecretString passwordPepper = {},
        foundation::SecretString recoveryCodePepper = {},
        foundation::SecretString auditChainKey = {},
        foundation::SecretString oauthClientSecretKey = {},
        std::string passwordHashAlgorithm = "scrypt");

    SecurityConfig(const SecurityConfig&) = delete;
    SecurityConfig& operator=(const SecurityConfig&) = delete;
    /** Transfer state from the source object. */
    SecurityConfig(SecurityConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    SecurityConfig& operator=(SecurityConfig&&) noexcept = default;
    /** Release the resources held by this security config. */
    ~SecurityConfig() = default;

    /** @brief Master key used to derive platform signing and token keys.
     * @return A reference to the token signing key. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& tokenSigningKey() const noexcept;
    /** Optional dedicated AES-256 key for persisted credential envelopes.
     * @return A reference to the credential encryption key. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& credentialEncryptionKey() const noexcept;
    /** Monotonic version stored beside every encrypted credential envelope.
     * @return Credential encryption key version associated with this security config.
     */
    [[nodiscard]] unsigned int credentialEncryptionKeyVersion() const noexcept;
    /** Monotonic operator-controlled version of the multi-purpose master key.
     * @return Master key version associated with this security config.
     */
    [[nodiscard]] unsigned int masterKeyVersion() const noexcept;
    /** Optional dedicated pepper for durable password hashes.
     * @return A reference to the password pepper. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& passwordPepper() const noexcept;
    /** Algorithm for NEW password hashes; stored hashes select their own verifier.
     * @return A non-owning view of the password hash algorithm. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view passwordHashAlgorithm() const noexcept;
    /** Optional dedicated pepper for durable recovery-code digests.
     * @return A reference to the recovery code pepper. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& recoveryCodePepper() const noexcept;
    /** Optional dedicated key for the durable audit chain.
     * @return A reference to the audit chain key. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& auditChainKey() const noexcept;
    /** Optional dedicated key for durable confidential-client secret digests.
     * @return A reference to the OAuth client secret key. Keep its owner alive while using it.
     */
    [[nodiscard]] const foundation::SecretString& oauthClientSecretKey() const noexcept;
    /** True only when every long-lived one-way/envelope secret is master-independent.
     * @return True when dedicated persistent keys are configured.
     */
    [[nodiscard]] bool hasDedicatedPersistentKeys() const noexcept;

private:
    foundation::SecretString m_tokenSigningKey;
    foundation::SecretString m_credentialEncryptionKey;
    unsigned int m_credentialEncryptionKeyVersion{1U};
    unsigned int m_masterKeyVersion{1U};
    foundation::SecretString m_passwordPepper;
    std::string m_passwordHashAlgorithm{"scrypt"};
    foundation::SecretString m_recoveryCodePepper;
    foundation::SecretString m_auditChainKey;
    foundation::SecretString m_oauthClientSecretKey;
};

/** @brief OpenID Provider configuration and asymmetric signing material. */
class OidcConfig final {
public:
    /** Construct the OIDC config in its initial state. */
    OidcConfig();
    /**
     * Construct the OIDC config from the supplied values.
     * @param enabled Enabled.
     * @param issuer Issuer.
     * @param keyId Key ID.
     * @param signingKey Signing key.
     * @param previousSigningKeysDirectory Previous signing keys directory.
     * @param pqcKeyId Pqc key ID.
     * @param pqcSigningKey Pqc signing key.
     * @param pqcClients Pqc clients.
     */
    OidcConfig(bool enabled, std::string issuer, std::string keyId,
               foundation::SecretString signingKey,
               std::string previousSigningKeysDirectory,
               std::string pqcKeyId = {},
               foundation::SecretString pqcSigningKey = {},
               std::vector<std::string> pqcClients = {});
    OidcConfig(const OidcConfig&) = delete;
    OidcConfig& operator=(const OidcConfig&) = delete;
    /** Transfer state from the source object. */
    OidcConfig(OidcConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    OidcConfig& operator=(OidcConfig&&) noexcept = default;
    /** @return True when the feature is enabled. */
    [[nodiscard]] bool enabled() const noexcept;
    /** @return A non-owning view of the issuer. Keep the backing storage valid. */
    [[nodiscard]] std::string_view issuer() const noexcept;
    /** @return A non-owning view of the key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view keyId() const noexcept;
    /** @return A reference to the signing key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& signingKey() const noexcept;
    /**
     * @return A non-owning view of the previous signing keys directory. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view previousSigningKeysDirectory() const noexcept;
    /** @return A non-owning view of the pqc key ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view pqcKeyId() const noexcept;
    /** @return A reference to the pqc signing key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& pqcSigningKey() const noexcept;
    /** @return A reference to the pqc clients. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& pqcClients() const noexcept;
private:
    bool m_enabled{};
    std::string m_issuer;
    std::string m_keyId;
    foundation::SecretString m_signingKey;
    std::string m_previousSigningKeysDirectory;
    std::string m_pqcKeyId;
    foundation::SecretString m_pqcSigningKey;
    std::vector<std::string> m_pqcClients;
};

/** Configuration for the runnable single-upstream reverse-gateway process. */
class GatewayConfig final {
public:
    /**
     * Validate the inputs and construct the gateway config.
     * @param enabled Enabled.
     * @param routePrefix Route prefix.
     * @param upstreamHost Upstream host.
     * @param upstreamPort Upstream port.
     * @param upstreamTls Upstream TLS.
     * @param upstreamCaFile Upstream ca file.
     * @param rateLimitCapacity Rate limit capacity.
     * @param rateLimitRefillPerSecond Rate limit refill per second.
     * @param rateLimitMaximumKeys Rate limit maximum keys.
     * @return @c GatewayConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<GatewayConfig>
    create(bool enabled, std::string routePrefix, std::string upstreamHost,
           std::uint16_t upstreamPort, bool upstreamTls, std::string upstreamCaFile,
           std::size_t rateLimitCapacity = 1'000U,
           std::size_t rateLimitRefillPerSecond = 100U,
           std::size_t rateLimitMaximumKeys = 100'000U);
    /** @return True when the feature is enabled. */
    [[nodiscard]] bool enabled() const noexcept;
    /** @return A non-owning view of the route prefix. Keep the backing storage valid. */
    [[nodiscard]] std::string_view routePrefix() const noexcept;
    /** @return A non-owning view of the upstream host. Keep the backing storage valid. */
    [[nodiscard]] std::string_view upstreamHost() const noexcept;
    /** @return Upstream port associated with this gateway config. */
    [[nodiscard]] std::uint16_t upstreamPort() const noexcept;
    /** @return True when upstream TLS is enabled. */
    [[nodiscard]] bool upstreamTls() const noexcept;
    /** @return A non-owning view of the upstream ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view upstreamCaFile() const noexcept;
    /** @return Rate limit capacity associated with this gateway config. */
    [[nodiscard]] std::size_t rateLimitCapacity() const noexcept;
    /** @return Rate limit refill per second associated with this gateway config. */
    [[nodiscard]] std::size_t rateLimitRefillPerSecond() const noexcept;
    /** @return Rate limit maximum keys associated with this gateway config. */
    [[nodiscard]] std::size_t rateLimitMaximumKeys() const noexcept;
private:
    GatewayConfig(bool enabled, std::string routePrefix, std::string upstreamHost,
                  std::uint16_t upstreamPort, bool upstreamTls,
                  std::string upstreamCaFile, std::size_t rateLimitCapacity,
                  std::size_t rateLimitRefillPerSecond,
                  std::size_t rateLimitMaximumKeys);
    bool m_enabled{};
    std::string m_routePrefix;
    std::string m_upstreamHost;
    std::uint16_t m_upstreamPort{};
    bool m_upstreamTls{};
    std::string m_upstreamCaFile;
    std::size_t m_rateLimitCapacity{1'000U};
    std::size_t m_rateLimitRefillPerSecond{100U};
    std::size_t m_rateLimitMaximumKeys{100'000U};
};

/** Connection settings and resource limits for the persistence backend. */
class DatabaseConfig final {
public:
    /** Construct the database config in its initial state. */
    DatabaseConfig();
    /**
     * Construct the database config from the supplied values.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param poolSize Pool size.
     * @param migrationDirectory Migration directory.
     */
    DatabaseConfig(foundation::SecretString connectionString,
                   std::size_t poolSize, std::filesystem::path migrationDirectory);
    DatabaseConfig(const DatabaseConfig&) = delete;
    DatabaseConfig& operator=(const DatabaseConfig&) = delete;
    /** Transfer state from the source object. */
    DatabaseConfig(DatabaseConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    DatabaseConfig& operator=(DatabaseConfig&&) noexcept = default;
    /** @return True when the feature is enabled. */
    [[nodiscard]] bool enabled() const noexcept;
    /** @return A reference to the connection string. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& connectionString() const noexcept;
    /** @return Pool size associated with this database config. */
    [[nodiscard]] std::size_t poolSize() const noexcept;
    /** @return A reference to the migration directory. Keep its owner alive while using it. */
    [[nodiscard]] const std::filesystem::path& migrationDirectory() const noexcept;
private:
    foundation::SecretString m_connectionString;
    std::size_t m_poolSize{8U};
    std::filesystem::path m_migrationDirectory{"migrations"};
};

/** One explicit protected-route RBAC and assurance policy. */
class RoutePolicyConfig final {
public:
    /**
     * Validate the inputs and construct the route policy config.
     * @param pathPrefix Path prefix matched at a routing boundary.
     * @param methods Methods.
     * @param requiredRoles Required roles.
     * @param roleMatch Role match.
     * @param minimumAssurance Minimum assurance.
     * @param requiredScope Scope required for access to the route.
     * @param requiredAudience Audience required for access to the route.
     * @return @c RoutePolicyConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RoutePolicyConfig>
    create(std::string pathPrefix, std::vector<std::string> methods,
           std::vector<std::string> requiredRoles, std::string roleMatch,
           std::string minimumAssurance, std::string requiredScope = {},
           std::string requiredAudience = {});
    /** @return A non-owning view of the path prefix. Keep the backing storage valid. */
    [[nodiscard]] std::string_view pathPrefix() const noexcept;
    /** @return A reference to the methods. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& methods() const noexcept;
    /** @return A reference to the required roles. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& requiredRoles() const noexcept;
    /** @return A non-owning view of the role match. Keep the backing storage valid. */
    [[nodiscard]] std::string_view roleMatch() const noexcept;
    /** @return A non-owning view of the minimum assurance. Keep the backing storage valid. */
    [[nodiscard]] std::string_view minimumAssurance() const noexcept;
    /** OAuth scope required when the protected route is accessed with a delegated token.
     * @return A non-owning view of the required scope. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view requiredScope() const noexcept;
    /** OAuth audience required when the protected route uses delegated access.
     * @return A non-owning view of the required audience. Keep the backing storage valid.
     */
    [[nodiscard]] std::string_view requiredAudience() const noexcept;
private:
    RoutePolicyConfig(std::string pathPrefix, std::vector<std::string> methods,
                      std::vector<std::string> requiredRoles,
                      std::string roleMatch, std::string minimumAssurance,
                      std::string requiredScope, std::string requiredAudience);
    std::string m_pathPrefix;
    std::vector<std::string> m_methods;
    std::vector<std::string> m_requiredRoles;
    std::string m_roleMatch;
    std::string m_minimumAssurance;
    std::string m_requiredScope;
    std::string m_requiredAudience;
};

/** @brief Consumer account lifecycle and verification-delivery settings. */
class AccountConfig final {
public:
    /** Construct the account config in its initial state. */
    AccountConfig();
    /**
     * Construct the account config from the supplied values.
     * @param enabled Enabled.
     * @param phoneProviderId Phone provider ID.
     * @param deliveryHost Delivery host.
     * @param deliveryPort Delivery port.
     * @param deliveryTls Delivery TLS.
     * @param deliveryPath Delivery path.
     * @param deliveryCaFile Delivery ca file.
     * @param deliveryAuthorization Delivery authorization.
     */
    AccountConfig(bool enabled, std::string phoneProviderId,
                  std::string deliveryHost, std::uint16_t deliveryPort,
                  bool deliveryTls, std::string deliveryPath,
                  std::string deliveryCaFile,
                  foundation::SecretString deliveryAuthorization);
    AccountConfig(const AccountConfig&) = delete;
    AccountConfig& operator=(const AccountConfig&) = delete;
    /** Transfer state from the source object. */
    AccountConfig(AccountConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    AccountConfig& operator=(AccountConfig&&) noexcept = default;

    /** @return True when the feature is enabled. */
    [[nodiscard]] bool enabled() const noexcept;
    /** @return A non-owning view of the phone provider ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view phoneProviderId() const noexcept;
    /** @return A non-owning view of the delivery host. Keep the backing storage valid. */
    [[nodiscard]] std::string_view deliveryHost() const noexcept;
    /** @return Delivery port associated with this account config. */
    [[nodiscard]] std::uint16_t deliveryPort() const noexcept;
    /** @return True when delivery TLS is enabled. */
    [[nodiscard]] bool deliveryTls() const noexcept;
    /** @return A non-owning view of the delivery path. Keep the backing storage valid. */
    [[nodiscard]] std::string_view deliveryPath() const noexcept;
    /** @return A non-owning view of the delivery ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view deliveryCaFile() const noexcept;
    /** @return A reference to the delivery authorization. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& deliveryAuthorization() const noexcept;

private:
    bool m_enabled{};
    std::string m_phoneProviderId{"phone"};
    std::string m_deliveryHost;
    std::uint16_t m_deliveryPort{};
    bool m_deliveryTls{true};
    std::string m_deliveryPath{"/v1/openproof/verification"};
    std::string m_deliveryCaFile;
    foundation::SecretString m_deliveryAuthorization;
};

/** Authentication options resolved from service configuration. */
class AuthConfig final {
public:
    /**
     * Validate the inputs and construct the auth config.
     * @param enabled Enabled.
     * @param providerId Identifier selecting the identity provider.
     * @param organizationId Organization ID.
     * @param protectedRoutePrefix Protected route prefix.
     * @param routePolicies Route policies.
     * @return @c AuthConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthConfig>
    create(bool enabled, std::string providerId, std::string organizationId,
           std::string protectedRoutePrefix,
           std::vector<RoutePolicyConfig> routePolicies);
    /** @return True when the feature is enabled. */
    [[nodiscard]] bool enabled() const noexcept;
    /** @return A non-owning view of the provider ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view providerId() const noexcept;
    /** @return A non-owning view of the organization ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view organizationId() const noexcept;
    /** @return A non-owning view of the protected route prefix. Keep the backing storage valid. */
    [[nodiscard]] std::string_view protectedRoutePrefix() const noexcept;
    /** @return A reference to the route policies. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<RoutePolicyConfig>& routePolicies() const noexcept;
private:
    AuthConfig(bool enabled, std::string providerId, std::string organizationId,
               std::string protectedRoutePrefix,
               std::vector<RoutePolicyConfig> routePolicies);
    bool m_enabled{};
    std::string m_providerId;
    std::string m_organizationId;
    std::string m_protectedRoutePrefix;
    std::vector<RoutePolicyConfig> m_routePolicies;
};

/**
 * @brief The complete, validated platform configuration.
 *
 * Loading is total: the returned value is either fully valid or an error. There
 * is no partially-initialized configuration and no silent default substituted
 * for a malformed value, because a misread security setting is indistinguishable
 * from a deliberately weakened one.
 *
 * The type is move-only because it owns secret material that must not be
 * duplicated implicitly.
 */
class PlatformConfig final {
public:
    PlatformConfig(const PlatformConfig&) = delete;
    PlatformConfig& operator=(const PlatformConfig&) = delete;
    /** Transfer state from the source object. */
    PlatformConfig(PlatformConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    PlatformConfig& operator=(PlatformConfig&&) noexcept = default;
    /** Release the resources held by this platform config. */
    ~PlatformConfig() = default;

    /**
     * @brief Parses configuration from TOML text.
     *
     * Environment variables override file values, so that a deployment can
     * change a setting without rewriting an image:
     *   OPENPROOF_SERVER_BIND_ADDRESS, OPENPROOF_SERVER_PORT, OPENPROOF_LOGGING_LEVEL,
     *   OPENPROOF_LOGGING_CONSOLE.
     * @param tomlText Toml text. Borrows the underlying storage.
     * @param environment Environment.
     * @return @c PlatformConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PlatformConfig>
    loadFromToml(std::string_view tomlText, const Environment& environment);

    /** @brief Reads @p path and parses it as TOML.
     * @param path Path.
     * @param environment Environment.
     * @return @c PlatformConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PlatformConfig>
    loadFromFile(const std::filesystem::path& path, const Environment& environment);

    /** @brief Builds configuration from environment variables and defaults alone.
     * @param environment Environment.
     * @return @c PlatformConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PlatformConfig>
    loadFromEnvironment(const Environment& environment);

    /** @return A reference to the server. Keep its owner alive while using it. */
    [[nodiscard]] const ServerConfig& server() const noexcept;
    /** @return A reference to the logging. Keep its owner alive while using it. */
    [[nodiscard]] const LoggingConfig& logging() const noexcept;
    /** @return A reference to the operations. Keep its owner alive while using it. */
    [[nodiscard]] const OperationsConfig& operations() const noexcept;
    /** @return A reference to the security. Keep its owner alive while using it. */
    [[nodiscard]] const SecurityConfig& security() const noexcept;
    /** @return A reference to the gateway. Keep its owner alive while using it. */
    [[nodiscard]] const GatewayConfig& gateway() const noexcept;
    /** @return A reference to the database. Keep its owner alive while using it. */
    [[nodiscard]] const DatabaseConfig& database() const noexcept;
    /** @return A reference to the auth. Keep its owner alive while using it. */
    [[nodiscard]] const AuthConfig& auth() const noexcept;
    /** @return A reference to the account. Keep its owner alive while using it. */
    [[nodiscard]] const AccountConfig& account() const noexcept;
    /** @return A reference to the OIDC. Keep its owner alive while using it. */
    [[nodiscard]] const OidcConfig& oidc() const noexcept;
    /** Validates the additional fail-closed requirements of `opp server`.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status validateServerDeployment() const;

private:
    PlatformConfig(ServerConfig server, LoggingConfig logging, OperationsConfig operations,
                   SecurityConfig security,
                   GatewayConfig gateway, DatabaseConfig database, AuthConfig auth,
                   AccountConfig account, OidcConfig oidc);

    ServerConfig m_server;
    LoggingConfig m_logging;
    OperationsConfig m_operations;
    SecurityConfig m_security;
    GatewayConfig m_gateway;
    DatabaseConfig m_database;
    AuthConfig m_auth;
    AccountConfig m_account;
    OidcConfig m_oidc;
};

}
