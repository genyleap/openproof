/*!
 * @file        src/audit/audit.cppm
 * @brief       Security audit event model and service.
 *
 * @details
 * Represents audit records and their integrity and persistence boundaries.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.audit;

import openproof.foundation;
import openproof.identity.core;
import openproof.security;

export namespace openproof::audit {

/** Distinguishes audit event ID values from other strongly typed identifiers. */
struct AuditEventIdTag {};

/** Strongly typed identifier for audit event records. */
using AuditEventId = foundation::StrongId<AuditEventIdTag>;

/** Ordered event fields used when serializing an audit entry. */
using AuditFields = std::map<std::string, std::string, std::less<>>;

/** Structured event submitted for inclusion in the audit log. */
class AuditEvent final {
public:
    /**
     * Validate the inputs and construct the audit event.
     * @param id Identifier of the audit event.
     * @param occurredAt Occurred at.
     * @param correlation Identifier linking events for the same request.
     * @param organization Organization defining the tenant scope.
     * @param identity Canonical identity to which the operation applies.
     * @param category Category.
     * @param action Action requested on the resource.
     * @param outcome Completion category reported by the caller.
     * @param fields Fields accompanying this event.
     * @return @c AuditEvent on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuditEvent>
    create(AuditEventId id, foundation::Instant occurredAt,
           foundation::CorrelationId correlation,
           std::optional<identity::core::OrganizationId> organization,
           std::optional<identity::core::IdentityId> identity,
           std::string category, std::string action, std::string outcome,
           AuditFields fields = {});
    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const AuditEventId& id() const noexcept;
    /** @return Occurred at associated with this audit event. */
    [[nodiscard]] foundation::Instant occurredAt() const noexcept;
    /** @return A reference to the correlation. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::CorrelationId& correlation() const noexcept;
    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::core::OrganizationId>& organization() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<identity::core::IdentityId>& identity() const noexcept;
    /** @return A non-owning view of the category. Keep the backing storage valid. */
    [[nodiscard]] std::string_view category() const noexcept;
    /** @return A non-owning view of the action. Keep the backing storage valid. */
    [[nodiscard]] std::string_view action() const noexcept;
    /** @return A non-owning view of the outcome. Keep the backing storage valid. */
    [[nodiscard]] std::string_view outcome() const noexcept;
    /** @return A reference to the fields. Keep its owner alive while using it. */
    [[nodiscard]] const AuditFields& fields() const noexcept;
private:
    AuditEvent(AuditEventId id, foundation::Instant occurredAt,
               foundation::CorrelationId correlation,
               std::optional<identity::core::OrganizationId> organization,
               std::optional<identity::core::IdentityId> identity,
               std::string category, std::string action, std::string outcome,
               AuditFields fields);
    AuditEventId m_id;
    foundation::Instant m_occurredAt{};
    foundation::CorrelationId m_correlation;
    std::optional<identity::core::OrganizationId> m_organization;
    std::optional<identity::core::IdentityId> m_identity;
    std::string m_category;
    std::string m_action;
    std::string m_outcome;
    AuditFields m_fields;
};

/** Key material used to authenticate the audit trail. */
class AuditKey final {
public:
    /**
     * Validate the inputs and construct the audit key.
     * @param key Key selected by the caller for this operation.
     * @return @c AuditKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuditKey>
    create(foundation::SecretString key);
    AuditKey(const AuditKey&) = delete;
    AuditKey& operator=(const AuditKey&) = delete;
    /** Transfer state from the source object. */
    AuditKey(AuditKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    AuditKey& operator=(AuditKey&&) noexcept = default;
    /** Release the resources held by this audit key. */
    ~AuditKey() = default;
    /** @return A reference to the secret. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& secret() const noexcept;
private:
    explicit AuditKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/** Persisted audit entry with the data required to check chain continuity. */
class AuditRecord final {
public:
    /**
     * Construct the audit record from the supplied values.
     * @param sequence Sequence.
     * @param event Event.
     * @param previousHash Optional previous hash.
     * @param hash Hash.
     */
    AuditRecord(std::uint64_t sequence, AuditEvent event,
                std::optional<security::Sha256Digest> previousHash,
                security::Sha256Digest hash);
    /** @return Sequence associated with this audit record. */
    [[nodiscard]] std::uint64_t sequence() const noexcept;
    /** @return A reference to the event. Keep its owner alive while using it. */
    [[nodiscard]] const AuditEvent& event() const noexcept;
    /** @return A reference to the previous hash. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<security::Sha256Digest>& previousHash() const noexcept;
    /** @return A reference to the hash. Keep its owner alive while using it. */
    [[nodiscard]] const security::Sha256Digest& hash() const noexcept;
private:
    std::uint64_t m_sequence{};
    AuditEvent m_event;
    std::optional<security::Sha256Digest> m_previousHash;
    security::Sha256Digest m_hash{};
};

/** Computes the canonical HMAC for a repository-assigned audit position.
 * @param event Event.
 * @param sequence Sequence.
 * @param previousHash Previous hash.
 * @param key Key selected by the caller for this operation.
 * @return @c Sha256Digest on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<security::Sha256Digest>
computeAuditRecordHash(
    const AuditEvent& event, std::uint64_t sequence,
    const std::optional<security::Sha256Digest>& previousHash,
    const AuditKey& key);

/** Persistence boundary for audit records. */
class AuditRepository {
public:
    AuditRepository(const AuditRepository&) = delete;
    AuditRepository& operator=(const AuditRepository&) = delete;
    /** Release the resources held by this audit repository. */
    virtual ~AuditRepository() = default;
    /** Sequence allocation, previous-hash read and append must be one atomic operation.
     * @param event Event.
     * @param key Key selected by the caller for this operation.
     * @return @c AuditRecord on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<AuditRecord>
    append(AuditEvent event, const AuditKey& key) = 0;
    /** @return A list of @c AuditRecord values on success, or an error describing the failure. */
    [[nodiscard]] virtual foundation::Result<std::vector<AuditRecord>> records() const = 0;
    /**
     * Verify audit data.
     * @param key Key selected by the caller for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status verify(const AuditKey& key) const = 0;
protected:
    /** Construct the audit repository in its initial state. */
    AuditRepository() = default;
};

/** Keeps audit records in memory for the lifetime of this instance. */
class InMemoryAuditRepository final : public AuditRepository {
public:
    [[nodiscard]] foundation::Result<AuditRecord>
    append(AuditEvent event, const AuditKey& key) override;
    /** @return A list of @c AuditRecord values on success, or an error describing the failure. */
    [[nodiscard]] foundation::Result<std::vector<AuditRecord>> records() const override;
    /**
     * Verify in memory audit data.
     * @param key Key selected by the caller for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status verify(const AuditKey& key) const override;
private:
    mutable std::mutex m_mutex;
    std::vector<AuditRecord> m_records;
};

/** Severity assigned to an operational event. */
enum class SecuritySeverity { Informational, Warning, Critical };

/**
 * Security severity name.
 * @param severity Severity.
 * @return A non-owning view of the security severity name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view securitySeverityName(SecuritySeverity severity) noexcept;

/** Operational event with a severity used for incident routing. */
class SecurityEvent final {
public:
    /**
     * Validate the inputs and construct the security event.
     * @param id Identifier of the security event.
     * @param occurredAt Occurred at.
     * @param correlation Identifier linking events for the same request.
     * @param severity Severity.
     * @param type Type.
     * @param fields Fields accompanying this event.
     * @return @c SecurityEvent on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<SecurityEvent>
    create(AuditEventId id, foundation::Instant occurredAt,
           foundation::CorrelationId correlation, SecuritySeverity severity,
           std::string type, AuditFields fields = {});
    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const AuditEventId& id() const noexcept;
    /** @return Occurred at associated with this security event. */
    [[nodiscard]] foundation::Instant occurredAt() const noexcept;
    /** @return A reference to the correlation. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::CorrelationId& correlation() const noexcept;
    /** @return Severity associated with this security event. */
    [[nodiscard]] SecuritySeverity severity() const noexcept;
    /** @return A non-owning view of the type. Keep the backing storage valid. */
    [[nodiscard]] std::string_view type() const noexcept;
    /** @return A reference to the fields. Keep its owner alive while using it. */
    [[nodiscard]] const AuditFields& fields() const noexcept;
private:
    SecurityEvent(AuditEventId id, foundation::Instant occurredAt,
                  foundation::CorrelationId correlation,
                  SecuritySeverity severity, std::string type, AuditFields fields);
    AuditEventId m_id;
    foundation::Instant m_occurredAt{};
    foundation::CorrelationId m_correlation;
    SecuritySeverity m_severity{SecuritySeverity::Informational};
    std::string m_type;
    AuditFields m_fields;
};

/** Destination for operational events emitted by the runtime. */
class SecurityEventSink {
public:
    SecurityEventSink(const SecurityEventSink&) = delete;
    SecurityEventSink& operator=(const SecurityEventSink&) = delete;
    /** Release the resources held by this security event sink. */
    virtual ~SecurityEventSink() = default;
    /**
     * @param event Event.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status publish(SecurityEvent event) = 0;
protected:
    /** Construct the security event sink in its initial state. */
    SecurityEventSink() = default;
};

/** Collects operational events for inspection during the lifetime of the process. */
class InMemorySecurityEventSink final : public SecurityEventSink {
public:
    /**
     * @param event Event.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status publish(SecurityEvent event) override;
    /** @return Events associated with this in memory security event sink. */
    [[nodiscard]] std::vector<SecurityEvent> events() const;
private:
    mutable std::mutex m_mutex;
    std::vector<SecurityEvent> m_events;
};

}
