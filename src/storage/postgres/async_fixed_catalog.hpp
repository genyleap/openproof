/*!
 * @file        src/storage/postgres/async_fixed_catalog.hpp
 * @brief       Fixed PostgreSQL operation catalog.
 *
 * @details
 * Defines the closed set of SQL operations available to fixed-mode
 * connections.
 *
 * @author      Kambiz Asadzadeh
 * @since       29 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include "async_connection.hpp"
#include <stdexcept>
#include <string>
#include <string_view>

namespace openproof::storage::postgres::async_detail {
// Only these fully parameterized operations may run on a persistent
// fixed-mode connection. No arbitrary SQL or session-changing commands.

/** Session fields for this asynchronous detail. */
inline constexpr std::string_view sessionFields =
    "id, identity_id, provider, assurance, factors, phishing_resistant, state, "
    "encode(token_digest, 'hex'), authenticated_at_ms, issued_at_ms, "
    "last_seen_at_ms, absolute_expires_at_ms, idle_timeout_ms, revoked_at_ms, "
    "user_agent, remote_address";

/**
 * Session use SQL.
 * @param table Table selected for this operation. Borrows the underlying storage.
 * @return SQL statement for the requested session operation.
 */
inline std::string sessionUseSql(std::string_view table)
{
    return
        "UPDATE " + std::string{table} + " SET "
        "state=CASE WHEN $2::bigint>=absolute_expires_at_ms OR "
        "$2::bigint>=last_seen_at_ms+idle_timeout_ms THEN 2 ELSE state END, "
        "last_seen_at_ms=CASE WHEN $2::bigint<absolute_expires_at_ms AND "
        "$2::bigint<last_seen_at_ms+idle_timeout_ms THEN "
        "GREATEST(last_seen_at_ms,$2::bigint) ELSE last_seen_at_ms END "
        "WHERE token_digest=decode($1,'hex') AND state=0 RETURNING "
        + std::string{sessionFields};
}

/**
 * @param selectedProfile Selected profile.
 * @return SQL statement selected for this access operation.
 */
inline std::string accessSql(bool selectedProfile)
{
    constexpr std::string_view eligibleToken=
        "WITH eligible_token AS MATERIALIZED ("
        "SELECT f.id,f.identity_id,f.provider,f.assurance,f.factors,f.phishing_resistant,"
        "f.authenticated_at_ms,t.expires_at_ms,c.id AS client_id,"
        "f.sender_constraint_kind,f.sender_constraint_value,t.issued_at_ms "
        "FROM openproof.oauth_access_tokens t "
        "JOIN openproof.oauth_token_families f ON f.id=t.family_id "
        "JOIN openproof.oauth_clients c ON c.id=f.client_id "
        "JOIN openproof.applications a ON a.id=c.application_id "
        "WHERE t.token_digest=decode($1,'hex') AND t.state=0 "
        "AND t.revoked_at_ms IS NULL AND t.issued_at_ms<=$2 AND t.expires_at_ms>$2 "
        "AND f.revoked_at_ms IS NULL AND f.authenticated_at_ms<=$2 "
        "AND c.status=0 AND a.status=0 AND a.organization_id=$3) ";
    constexpr std::string_view grantProjection=
        "SELECT f.identity_id,f.provider,f.assurance,f.factors,f.phishing_resistant,"
        "f.authenticated_at_ms,f.expires_at_ms,f.client_id,"
        "f.sender_constraint_kind,f.sender_constraint_value,"
        // ASCII US separates grants; replace embedded US with RS so
        // corrupt values remain invalid, never become separate grants.
        // Both controls are forbidden by the existing grant validator.
        // NULL aggregate means no grants, not an empty grant.
        "(SELECT string_agg(replace(b.scope,chr(31),chr(30)),chr(31)) FROM "
        "(SELECT s.scope FROM openproof.oauth_token_family_scopes s WHERE s.family_id=f.id LIMIT 257) b),"
        "(SELECT string_agg(replace(b.audience,chr(31),chr(30)),chr(31)) FROM "
        "(SELECT u.audience FROM openproof.oauth_token_family_audiences u WHERE u.family_id=f.id LIMIT 257) b),"
        "f.issued_at_ms";
    constexpr std::string_view profileProjection=
        ",p.identity_id,p.display_name,p.preferred_username,p.email,p.email_verified,"
        "p.phone_number,p.phone_number_verified,p.locale,p.picture_url,"
        "p.avatar_source,p.created_at_ms,p.updated_at_ms";
    constexpr std::string_view grantJoins=
        " FROM eligible_token f "
        "JOIN openproof.identities i ON i.id=f.identity_id "
        "JOIN openproof.organizations o ON o.id=i.organization_id ";
    // Project at most one profile for the unique eligible token.
    // Require the same live grants independently of compact decoding.
    // Both constraint columns must be null: bound or malformed sender
    // state must never prefetch profile data before proof validation.
    constexpr std::string_view profileJoin=
        "LEFT JOIN openproof.identity_profiles p ON p.identity_id=i.id "
        "AND f.sender_constraint_kind IS NULL AND f.sender_constraint_value IS NULL "
        "AND EXISTS (SELECT 1 FROM openproof.oauth_token_family_scopes os "
        "WHERE os.family_id=f.id AND os.scope='openid') "
        "AND EXISTS (SELECT 1 FROM openproof.oauth_token_family_scopes ps "
        "WHERE ps.family_id=f.id AND ps.scope IN ('profile','email')) ";
    constexpr std::string_view grantFilters=
        "WHERE i.status=0 AND o.state=0 AND i.organization_id=$3";
    std::string statement;
    statement.reserve(eligibleToken.size()+grantProjection.size()+grantJoins.size()+grantFilters.size()
        +(selectedProfile?profileProjection.size()+profileJoin.size():0U));
    statement.append(eligibleToken);
    statement.append(grantProjection);
    if (selectedProfile) statement.append(profileProjection);
    statement.append(grantJoins);
    if (selectedProfile) statement.append(profileJoin);
    statement.append(grantFilters);
    return statement;
}

/** Descriptor of a fixed SQL operation used by the connection adapter. */
struct FixedSpec final {
    /** Name for this fixed spec. */
    const char* name;
    /** SQL for this fixed spec. */
    std::string sql;
    /** Params for this fixed spec. */
    std::size_t params;
};

/**
 * @param operation Operation.
 * @return A reference to the fixed spec. Keep its owner alive while using it.
 */
inline const FixedSpec& fixedSpec(FixedOperation operation)
{
    static const FixedSpec access{"opp_access_v1",accessSql(false),3U};
    static const FixedSpec userInfo{"opp_userinfo_v1",accessSql(true),3U};
    static const FixedSpec membership{"opp_membership_v1",
        "SELECT m.identity_id,m.organization_id,m.invited_at_ms,r.role "
            "FROM openproof.memberships m "
            "JOIN openproof.identities i ON i.id=m.identity_id "
            "AND i.organization_id=m.organization_id "
            "JOIN openproof.organizations o ON o.id=m.organization_id "
            "LEFT JOIN openproof.membership_roles r ON r.organization_id=m.organization_id "
            "AND r.identity_id=m.identity_id "
            "WHERE m.identity_id=$1 AND m.organization_id=$2 "
            "AND m.state=1 AND i.status=0 AND o.state=0 "
            "ORDER BY r.role COLLATE \"C\" NULLS FIRST LIMIT 257",2U};
    static const FixedSpec client{"opp_client_v1",
        "SELECT encode(c.secret_digest,'hex') FROM openproof.oauth_clients c "
            "JOIN openproof.applications a ON a.id=c.application_id "
            "JOIN openproof.organizations o ON o.id=a.organization_id "
            "WHERE c.id=$1 AND a.organization_id=$2 AND o.state=0 "
            "AND c.status=0 AND a.status=0 AND c.kind IN (0,3) LIMIT 2",2U};
    static const FixedSpec sessionUse{"opp_session_use_v1",sessionUseSql("openproof.sessions"),2U};
    static const FixedSpec readiness{"opp_readiness_v1","SELECT 1",0U};
    switch (operation) {
    case FixedOperation::Access: return access;
    case FixedOperation::UserInfo: return userInfo;
    case FixedOperation::Client: return client;
    case FixedOperation::Membership: return membership;
    case FixedOperation::SessionUse: return sessionUse;
    case FixedOperation::Readiness: return readiness;
    default: throw std::invalid_argument{"Unknown fixed PostgreSQL operation"};
    }
}
} // namespace openproof::storage::postgres::async_detail
