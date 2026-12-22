/*!
 * @file        src/storage/postgres/async_io.cppm
 * @brief       Private native PostgreSQL asynchronous implementation surface.
 *
 * @details
 * Owns transport leases and SQL adapters without exposing a database vendor
 * or Boost.Asio through protocol/domain module interfaces.
 *
 * @author      Kambiz Asadzadeh
 * @since       22 Dec 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

export module openproof.storage.postgres.async_detail;

export import :connection;
export import :pool;
export import :session;
export import :auth_transaction;
export import :recovery_code;
