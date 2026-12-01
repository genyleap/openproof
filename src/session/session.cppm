/*!
 * @file        src/session/session.cppm
 * @brief       Primary interface of the revocable session layer.
 *
 * @details
 * Exports revocable first-party session models and services.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Kambiz Asadzadeh.
 * @license     See LICENSE in repository root (MIT).
 */

export module openproof.session;

export import :model;
export import :repository;
export import :service;
export import :coroutine;
