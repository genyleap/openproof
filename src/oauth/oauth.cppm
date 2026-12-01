/*!
 * @file        src/oauth/oauth.cppm
 * @brief       OAuth authorization-code + PKCE protocol core.
 *
 * @details
 * Exports authorization, device, PAR, JAR and token exchange service contracts.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Kambiz Asadzadeh.
 * @license     See LICENSE in repository root (MIT).
 */

export module openproof.oauth;

export import :model;
export import :repository;
export import :service;
export import :device;
export import :par;
export import :jar;
export import :dpop;
