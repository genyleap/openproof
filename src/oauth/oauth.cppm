/*!
 * @file        src/oauth/oauth.cppm
 * @brief       OAuth authorization-code + PKCE protocol core.
 *
 * @details
 * Exports authorization, device, PAR, JAR and token exchange service contracts.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

export module openproof.oauth;

export import :model;
export import :repository;
export import :service;
export import :device;
export import :par;
export import :jar;
export import :dpop;
