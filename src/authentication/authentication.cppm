/*!
 * @file        src/authentication/authentication.cppm
 * @brief       Primary interface of the trusted authentication orchestration layer.
 *
 * @details
 * Concrete providers implement openproof.identity.provider. Application and
 * transport code use this module instead of invoking providers directly. This
 * is the boundary that turns the provider SPI's documented obligations into
 * centrally enforced invariants.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Kambiz Asadzadeh.
 * @license     See LICENSE in repository root (MIT).
 */

export module openproof.authentication;

export import :service;
