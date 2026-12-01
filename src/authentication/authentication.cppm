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
 * @author      OpenProof contributors
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

export module openproof.authentication;

export import :service;
