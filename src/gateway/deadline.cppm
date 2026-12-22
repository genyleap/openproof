/*!
 * @file        src/gateway/deadline.cppm
 * @brief       Overflow-safe monotonic deadlines.
 *
 * @details
 * Converts positive timeout durations to saturated steady-clock deadlines.
 *
 * @author      Kambiz Asadzadeh
 * @since       17 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <chrono>

export module openproof.gateway.deadline;

export namespace openproof::gateway::deadline {

/** @brief Converts a positive timeout to a saturated steady-clock deadline. */
[[nodiscard]] std::chrono::steady_clock::time_point
saturatingSteadyDeadline(std::chrono::milliseconds timeout);

} // namespace openproof::gateway::deadline
