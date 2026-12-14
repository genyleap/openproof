/*!
 * @file        src/gateway/asio_service_ids_extern.hpp
 * @brief       Asio service identity declarations.
 *
 * @details
 * Shares service identity instantiations across module and ordinary
 * translation units.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// GCC 16.2 may emit strong duplicate Asio service IDs at Debug optimization
// levels when module consumers instantiate the same execution_context service.
// Declare the three affected variables before any networking header can use
// them. The definitions live in a standalone, non-module translation unit.
// Release and other toolchains retain their original header-only linkage.
#if defined(OPENPROOF_ASIO_SINGLE_SERVICE_IDS)
#include <boost/asio/execution_context.hpp>
#include <boost/asio/version.hpp>
#if BOOST_ASIO_VERSION >= 103800
#include <boost/asio/detail/call_stack.hpp>
#endif

namespace boost::asio { class config_service; }

namespace boost::asio::detail { class scheduler; class epoll_reactor; }

extern template boost::asio::detail::service_id<boost::asio::config_service>
    boost::asio::detail::execution_context_service_base<boost::asio::config_service>::id;

extern template boost::asio::detail::service_id<boost::asio::detail::scheduler>
    boost::asio::detail::execution_context_service_base<boost::asio::detail::scheduler>::id;

extern template boost::asio::detail::service_id<boost::asio::detail::epoll_reactor>
    boost::asio::detail::execution_context_service_base<boost::asio::detail::epoll_reactor>::id;

// Asio 1.38 (Boost 1.90) stores the launch stack in another TSS
// specialization. GCC 16 can emit strong definitions in module consumers.
// Keep one definition in the same ordinary Debug object as the service IDs.
#if BOOST_ASIO_VERSION >= 103800
namespace boost::asio::detail { class awaitable_launch_context; }

extern template boost::asio::detail::tss_ptr<
    boost::asio::detail::call_stack<boost::asio::detail::awaitable_launch_context>::context>
    boost::asio::detail::call_stack<boost::asio::detail::awaitable_launch_context>::top_;
#endif
#endif
