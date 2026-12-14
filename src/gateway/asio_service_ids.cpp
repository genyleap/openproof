/*!
 * @file        src/gateway/asio_service_ids.cpp
 * @brief       Asio service identity instantiations.
 *
 * @details
 * Centralizes service IDs in an ordinary translation unit for module
 * interoperability.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

// Ordinary C++ translation unit: these IDs identify the same Asio services
// in all module and non-module consumers. No linker override is required.
#include <boost/asio/execution_context.hpp>
#include <boost/asio/version.hpp>
#if BOOST_ASIO_VERSION >= 103800
#include <boost/asio/detail/call_stack.hpp>
#endif

namespace boost::asio { class config_service; }

namespace boost::asio::detail { class scheduler; class epoll_reactor; }

template boost::asio::detail::service_id<boost::asio::config_service>
    boost::asio::detail::execution_context_service_base<boost::asio::config_service>::id;

template boost::asio::detail::service_id<boost::asio::detail::scheduler>
    boost::asio::detail::execution_context_service_base<boost::asio::detail::scheduler>::id;

template boost::asio::detail::service_id<boost::asio::detail::epoll_reactor>
    boost::asio::detail::execution_context_service_base<boost::asio::detail::epoll_reactor>::id;

// Asio 1.38 (Boost 1.90) stores the launch stack in another TSS
// specialization. GCC 16 can emit strong definitions in module consumers.
// Keep one definition in the same ordinary Debug object as the service IDs.
#if BOOST_ASIO_VERSION >= 103800
namespace boost::asio::detail { class awaitable_launch_context; }

template boost::asio::detail::tss_ptr<
    boost::asio::detail::call_stack<boost::asio::detail::awaitable_launch_context>::context>
    boost::asio::detail::call_stack<boost::asio::detail::awaitable_launch_context>::top_;
#endif
