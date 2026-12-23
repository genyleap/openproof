# Private native libpq module: keep database-specific and Boost.Asio ABI
# types separate from OpenProof's public protocol/domain module graph.
openproof_add_module(openproof_postgres_async_io
    MODULES
        async_io.cppm
        async_connection.cppm
        async_pool.cppm
        async_session.cppm
        async_auth_transaction.cppm
        async_recovery_code.cppm
    PRIVATE_MODULES async_fixed_catalog.cppm
    SOURCES
        async_connection.cpp
        async_pool.cpp
        async_session.cpp
        async_auth_transaction.cpp
        async_recovery_code.cpp
        async_fixed_catalog.cpp
        ${PROJECT_SOURCE_DIR}/src/gateway/asio_thread_context.cpp
    LINK_PUBLIC Boost::headers OpenProof::libpq
)
target_include_directories(openproof_postgres_async_io PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_postgres_async_io PRIVATE
    BOOST_HAS_LONG_LONG=1)
# GCC 16.2 incorrectly diagnoses Boost.Asio's aligned awaitable allocation
# when the new replacement coroutine is inlined into the surrounding SQL
# adapter. Preserve -Werror (including mismatched-new-delete) instead of
# suppressing any diagnostic. No application or protocol module is affected.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # The native async connection coroutine also allocates a GCC16 frame
    # through Boost.Asio aligned_new. Inlining causes GCC 16.2 to diagnose
    # Boost's matching aligned allocator/deallocator as mismatched. Keep
    # -Werror intact; only these affected implementation TUs skip inlining.
    set_source_files_properties(
        async_connection.cpp async_session.cpp async_recovery_code.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
    # Qualification of the actual libpq transport TU only. Keep all warnings
    # and the default workaround for every other unit and build configuration.
    option(OPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING
        "Qualify narrower PostgreSQL transport inlining flags" OFF)
    if(OPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING)
        if(NOT CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo"
           OR CMAKE_CXX_COMPILER_VERSION VERSION_LESS "16"
           OR CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "17")
            message(FATAL_ERROR "PostgreSQL inlining qualification requires GCC 16 RelWithDebInfo")
        endif()
        set_source_files_properties(async_connection.cpp PROPERTIES COMPILE_OPTIONS
            "-fno-inline-small-functions;-fno-inline-functions-called-once;-fno-early-inlining")
    endif()
endif()

# Shared checksum-validated migration package, independent of libpq.
openproof_add_module(openproof_migration_package
    MODULES migration_package.cppm
    SOURCES migration_package.cpp
    LINK_PUBLIC openproof_foundation openproof_security)

# The blocking PostgreSQL implementation has been retired. Every storage
# target, including integration test dependencies, uses native libpq.

openproof_add_module(openproof_postgres_async_startup
    MODULES coroutine_startup.cppm
    SOURCES coroutine_startup.cpp
    LINK_PUBLIC openproof_migration_package openproof_postgres_async_io openproof_foundation
        openproof_security openproof_identity_core Boost::headers
)
target_compile_definitions(openproof_postgres_async_startup PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_startup.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Keep native Asio types in ordinary C++ translation units rather than
# attaching their Boost headers (and thread-local template definitions) to
# the exported storage module. GCC 16 otherwise produces duplicate symbols
# when a test/executable uses both imports and Boost.Asio includes.
add_library(openproof_postgres_async_repository STATIC
    session_domain.cpp
    coroutine_session_repository.cpp
    coroutine_session_authenticator.cpp
    coroutine_session_service.cpp
    coroutine_gateway_session_authority.cpp
    coroutine_delegated_access_row.cpp)
target_sources(openproof_postgres_async_repository PUBLIC
    FILE_SET CXX_MODULES FILES coroutine_session_service.cppm
        coroutine_session_authority.cppm coroutine_delegated_access_row.cppm)
target_compile_features(openproof_postgres_async_repository PUBLIC cxx_std_26)
target_include_directories(openproof_postgres_async_repository PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(openproof_postgres_async_repository PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(openproof_postgres_async_repository PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_repository
    PUBLIC openproof_postgres_async_io
        openproof_session openproof_foundation openproof_security
        openproof_identity_core openproof_identity_provider Boost::headers
    PRIVATE openproof_compile_options)

# GCC 16.2 misidentifies Boost.Asio's own aligned coroutine-frame
# allocator as mismatched new/delete when inlining the session service and
# repository replacement awaitable frames. Preserve -Werror and diagnostic
# coverage; disable inlining only for these transitional storage units.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(
        coroutine_session_repository.cpp coroutine_session_service.cpp
        coroutine_gateway_session_authority.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Native RecoveryCodeRepository bridge. The exported credential SPI does
# not import a database vendor; PostgreSQL is only one implementation.
openproof_add_module(openproof_postgres_async_recovery_repository
    MODULES coroutine_recovery_code_repository.cppm
    SOURCES coroutine_recovery_code_repository.cpp
    LINK_PUBLIC openproof_credentials openproof_credentials_async openproof_postgres_async_io
        openproof_identity_provider
        openproof_foundation openproof_identity_core Boost::headers
)
target_include_directories(openproof_postgres_async_recovery_repository PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${PROJECT_SOURCE_DIR}/src/credentials")
target_compile_definitions(openproof_postgres_async_recovery_repository PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_recovery_code_repository.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Authentication/session HTTP routes are a separate, opt-in coroutine
# transport facade; production's synchronous auth handler is not rewired.
add_library(openproof_postgres_async_http STATIC coroutine_session_http.cpp)
target_sources(openproof_postgres_async_http PUBLIC
    FILE_SET CXX_MODULES FILES coroutine_session_http.cppm)
target_compile_features(openproof_postgres_async_http PUBLIC cxx_std_26)
target_include_directories(openproof_postgres_async_http PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(openproof_postgres_async_http PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(openproof_postgres_async_http PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_http
    PUBLIC openproof_postgres_async_repository
        openproof_gateway openproof_foundation Boost::headers
    PRIVATE openproof_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC 16 misattributes aligned allocations in Boost.Asio awaitable frames.
    # Do not remove -Werror or the allocation diagnostic.
    set_source_files_properties(coroutine_session_http.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Explicit storage-specific binding to the provider-neutral account native
# session HTTP facade. No PostgreSQL symbols appear in the Account package.
add_library(openproof_postgres_async_account_bridge STATIC
    coroutine_account_session_bridge.cpp)
target_sources(openproof_postgres_async_account_bridge PUBLIC
    FILE_SET CXX_MODULES FILES coroutine_account_session_bridge.cppm)
target_compile_features(openproof_postgres_async_account_bridge PUBLIC cxx_std_26)
target_include_directories(openproof_postgres_async_account_bridge PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(openproof_postgres_async_account_bridge PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(openproof_postgres_async_account_bridge PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_account_bridge
    PUBLIC openproof_postgres_async_repository openproof_account_async_http
        openproof_gateway_http openproof_gateway openproof_session
        openproof_foundation Boost::headers
    PRIVATE openproof_compile_options)
# Explicit opt-in network listener bridge. Production does not link this
# target until the authenticated request chain is fully coroutine-driven.
add_library(openproof_postgres_async_listener STATIC coroutine_session_listener.cpp)
target_sources(openproof_postgres_async_listener PUBLIC
    FILE_SET CXX_MODULES FILES coroutine_session_listener.cppm)
target_compile_features(openproof_postgres_async_listener PUBLIC cxx_std_26)
target_include_directories(openproof_postgres_async_listener PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(openproof_postgres_async_listener PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(openproof_postgres_async_listener PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_listener
    PUBLIC openproof_postgres_async_http openproof_gateway_http
        openproof_gateway openproof_foundation Boost::headers
    PRIVATE openproof_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_session_listener.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Provider-neutral opt-in authentication transaction store backed by the
# native socket-driven libpq pool. The synchronous transaction interface is
# implemented only as fail-closed compatibility (never blocks the reactor).
openproof_add_module(openproof_postgres_async_auth_repository
    MODULES coroutine_auth_transaction_store.cppm
    SOURCES coroutine_auth_transaction_store.cpp
    LINK_PUBLIC openproof_postgres_async_io openproof_identity_provider
    openproof_foundation openproof_security Boost::headers
)
target_include_directories(openproof_postgres_async_auth_repository PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_postgres_async_auth_repository PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_auth_transaction_store.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()


# Canonical identity/profile finalization over the already bounded native
# libpq pool. This is an opt-in adapter for pre-linked identities; production
# HTTP composition is unchanged until integration acceptance passes.
openproof_add_module(openproof_postgres_async_canonical
    MODULES coroutine_authorization_audit.cppm coroutine_admin_store.cppm
        coroutine_canonical_finalizer.cppm
    SOURCES coroutine_canonical_finalizer.cpp
    coroutine_authorization_audit.cpp
    coroutine_admin_store.cpp
    LINK_PUBLIC openproof_postgres_async_io openproof_authentication openproof_credentials
    openproof_postgres_async_repository
    openproof_identity_core openproof_identity_provider
    openproof_identity_profile openproof_organization openproof_policy openproof_session
    openproof_administration openproof_audit openproof_security openproof_credentials_async
    openproof_oauth openproof_client openproof_application openproof_resource openproof_provider_passkey
    openproof_enterprise_scim openproof_evidence openproof_evidence_verifiers openproof_foundation Boost::headers
)
target_include_directories(openproof_postgres_async_canonical PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${PROJECT_SOURCE_DIR}/src/credentials")
target_compile_definitions(openproof_postgres_async_canonical PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_canonical_finalizer.cpp coroutine_authorization_audit.cpp coroutine_admin_store.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

openproof_add_module(openproof_postgres_async_consent
    MODULES coroutine_consent_store.cppm
    SOURCES coroutine_consent_store.cpp
    LINK_PUBLIC openproof_postgres_async_io openproof_consent openproof_client
    openproof_identity_core openproof_foundation Boost::headers
)
target_include_directories(openproof_postgres_async_consent PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_postgres_async_consent PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_consent_store.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Native account verification persistence has no synchronous repository dependency.
openproof_add_module(openproof_postgres_async_verification
    MODULES coroutine_verification_challenge_store.cppm
    SOURCES coroutine_verification_challenge_store.cpp
    LINK_PUBLIC openproof_postgres_async_io openproof_account openproof_identity_core openproof_identity_provider
    openproof_credentials openproof_security openproof_foundation Boost::headers
)
target_include_directories(openproof_postgres_async_verification PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_postgres_async_verification PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_verification_challenge_store.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Native credential reads and generation-checked second-factor consumption.
openproof_add_module(openproof_postgres_async_local_credentials
    MODULES coroutine_local_credential_store.cppm coroutine_local_proof_verifier.cppm
    SOURCES coroutine_local_credential_store.cpp coroutine_local_proof_verifier.cpp
    LINK_PUBLIC openproof_postgres_async_io openproof_identity_core openproof_identity_provider
        openproof_provider_local
        openproof_credentials openproof_security openproof_credentials_async openproof_provider_local_async
        openproof_foundation Boost::headers
)
target_include_directories(openproof_postgres_async_local_credentials PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_postgres_async_local_credentials PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_local_credential_store.cpp coroutine_local_proof_verifier.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
