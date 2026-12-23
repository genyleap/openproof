# One test executable covers the public module interfaces. Tests import the
# same module surface used by downstream consumers rather than implementation units.
add_executable(openproof_tests
    foundation/error_test.cpp
    foundation/result_test.cpp
    foundation/json_test.cpp
    foundation/encoding_test.cpp
    foundation/secret_test.cpp
    foundation/id_test.cpp
    foundation/time_test.cpp
    security/security_test.cpp
    observability/log_test.cpp
    audit/audit_test.cpp
    telemetry/telemetry_test.cpp
    hardening/hardening_test.cpp
    operations/health_test.cpp
    config/config_test.cpp
    config/runtime_capacity_test.cpp
    identity/repository_test.cpp
    identity/provider_test.cpp
    identity/core_test.cpp
    policy/decision_test.cpp
    identity/transaction_test.cpp
    authentication/service_test.cpp
    authentication/http_test.cpp
    account/account_test.cpp
    administration/administration_test.cpp
    session/session_test.cpp
    credentials/credentials_test.cpp
    providers/local_test.cpp
    providers/oidc_test.cpp
    providers/enterprise_test.cpp
    providers/github_test.cpp
    providers/x_test.cpp
    providers/passkey_test.cpp
    providers/web3_test.cpp
    gateway/gateway_test.cpp
    # The Beast wire suite has its own executable below. Compiling it into
    # the umbrella binary duplicates GCC16/Boost.Asio TSS definitions when
    # linked with independent OAuth provider objects.
    storage/postgres_integration_test.cpp
    identity/merge_test.cpp
    organization/organization_test.cpp
    platform/identity_platform_test.cpp
    enterprise/scim_test.cpp
    evidence/verification_test.cpp
)

target_compile_features(openproof_tests PRIVATE cxx_std_26)

# Homebrew dependencies contribute `/opt/homebrew/include` for OpenSSL/libpq.
# That broad directory may also contain an unrelated system GoogleTest version;
# if it precedes the pinned FetchContent headers, test objects compile against a
# different ABI than libgtest.a. Put the pinned headers first explicitly.
target_include_directories(openproof_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${googletest_SOURCE_DIR}/googletest")

# Same Boost.Config Darwin/GCC correction as the HTTP adapter target.
# The Beast wire tests are compiled exclusively by openproof_gateway_http_tests.
target_compile_definitions(openproof_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_compile_definitions(openproof_tests PRIVATE
    OPENPROOF_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

set_target_properties(openproof_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF
)

# CI uses a private GCC 16 runtime that is newer than Ubuntu 24.04's system
# libstdc++. Link the test runner's C++ runtime statically so CTest does not
# depend on the runner's older dynamic libstdc++ after compilation succeeds.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()

target_link_libraries(openproof_tests
    PRIVATE
        openproof_foundation
        openproof_administration
        openproof_security
        openproof_observability
        openproof_audit
        openproof_telemetry
        openproof_config
        openproof_identity_provider
        openproof_authentication
        openproof_authentication_http
        openproof_authentication_web3_presentation
        openproof_oauth_protected_header_validation
        openproof_account
        openproof_session
        openproof_credentials
        openproof_provider_local
        openproof_provider_oidc
        openproof_provider_oidc_validation
        openproof_provider_oidc_profile
        openproof_provider_enterprise
        openproof_provider_enterprise_presentation
        openproof_provider_github
        openproof_provider_github_validation
        openproof_provider_x
        openproof_provider_passkey
        openproof_provider_web3
        openproof_gateway
        openproof_gateway_http
        Boost::headers
        openproof_postgres_async_startup
        openproof_postgres_async_repository
        openproof_postgres_async_auth_repository
        openproof_postgres_async_recovery_repository
        openproof_postgres_async_local_credentials
        openproof_postgres_async_canonical
        openproof_operations_http
        openproof_credentials
        OpenProof::libpq
        openproof_identity_core
        openproof_identity_profile
        openproof_policy
        openproof_organization
        openproof_application
        openproof_client
        openproof_oauth
        openproof_token
        openproof_oidc
        openproof_evidence
        openproof_evidence_verifiers
        openproof_enterprise_scim
        openproof_trust
        openproof_sdk_cpp
        OpenSSL::Crypto
        GTest::gtest
        GTest::gtest_main
        openproof_test_compile_options
)

include(GoogleTest)

# TST-006: a run that discovers zero tests is a failed run, not a passing one.
# PRE_TEST discovery runs `--gtest_list_tests` when the suite is invoked rather
# than at build time. Listing takes ~0.1s here, but the default 5s budget is
# shared with process startup and has been observed to expire on a machine busy
# with a parallel build, turning a green suite into a spurious CTest error. The
# generous timeout costs nothing on a healthy run.
gtest_discover_tests(openproof_tests
    DISCOVERY_MODE PRE_TEST
    DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "unit"
)

# Lightweight validation target for the HTTP concurrency/overload boundary.
# Does not require compiling the PostgreSQL, OAuth or provider integration suite.
add_executable(openproof_gateway_http_tests gateway/http_integration_test.cpp)
target_compile_features(openproof_gateway_http_tests PRIVATE cxx_std_26)
target_include_directories(openproof_gateway_http_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${googletest_SOURCE_DIR}/googletest")
target_compile_definitions(openproof_gateway_http_tests PRIVATE BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_gateway_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON
    CXX_EXTENSIONS OFF)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND
   CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 16)
    set_source_files_properties(gateway/http_integration_test.cpp PROPERTIES
        COMPILE_OPTIONS "-Wno-error=array-bounds")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_gateway_http_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
target_link_libraries(openproof_gateway_http_tests PRIVATE
    openproof_gateway_http
    OpenSSL::SSL
    OpenSSL::Crypto
    openproof_gateway
    openproof_foundation
    openproof_session
    openproof_policy
    openproof_security
    Boost::headers
    GTest::gtest_main
    openproof_test_compile_options)
gtest_discover_tests(openproof_gateway_http_tests
    TEST_PREFIX "FocusedGateway."
    DISCOVERY_MODE PRE_TEST
    DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "gateway")


# Focused native OIDC/JWKS HTTP dispatch test. It runs the production
# coroutine adapter directly: no PostgreSQL or live server configuration.
add_executable(openproof_native_oidc_discovery_tests
    oauth_native_oidc_discovery_test.cpp)
target_compile_features(openproof_native_oidc_discovery_tests PRIVATE cxx_std_26)
target_include_directories(openproof_native_oidc_discovery_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${googletest_SOURCE_DIR}/googletest")
target_compile_definitions(openproof_native_oidc_discovery_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_native_oidc_discovery_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_native_oidc_discovery_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
target_link_libraries(openproof_native_oidc_discovery_tests PRIVATE
    openproof_oauth_http openproof_gateway_http openproof_gateway
    openproof_foundation Boost::headers GTest::gtest_main
    openproof_test_compile_options)
gtest_discover_tests(openproof_native_oidc_discovery_tests
    TEST_PREFIX "FocusedNativeOidc."
    DISCOVERY_MODE PRE_TEST
    DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "oauth;oidc;coroutines")

# Browser consent management exercises the real native adapter with
# controlled session and storage callbacks, independent of the SQL fixture.
add_executable(openproof_native_oauth_consent_tests oauth_native_consent_test.cpp)
target_compile_features(openproof_native_oauth_consent_tests PRIVATE cxx_std_26)
target_include_directories(openproof_native_oauth_consent_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${googletest_SOURCE_DIR}/googletest")
target_compile_definitions(openproof_native_oauth_consent_tests PRIVATE BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_native_oauth_consent_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_native_oauth_consent_tests PRIVATE
    openproof_oauth_http openproof_oauth_protected_header_validation openproof_gateway_http openproof_gateway openproof_consent
    openproof_session openproof_client openproof_identity_core openproof_identity_provider
    openproof_security openproof_foundation Boost::headers GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(oauth_native_consent_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_native_oauth_consent_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_native_oauth_consent_tests
    TEST_PREFIX "FocusedNativeConsent."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "oauth;async;security" TIMEOUT 20)

# Native public provider catalog uses no SQL/OAuth SPI during request handling.
add_executable(openproof_native_provider_catalog_tests
    auth_native_provider_catalog_test.cpp)
target_compile_features(openproof_native_provider_catalog_tests PRIVATE cxx_std_26)
target_include_directories(openproof_native_provider_catalog_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${googletest_SOURCE_DIR}/googletest")
target_compile_definitions(openproof_native_provider_catalog_tests PRIVATE BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_native_provider_catalog_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_native_provider_catalog_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
target_link_libraries(openproof_native_provider_catalog_tests PRIVATE
    openproof_authentication_async_catalog_http
    openproof_gateway_http openproof_gateway openproof_foundation
    Boost::headers GTest::gtest_main openproof_test_compile_options)
gtest_discover_tests(openproof_native_provider_catalog_tests
    TEST_PREFIX "FocusedNativeCatalog."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;coroutines;gateway")

# Startup and offline rotation boundaries reject invalid inputs before SQL.
add_executable(openproof_postgres_startup_boundary_tests storage/postgres_startup_boundary_test.cpp)
target_compile_features(openproof_postgres_startup_boundary_tests PRIVATE cxx_std_26)
target_compile_definitions(openproof_postgres_startup_boundary_tests PRIVATE BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_postgres_startup_boundary_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_postgres_startup_boundary_tests PRIVATE
    openproof_postgres_async_startup openproof_foundation openproof_security
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_startup_boundary_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_startup_boundary_tests
    TEST_PREFIX "NativePostgresStartup."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;startup;security")

# Direct C++ module boundary test for the native PostgreSQL session adapter.
# This intentionally links the real domain module, not a duplicate model.
add_executable(openproof_postgres_domain_tests
    storage/postgres_async_domain_test.cpp
    storage/postgres_coroutine_repository_integration_test.cpp
    storage/postgres_coroutine_http_test.cpp
    # PostgreSQL storage links Evidence's Boost.JSON-using verifier objects.
    # Reuse the project's Boost.JSON implementation unit without bringing
    # unrelated HTTP service libraries into this isolated test binary.
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_postgres_domain_tests PRIVATE cxx_std_26)
target_compile_definitions(openproof_postgres_domain_tests PRIVATE
    BOOST_HAS_LONG_LONG=1
    OPENPROOF_SOURCE_DIR=\"${PROJECT_SOURCE_DIR}\")
set_target_properties(openproof_postgres_domain_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_postgres_domain_tests PRIVATE
    openproof_postgres_async_http openproof_postgres_async_repository
    openproof_postgres_async_startup openproof_session openproof_foundation
    Boost::headers OpenProof::libpq GTest::gtest_main openproof_test_compile_options)
# GCC 16's inlined Boost.Asio aligned coroutine-frame allocator produces a
# false-positive mismatched-new-delete diagnostic inside large TEST bodies.
# Keep it visible but do not fail compilation of these two test sources.
# The PostgreSQL adapter and all production coroutine code retain -Werror.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(
        storage/postgres_async_domain_test.cpp
        storage/postgres_coroutine_repository_integration_test.cpp
        storage/postgres_coroutine_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-Wno-error=mismatched-new-delete")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_domain_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_domain_tests
    TEST_PREFIX "NativePostgresDomain."
    DISCOVERY_MODE PRE_TEST
    DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;domain")

# A link-time isolation check: the same domain and failure-isolation tests
# must build and execute with no dependency on the blocking storage archive.
add_executable(openproof_postgres_native_only_tests
    storage/postgres_async_domain_test.cpp)
target_compile_features(openproof_postgres_native_only_tests PRIVATE cxx_std_26)
target_compile_definitions(openproof_postgres_native_only_tests PRIVATE BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_postgres_native_only_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_postgres_native_only_tests PRIVATE
    openproof_postgres_async_repository openproof_session openproof_foundation
    openproof_security Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_native_only_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
add_test(NAME NativePostgresOnly.LinkAndDomain
    COMMAND openproof_postgres_native_only_tests --gtest_filter=PostgresCoroutineDomainTest.*)
set_tests_properties(NativePostgresOnly.LinkAndDomain PROPERTIES
    LABELS "postgres;async;domain" TIMEOUT 30)

# OIDC's native discovery and ID-Token verification path must reject
# malformed callbacks before any remote issuer, JWKS or UserInfo exchange.
add_executable(openproof_oidc_coroutine_tests
    providers/oidc_coroutine_test.cpp
    providers/oidc_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_oidc_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_oidc_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_oidc_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_oidc_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_oidc_coroutine_tests PRIVATE
    openproof_provider_oidc openproof_provider_oidc_validation openproof_provider_oidc_profile openproof_identity_provider
    openproof_foundation openproof_security Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_oidc_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_oidc_coroutine_tests
    TEST_PREFIX "NativeOIDC."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;oidc")

# X OAuth 1.0a coroutine tests run without network access or credentials.
add_executable(openproof_x_coroutine_tests
    providers/x_coroutine_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_x_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_x_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_x_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_x_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_x_coroutine_tests PRIVATE
    openproof_provider_x openproof_identity_provider
    openproof_foundation openproof_security Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_x_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_x_coroutine_tests
    TEST_PREFIX "NativeX."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;oauth1")

# GitHub provider's coroutine completion must reject malformed or unbound
# OAuth callbacks before issuing any external HTTPS request. Keep its module
# test separate from the legacy umbrella binary and use no external network.
add_executable(openproof_github_coroutine_tests
    providers/github_coroutine_test.cpp
    providers/github_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_github_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_github_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_github_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_github_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_github_coroutine_tests PRIVATE
    openproof_provider_github openproof_provider_github_validation openproof_identity_provider
    openproof_foundation openproof_security Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_github_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_github_coroutine_tests
    TEST_PREFIX "NativeGitHub."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;oauth")

# Strict, completely offline LDAPS native coroutine regression. The fixture
# generates an ephemeral TLS identity and serves bounded LDAPv3 frames on
# 127.0.0.1; no LDAP production server or external DNS is contacted.
add_executable(openproof_provider_async_ldaps_tests
    providers/async_ldaps_test.cpp)
target_compile_features(openproof_provider_async_ldaps_tests PRIVATE cxx_std_26)
set_target_properties(openproof_provider_async_ldaps_tests PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_provider_async_ldaps_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/providers/enterprise"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_provider_async_ldaps_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_provider_async_ldaps_tests PRIVATE
    openproof_provider_async_ldaps GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(providers/async_ldaps_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_provider_async_ldaps_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_provider_async_ldaps_tests
    TEST_PREFIX "EnterpriseLdaps."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;ldap;security")

# Small crypto security regression that links the exact production RNG
# object. Unlike the umbrella test executable it does not rebuild OAuth,
# gateway, session or database modules for each CSPRNG safety change.
add_executable(openproof_security_rng_tests
    security/random_secret_lifetime_test.cpp)
target_compile_features(openproof_security_rng_tests PRIVATE cxx_std_26)
target_include_directories(openproof_security_rng_tests PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
set_target_properties(openproof_security_rng_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_security_rng_tests PRIVATE
    openproof_security openproof_foundation
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_security_rng_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_security_rng_tests
    TEST_PREFIX "SecurityRng."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "security;crypto;native")

# Legacy LDAP sync SPI is retired; only coroutine LDAPS may perform
# authentication. Run a small source-compatible enterprise test without
# linking the massive account/OAuth umbrella executable.
add_executable(openproof_ldap_native_only_tests
    providers/ldap_native_only_test.cpp
    providers/enterprise_test.cpp)
target_compile_features(openproof_ldap_native_only_tests PRIVATE cxx_std_26)
target_compile_definitions(openproof_ldap_native_only_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_include_directories(openproof_ldap_native_only_tests PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
set_target_properties(openproof_ldap_native_only_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_ldap_native_only_tests PRIVATE
    openproof_provider_enterprise openproof_provider_enterprise_presentation openproof_identity_provider
    openproof_foundation openproof_security Boost::headers OpenSSL::Crypto
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_ldap_native_only_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_ldap_native_only_tests
    TEST_PREFIX "EnterpriseNativeOnly."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "enterprise;ldap;security;native")

# Standalone provider outbound HTTPS coroutine test. Does not load legacy
# provider modules or launch real external OAuth calls.
add_executable(openproof_provider_async_https_tests
    providers/async_https_test.cpp)
target_compile_features(openproof_provider_async_https_tests PRIVATE cxx_std_26)
set_target_properties(openproof_provider_async_https_tests PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_provider_async_https_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/providers/http"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_provider_async_https_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_provider_async_https_tests PRIVATE
    openproof_provider_async_https GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_provider_async_https_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_provider_async_https_tests
    TEST_PREFIX "ProviderHttps."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;network")

# Native libpq coroutine adapter, isolated from existing synchronous repositories
# until transaction ownership and async repository APIs are fully migrated.
add_executable(openproof_postgres_async_tests
    storage/postgres_async_test.cpp
    storage/postgres_async_pool_test.cpp
    storage/postgres_async_session_test.cpp)
target_compile_features(openproof_postgres_async_tests PRIVATE cxx_std_26)
target_include_directories(openproof_postgres_async_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/storage/postgres"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_tests PRIVATE
    openproof_postgres_async_io GTest::gtest_main
    openproof_test_compile_options)
# GCC 16 -O2 can mistake Boost.Asio's custom aligned coroutine-frame
# allocator for a mismatched new/delete when it inlines long test coroutines.
# Demote only this warning in the affected TEST translation units; all
# production sources and other diagnostics retain -Werror, and it stays visible.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(
        storage/postgres_async_session_test.cpp
        storage/postgres_async_test.cpp
        storage/postgres_integration_test.cpp
        PROPERTIES COMPILE_OPTIONS "-Wno-error=mismatched-new-delete")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_tests
    TEST_PREFIX "NativePostgres."
    DISCOVERY_MODE PRE_TEST
    DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async")

# Loopback-only native libpq DNS/conninfo tests. Exercises the real Asio
# resolver and libpq URI/keyword transport without any database credentials
# from the environment, migrations, or production services.
add_executable(openproof_postgres_async_dns_tests
    storage/postgres_async_dns_test.cpp)
target_compile_features(openproof_postgres_async_dns_tests PRIVATE cxx_std_26)
target_include_directories(openproof_postgres_async_dns_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/storage/postgres"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_dns_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_dns_tests PRIVATE
    openproof_postgres_async_io GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC16 at -O0 emits duplicate Boost.Asio execution CPO symbols after
    # importing named modules, while -O2/-g is costly in coroutine fixtures.
    # Match the isolated account HTTP module test workaround; warnings-as-
    # errors and all production compilation options remain unchanged.
    set_source_files_properties(storage/postgres_async_dns_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_dns_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_dns_tests
    TEST_PREFIX "NativePgDns."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;dns;loopback" TIMEOUT 12)

# Lightweight, isolated loopback concurrency benchmark for the native libpq
# coroutine transport. The control and concurrent cases use identical
# non-responding TCP servers, no database or production credentials. Keep
# only this test source at modest optimization: production libpq remains
# Release/-Werror. GCC16 named-module imports require -O1 to coalesce Asio CPOs.
add_executable(openproof_postgres_async_benchmark_tests
    storage/postgres_native_benchmark_test.cpp)
target_compile_features(openproof_postgres_async_benchmark_tests PRIVATE cxx_std_26)
target_include_directories(openproof_postgres_async_benchmark_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/storage/postgres"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_benchmark_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_benchmark_tests PRIVATE
    openproof_postgres_async_io GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_native_benchmark_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_benchmark_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_benchmark_tests
    TEST_PREFIX "NativePgBench."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;benchmark;loopback" TIMEOUT 20)

# Isolated source-level account session coroutine HTTP regression.
# No production listener is rewired by constructing this target.
# The native account-session adapter uses the Boost.JSON compiled API.
# This isolated executable does not link the legacy account HTTP library,
# which already owns another Boost.JSON implementation. Provide exactly one
# implementation translation unit here, as in the isolated Gateway suites.
add_executable(openproof_account_coroutine_http_tests
    account/session_coroutine_http_test.cpp
    ${PROJECT_SOURCE_DIR}/src/account/http/boost_json.cpp)
target_compile_features(openproof_account_coroutine_http_tests PRIVATE cxx_std_26)
target_include_directories(openproof_account_coroutine_http_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/account/http"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_account_coroutine_http_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_account_coroutine_http_tests PRIVATE
    openproof_account_async_http GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC 16.2 at -O0 emits the same anonymous-namespace Boost.Asio
    # execution CPO objects (prefer/query/require) several times in this
    # module-importing test translation unit and the assembler rejects the
    # duplicate symbols. Keep -Werror and -fno-inline; use modest optimization
    # so the frontend coalesces those CPOs while keeping memory use bounded.
    set_source_files_properties(account/session_coroutine_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_account_coroutine_http_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_account_coroutine_http_tests
    TEST_PREFIX "NativeAccountSession."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "account;async;http;isolation" TIMEOUT 20)
# Explicit opt-in socket-level verification for the coroutine session listener
# bridge. Unlike the lightweight handler suite, this exercises real Beast
# HTTP/1.1 framing and the CoroutineHttpHandler dynamic-dispatch boundary.
add_executable(openproof_postgres_network_tests
    storage/postgres_coroutine_network_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_postgres_network_tests PRIVATE cxx_std_26)
target_compile_definitions(openproof_postgres_network_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
set_target_properties(openproof_postgres_network_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_postgres_network_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_link_libraries(openproof_postgres_network_tests PRIVATE
    openproof_postgres_async_account_bridge
    openproof_postgres_async_listener
    openproof_postgres_async_http openproof_postgres_async_repository
    openproof_gateway_http openproof_gateway
    openproof_session openproof_foundation openproof_security
    Boost::headers OpenProof::libpq GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_coroutine_network_test.cpp
        PROPERTIES COMPILE_OPTIONS
        "-Wno-error=mismatched-new-delete;-Wno-error=array-bounds")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_network_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_network_tests
    TEST_PREFIX "NativePostgresNetwork."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;network")

# Focused Enterprise LDAP HTTP security regression. It verifies that
# a missing native transaction/canonical/session stack cannot mint a challenge
# or redeem a proof, and direct coroutine calls never reach sync handlers.
# This remains a GCC HTTP named-module compile target until its prerequisites
# are built; source-contract checks do NOT replace this C++ executable.
add_executable(openproof_enterprise_coroutine_http_tests
    authentication/enterprise_coroutine_http_test.cpp)
target_compile_features(openproof_enterprise_coroutine_http_tests PRIVATE cxx_std_26)
target_include_directories(openproof_enterprise_coroutine_http_tests PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
set_target_properties(openproof_enterprise_coroutine_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_compile_definitions(openproof_enterprise_coroutine_http_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_enterprise_coroutine_http_tests PRIVATE
    openproof_authentication_http openproof_authentication
    openproof_identity_provider openproof_identity_core
    openproof_session openproof_gateway_http openproof_gateway
    openproof_foundation openproof_security
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    # GCC 16.2's -O0 module/Boost.Asio combination emits duplicate
    # anonymous-namespace execution CPOs (prefer/require/query) and fails
    # at assembly time. The account-session coroutine test uses the same
    # targeted -O1 workaround. Preserve -Werror and -fno-inline.
    set_source_files_properties(authentication/enterprise_coroutine_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_enterprise_coroutine_http_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_enterprise_coroutine_http_tests
    TEST_PREFIX "NativeEnterpriseLdapHttp."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "enterprise;ldap;http;async;security")

# Isolated coroutine authentication-coordinator tests. Exercise the same
# provider-neutral SPI and trusted transaction/identity gates as production,
# without pulling in the complete legacy HTTP/OAuth umbrella suite.
add_executable(openproof_authentication_coroutine_tests
    authentication/coroutine_service_test.cpp)
target_compile_features(openproof_authentication_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_authentication_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_authentication_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_authentication_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_authentication_coroutine_tests PRIVATE
    openproof_authentication openproof_authentication_async_federated_start_http
    openproof_gateway_http openproof_gateway openproof_identity_provider
    openproof_identity_core openproof_identity_profile
    openproof_foundation openproof_security
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_authentication_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_authentication_coroutine_tests
    TEST_PREFIX "TrustedAsyncAuth."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;async;security")

# Same GCC16 Asio coroutine-frame allocation diagnostic in this single test TU.
# Keep the test suite's -Werror diagnostics in force.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(authentication/coroutine_service_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()

# Native SIWE/contract-wallet verification tests: all negative cases are
# local-only and cannot contact an external JSON-RPC endpoint.
add_executable(openproof_web3_coroutine_tests
    providers/web3_coroutine_test.cpp
    providers/farcaster_coroutine_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_web3_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_web3_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_web3_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_web3_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_web3_coroutine_tests PRIVATE
    openproof_provider_web3 openproof_identity_provider
    openproof_foundation openproof_security Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_web3_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_web3_coroutine_tests
    TEST_PREFIX "NativeWeb3."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "provider;async;web3")

# Isolated libpq coroutine authentication transaction tests; use TEMP tables
# on a dedicated test connection and never mutate canonical production tables.
add_executable(openproof_postgres_async_auth_transaction_tests
    storage/postgres_async_auth_transaction_test.cpp)
target_compile_features(openproof_postgres_async_auth_transaction_tests PRIVATE cxx_std_26)
target_include_directories(openproof_postgres_async_auth_transaction_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/storage/postgres"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_auth_transaction_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_auth_transaction_tests PRIVATE
    openproof_postgres_async_io GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_async_auth_transaction_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_auth_transaction_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_auth_transaction_tests
    TEST_PREFIX "NativePgAuthTransaction."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;security")

# Storage-independent recovery-code coroutine service. Tests issue and
# consume real CSPRNG/HMAC digests through an in-memory fake async repository,
# checking fail-closed output without requiring production PostgreSQL.
add_executable(openproof_coroutine_recovery_code_service_tests
    credentials/coroutine_recovery_code_service_test.cpp
    credentials/bounded_password_executor_test.cpp
    providers/coroutine_local_provider_test.cpp
    ${PROJECT_SOURCE_DIR}/src/gateway/asio_thread_context.cpp)
target_compile_features(openproof_coroutine_recovery_code_service_tests PRIVATE cxx_std_26)
target_include_directories(openproof_coroutine_recovery_code_service_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/credentials"
    "${googletest_SOURCE_DIR}/googletest/include")
set_target_properties(openproof_coroutine_recovery_code_service_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_compile_definitions(openproof_coroutine_recovery_code_service_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_coroutine_recovery_code_service_tests PRIVATE
    openproof_credentials_async openproof_credentials openproof_security
    openproof_provider_local_async
    openproof_identity_core openproof_foundation Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(credentials/coroutine_recovery_code_service_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_coroutine_recovery_code_service_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_coroutine_recovery_code_service_tests
    TEST_PREFIX "NativeRecoveryService."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "credentials;async;security")

if(TARGET openproof_authentication_async_recovery_http)
# Native recovery-code HTTP boundary and TOTP eligibility recheck. A fake
# asynchronous session/eligibility pair and a real CSPRNG/HMAC recovery-code
# service exercise 401/403/412, credential withholding and rollback paths.
add_executable(openproof_coroutine_recovery_code_http_tests
    authentication/coroutine_recovery_code_http_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_coroutine_recovery_code_http_tests PRIVATE cxx_std_26)
target_include_directories(openproof_coroutine_recovery_code_http_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/authentication/http"
    "${PROJECT_SOURCE_DIR}/src/credentials"
    "${googletest_SOURCE_DIR}/googletest/include")
set_target_properties(openproof_coroutine_recovery_code_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_compile_definitions(openproof_coroutine_recovery_code_http_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_coroutine_recovery_code_http_tests PRIVATE
    openproof_authentication_async_recovery_http
    openproof_credentials_async openproof_gateway_http openproof_gateway
    openproof_session openproof_foundation openproof_identity_core
    openproof_identity_provider openproof_security Boost::headers
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(authentication/coroutine_recovery_code_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_coroutine_recovery_code_http_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_coroutine_recovery_code_http_tests
    TEST_PREFIX "NativeRecoveryHttp."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;async;security")
endif()

# Native bounded recovery-code replacement / one-time redemption. PG TEMP
# tables ensure no production identity's codes are read or overwritten.
add_executable(openproof_postgres_async_recovery_code_tests
    storage/postgres_async_recovery_code_test.cpp)
target_compile_features(openproof_postgres_async_recovery_code_tests PRIVATE cxx_std_26)
target_include_directories(openproof_postgres_async_recovery_code_tests PRIVATE
    "${PROJECT_SOURCE_DIR}/src/storage/postgres"
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_recovery_code_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_recovery_code_tests PRIVATE
    openproof_postgres_async_io GTest::gtest_main
    openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_async_recovery_code_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_recovery_code_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_recovery_code_tests
    TEST_PREFIX "NativePgRecovery."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;security")

# Offline security gate: the native transaction repository cannot silently
# invoke the legacy synchronous SPI even when its database is unreachable.
add_executable(openproof_postgres_async_auth_store_tests
    storage/postgres_async_auth_store_test.cpp)
target_compile_features(openproof_postgres_async_auth_store_tests PRIVATE cxx_std_26)
set_target_properties(openproof_postgres_async_auth_store_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_postgres_async_auth_store_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_postgres_async_auth_store_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_auth_store_tests PRIVATE
    openproof_postgres_async_auth_repository openproof_postgres_async_io
    openproof_identity_provider openproof_security openproof_foundation
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_async_auth_store_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_auth_store_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_auth_store_tests
    TEST_PREFIX "NativePgAuthStore."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;security")

# Native Web3 HTTP dispatch regression, independent of legacy test umbrella.
# Explicitly confirms no synchronous HTTP fallback is called from reactor.
add_executable(openproof_web3_coroutine_http_tests
    authentication/web3_coroutine_http_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_web3_coroutine_http_tests PRIVATE cxx_std_26)
set_target_properties(openproof_web3_coroutine_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_web3_coroutine_http_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_web3_coroutine_http_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_web3_coroutine_http_tests PRIVATE
    openproof_authentication_http openproof_authentication
    openproof_gateway_http openproof_gateway openproof_session
    openproof_identity_provider openproof_identity_core
    openproof_foundation openproof_security
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(authentication/web3_coroutine_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_web3_coroutine_http_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_web3_coroutine_http_tests
    TEST_PREFIX "Web3HttpAsync."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;async;http;web3")


# Isolated canonical async persistence tests. Any SQL fixture must opt in with
# an exact disposable DB URL and acknowledgement; never touch the live server.
# The session and legacy audit fixtures pull evidence/passkey objects from
# static storage archives. Supply the same Boost.JSON implementation used
# by the other isolated test binaries, exactly once in this executable.
add_executable(openproof_postgres_async_canonical_tests
    storage/postgres_async_canonical_test.cpp
    ${PROJECT_SOURCE_DIR}/src/authentication/http/boost_json.cpp)
target_compile_features(openproof_postgres_async_canonical_tests PRIVATE cxx_std_26)
set_target_properties(openproof_postgres_async_canonical_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_postgres_async_canonical_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include"
    "${PROJECT_SOURCE_DIR}/src/storage/postgres")
target_compile_definitions(openproof_postgres_async_canonical_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_postgres_async_canonical_tests PRIVATE
    openproof_postgres_async_canonical openproof_postgres_async_io
    openproof_postgres_async_auth_repository
    openproof_postgres_async_consent openproof_consent
    openproof_postgres_async_repository openproof_policy openproof_session
    openproof_postgres_async_verification openproof_account
    openproof_postgres_async_local_credentials openproof_postgres_async_recovery_repository
    openproof_authentication openproof_identity_core
    openproof_identity_provider openproof_identity_profile openproof_token openproof_client
    openproof_security openproof_foundation Boost::headers OpenProof::libpq
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(storage/postgres_async_canonical_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_postgres_async_canonical_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_postgres_async_canonical_tests
    TEST_PREFIX "NativePgCanonical."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "postgres;async;security")

# Native proof and evidence route authority tests with synthetic callbacks.
add_executable(openproof_passkey_evidence_boundary_tests authentication/passkey_evidence_boundary_test.cpp)
target_compile_features(openproof_passkey_evidence_boundary_tests PRIVATE cxx_std_26)
set_target_properties(openproof_passkey_evidence_boundary_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_compile_definitions(openproof_passkey_evidence_boundary_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_passkey_evidence_boundary_tests PRIVATE
    openproof_authentication_async_passkey_http openproof_evidence_async_http
    openproof_foundation openproof_gateway openproof_gateway_http
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU"
   AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL "16"
   AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "17")
    # GCC 16 falsely diagnoses Boost.Asio's paired awaitable frame allocator
    # when the malformed-assertion coroutine is inlined into its test body.
    # Retain optimized builds and -Werror; constrain only this test source.
    set_source_files_properties(authentication/passkey_evidence_boundary_test.cpp
        PROPERTIES COMPILE_OPTIONS "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fno-inline>")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_passkey_evidence_boundary_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_passkey_evidence_boundary_tests
    TEST_PREFIX "NativePasskeyEvidence."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;evidence;async;http;security")

# Focused native management and SCIM authority routing; no database fixture.
add_executable(openproof_management_scim_boundary_tests authentication/management_scim_boundary_test.cpp)
target_compile_features(openproof_management_scim_boundary_tests PRIVATE cxx_std_26)
set_target_properties(openproof_management_scim_boundary_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_compile_definitions(openproof_management_scim_boundary_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_management_scim_boundary_tests PRIVATE
    openproof_application_async_http openproof_enterprise_scim_async_http
    openproof_foundation openproof_gateway openproof_gateway_http
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_management_scim_boundary_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_management_scim_boundary_tests
    TEST_PREFIX "NativeManagementScim."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "admin;scim;async;http;security")

add_executable(openproof_admin_coroutine_http_tests
    authentication/coroutine_admin_read_http_test.cpp)
target_compile_features(openproof_admin_coroutine_http_tests PRIVATE cxx_std_26)
set_target_properties(openproof_admin_coroutine_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_admin_coroutine_http_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include" "${PROJECT_SOURCE_DIR}/src/authentication/http")
target_compile_definitions(openproof_admin_coroutine_http_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_admin_coroutine_http_tests PRIVATE
    openproof_administration_async_http openproof_authentication_http openproof_security GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(authentication/coroutine_admin_read_http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_admin_coroutine_http_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_admin_coroutine_http_tests
    TEST_PREFIX "NativeAdminRead." DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "admin;async;http;security" TIMEOUT 20)

# Keep separate translation units in isolated executables: GCC named modules
# can emit duplicate Boost.Asio service identifiers when linked together.
add_executable(openproof_admin_lifecycle_http_tests
    administration/http_test.cpp)
target_compile_features(openproof_admin_lifecycle_http_tests PRIVATE cxx_std_26)
set_target_properties(openproof_admin_lifecycle_http_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_admin_lifecycle_http_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include" "${PROJECT_SOURCE_DIR}/src/authentication/http")
target_compile_definitions(openproof_admin_lifecycle_http_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_admin_lifecycle_http_tests PRIVATE
    openproof_administration_async_http openproof_authentication_http openproof_security GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(administration/http_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline;-O1;-g0")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_admin_lifecycle_http_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_admin_lifecycle_http_tests
    TEST_PREFIX "NativeAdminLifecycle." DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "admin;async;http;security" TIMEOUT 20)

add_executable(openproof_native_health_tests operations/coroutine_health_test.cpp)
target_compile_features(openproof_native_health_tests PRIVATE cxx_std_26)
set_target_properties(openproof_native_health_tests PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_native_health_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_native_health_tests PRIVATE BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_native_health_tests PRIVATE
    openproof_operations_async_http GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_native_health_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_native_health_tests TEST_PREFIX "NativeHealth."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120 PROPERTIES LABELS "health;async;http" TIMEOUT 20)

# Isolated native delivery regression: keep the Gateway Asio definitions
# separate from the umbrella provider executable.
add_executable(openproof_account_delivery_coroutine_tests
    account/delivery_coroutine_test.cpp)
target_compile_features(openproof_account_delivery_coroutine_tests PRIVATE cxx_std_26)
set_target_properties(openproof_account_delivery_coroutine_tests PROPERTIES
    CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_include_directories(openproof_account_delivery_coroutine_tests BEFORE PRIVATE
    "${googletest_SOURCE_DIR}/googletest/include")
target_compile_definitions(openproof_account_delivery_coroutine_tests PRIVATE
    BOOST_HAS_LONG_LONG=1)
target_link_libraries(openproof_account_delivery_coroutine_tests PRIVATE
    openproof_account_delivery openproof_account openproof_gateway_http
    openproof_gateway openproof_provider_local openproof_identity_core
    openproof_identity_profile openproof_identity_provider
    openproof_session openproof_credentials openproof_foundation
    Boost::headers GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(account/delivery_coroutine_test.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_account_delivery_coroutine_tests PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_account_delivery_coroutine_tests
    TEST_PREFIX "NativeDelivery."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "account;async;gateway")


# Exercise the same named transport deadline module in the normal CTest gate.
add_executable(openproof_gateway_deadline_tests gateway/steady_deadline_test.cpp)
target_compile_features(openproof_gateway_deadline_tests PRIVATE cxx_std_26)
set_target_properties(openproof_gateway_deadline_tests PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_gateway_deadline_tests PRIVATE
    openproof_gateway_deadline openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_gateway_deadline_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
add_test(NAME GatewaySteadyDeadline.SaturatesAndPreservesBudget COMMAND openproof_gateway_deadline_tests)

# Security validation functions are owned by their named modules and can be
# exercised independently of the heavyweight production provider transports.
add_executable(openproof_presentation_validation_tests authentication/presentation_validation_test.cpp)
target_compile_features(openproof_presentation_validation_tests PRIVATE cxx_std_26)
set_target_properties(openproof_presentation_validation_tests PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_presentation_validation_tests PRIVATE
    openproof_provider_enterprise_presentation openproof_authentication_web3_presentation
    GTest::gtest_main openproof_test_compile_options)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_presentation_validation_tests PRIVATE -static-libstdc++ -static-libgcc)
endif()
gtest_discover_tests(openproof_presentation_validation_tests
    TEST_PREFIX "FocusedPresentation."
    DISCOVERY_MODE PRE_TEST DISCOVERY_TIMEOUT 120
    PROPERTIES LABELS "authentication;enterprise;security;presentation")
