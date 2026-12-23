openproof_add_module(openproof_account_http
    MODULES
        http.cppm
    SOURCES
        http.cpp
        boost_json.cpp
    LINK_PUBLIC
        openproof_account
        openproof_authentication
        openproof_foundation
        openproof_gateway
        openproof_identity_core
        openproof_identity_profile
        openproof_identity_provider
        openproof_session
    LINK_PRIVATE
        Boost::headers
)

# Boost.Config on Darwin/GNU strict mode can suppress long long detection.
# Boost.System requires boost::ulong_long_type, so restore the capability
# explicitly for this Boost-consuming target.
target_compile_definitions(openproof_account_http PRIVATE BOOST_HAS_LONG_LONG=1)

# Native account HTTP lifecycle and pure browser page renderers.
# The synchronous HTTP ABI is a namespace-only denial boundary.
openproof_add_module(openproof_account_http_pages
    MODULES account_pages.cppm
    SOURCES account_pages.cpp
    LINK_PUBLIC openproof_gateway
    LINK_PRIVATE openproof_security Boost::headers
)
target_compile_definitions(openproof_account_http_pages PRIVATE BOOST_HAS_LONG_LONG=1)

openproof_add_module(openproof_account_async_http
    MODULES coroutine_session_http.cppm
    SOURCES coroutine_session_http.cpp
    LINK_PUBLIC openproof_gateway_http openproof_gateway openproof_identity_core
        openproof_session openproof_foundation openproof_identity_provider
        openproof_identity_profile openproof_account openproof_security Boost::headers
    LINK_PRIVATE openproof_account_http_pages
)
target_include_directories(openproof_account_async_http PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_account_async_http PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_session_http.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
