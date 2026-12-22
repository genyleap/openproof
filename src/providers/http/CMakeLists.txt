# Shared native outbound HTTPS adapter for coroutine provider migrations.
# Internal named-module transport; no vendor or particular OAuth provider
# is imported. External TLS/Asio declarations remain in the global fragment.
openproof_add_module(openproof_provider_async_https
    MODULES async_https.cppm
    SOURCES async_https.cpp
        ${PROJECT_SOURCE_DIR}/src/gateway/asio_thread_context.cpp
    LINK_PUBLIC Boost::headers OpenSSL::SSL OpenSSL::Crypto
)
target_include_directories(openproof_provider_async_https PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_provider_async_https PRIVATE BOOST_HAS_LONG_LONG=1)
# GCC16 inlines Boost.Asio's aligned awaitable allocation and resolver
# sockaddr copies into false mismatched-new-delete/array-bounds diagnostics.
# Keep -Werror and all warnings active by limiting inlining in this one TU.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(async_https.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
