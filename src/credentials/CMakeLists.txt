openproof_add_module(openproof_credentials
    MODULES
        credentials.cppm
    SOURCES
        credentials.cpp
    LINK_PUBLIC
        openproof_foundation
        openproof_security
        openproof_identity_core
    LINK_PRIVATE
        OpenSSL::Crypto

)

# Optional at build time for legacy-only deployments; required if Argon2id is selected.
if(OPENPROOF_SODIUM_LIBRARY AND OPENPROOF_SODIUM_INCLUDE_DIR)
    target_compile_definitions(openproof_credentials PRIVATE OPENPROOF_HAS_LIBSODIUM=1)
    target_include_directories(openproof_credentials PRIVATE "${OPENPROOF_SODIUM_INCLUDE_DIR}")
    target_link_libraries(openproof_credentials PRIVATE "${OPENPROOF_SODIUM_LIBRARY}")
endif()

# Storage-neutral native coroutine API. Only the repository SPI uses awaitable;
# none of the CSPRNG/HMAC domain logic calls synchronous persistence.
openproof_add_module(openproof_credentials_async
    MODULES coroutine_recovery_codes.cppm bounded_password_executor.cppm
    SOURCES coroutine_recovery_codes.cpp bounded_password_executor.cpp
    LINK_PUBLIC openproof_credentials openproof_foundation openproof_identity_core
        openproof_security Boost::headers
)
target_include_directories(openproof_credentials_async PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_credentials_async PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_recovery_codes.cpp bounded_password_executor.cpp
        PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
