openproof_add_module(openproof_provider_local
    MODULES
        local.cppm
    SOURCES
        local.cpp
    LINK_PUBLIC
        openproof_foundation
        openproof_security
        openproof_credentials
        openproof_identity_provider
        openproof_identity_core
)

openproof_add_module(openproof_provider_local_async
    MODULES coroutine_local_provider.cppm
    SOURCES coroutine_local_provider.cpp
    LINK_PUBLIC openproof_provider_local openproof_identity_provider openproof_foundation
        openproof_security Boost::headers
)
target_include_directories(openproof_provider_local_async PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(openproof_provider_local_async PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_local_provider.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
