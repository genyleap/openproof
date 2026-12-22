openproof_add_module(openproof_enterprise_scim_http
    MODULES
        http.cppm
    SOURCES
        http.cpp
    LINK_PUBLIC
        openproof_foundation
        openproof_enterprise_scim
        openproof_gateway
        openproof_identity_core
    LINK_PRIVATE
        openproof_security
        Boost::headers
)

target_compile_definitions(openproof_enterprise_scim_http PRIVATE BOOST_HAS_LONG_LONG=1)

openproof_add_module(openproof_enterprise_scim_async_http
    MODULES coroutine_read_http.cppm
    SOURCES coroutine_read_http.cpp
    LINK_PUBLIC openproof_enterprise_scim_http openproof_enterprise_scim openproof_foundation
        openproof_gateway openproof_gateway_http openproof_security Boost::headers
)
target_compile_definitions(openproof_enterprise_scim_async_http PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_read_http.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
