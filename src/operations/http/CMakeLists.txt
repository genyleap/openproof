openproof_add_module(openproof_operations_http
    MODULES
        http.cppm
    SOURCES
        http.cpp
    LINK_PUBLIC
        openproof_foundation
        openproof_gateway
        openproof_security
        openproof_telemetry
)

openproof_add_module(openproof_operations_async_http
    MODULES coroutine_health_http.cppm
    SOURCES coroutine_health_http.cpp
    LINK_PUBLIC openproof_foundation openproof_gateway openproof_gateway_http Boost::headers
)
target_compile_definitions(openproof_operations_async_http PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_health_http.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
