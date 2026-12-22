openproof_add_module(openproof_evidence_http
    MODULES
        http.cppm
    SOURCES
        http.cpp
    LINK_PUBLIC
        openproof_foundation
        openproof_evidence
        openproof_evidence_verifiers
        openproof_trust
        openproof_session
        openproof_gateway
        openproof_identity_core
        openproof_identity_provider
    LINK_PRIVATE
        Boost::headers
)

target_compile_definitions(openproof_evidence_http PRIVATE BOOST_HAS_LONG_LONG=1)

openproof_add_module(openproof_evidence_async_http
    MODULES coroutine_evidence_http.cppm
    SOURCES coroutine_evidence_http.cpp
    LINK_PUBLIC openproof_evidence openproof_evidence_verifiers openproof_trust openproof_foundation
        openproof_gateway openproof_gateway_http openproof_session openproof_identity_core
        openproof_identity_provider openproof_security Boost::headers
)
target_compile_definitions(openproof_evidence_async_http PRIVATE BOOST_HAS_LONG_LONG=1)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(coroutine_evidence_http.cpp PROPERTIES COMPILE_OPTIONS "-fno-inline")
endif()
