cmake_minimum_required(VERSION 3.16)
project(sdp_authz LANGUAGES NONE)

option(SDP_AUTHZ_BUILD_GP6 "Build the Greenplum 6 module" ON)
option(SDP_AUTHZ_TEST_PROBES "Include the GP6 test hook and SQL diagnostics" OFF)
set(SDP_AUTHZ_ENGINE_LIBRARY "" CACHE FILEPATH "Prebuilt sdp_authz.so for a C-only GP6 build")

if(SDP_AUTHZ_BUILD_GP6)
    enable_language(C)
endif()

if(SDP_AUTHZ_ENGINE_LIBRARY)
    if(NOT SDP_AUTHZ_BUILD_GP6 OR NOT EXISTS "${SDP_AUTHZ_ENGINE_LIBRARY}")
        message(FATAL_ERROR "SDP_AUTHZ_ENGINE_LIBRARY requires a GP6 build and an existing sdp_authz.so")
    endif()
    # The old, monolithic sdp_authz.so cannot be used as the new engine.
    execute_process(COMMAND "${CMAKE_NM}" -D --defined-only --format=posix "${SDP_AUTHZ_ENGINE_LIBRARY}"
                    OUTPUT_VARIABLE engine_exports RESULT_VARIABLE nm_status)
    foreach(symbol IN ITEMS gp_dsm_compile gp_dsm_compile_snapshots gp_dsm_compile_snapshots_v2 gp_dsm_evaluate gp_dsm_free)
        if(NOT nm_status EQUAL 0 OR NOT engine_exports MATCHES "(^|\n)${symbol} T ")
            message(FATAL_ERROR "Invalid SDP_AUTHZ_ENGINE_LIBRARY: missing C entry point ${symbol}")
        endif()
    endforeach()
    set(engine_file "${CMAKE_CURRENT_BINARY_DIR}/sdp_authz.so")
    configure_file("${SDP_AUTHZ_ENGINE_LIBRARY}" "${engine_file}" COPYONLY)
    add_library(sdp_authz SHARED IMPORTED)
    set_target_properties(sdp_authz PROPERTIES IMPORTED_LOCATION "${engine_file}")
    install(FILES "${engine_file}" DESTINATION lib)
else()
    enable_language(CXX)
    add_subdirectory(src)
    install(TARGETS sdp_authz LIBRARY DESTINATION lib)
endif()

install(FILES README.md DESTINATION share/doc/sdp_authz)
if(NOT SDP_AUTHZ_BUILD_GP6)
    return()
endif()

find_program(PG_CONFIG pg_config HINTS /usr/local/greenplum-db/bin)
execute_process(COMMAND "${PG_CONFIG}" --includedir-server OUTPUT_VARIABLE gp_include
                OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE pg_status)
if(NOT pg_status EQUAL 0 OR NOT EXISTS "${gp_include}/cdb/cdbvars.h")
    message(FATAL_ERROR "Set PG_CONFIG to the Greenplum 6 pg_config executable")
endif()

include(src/ranger_http.cmake)
add_library(sdpgp-author1 MODULE src/sdp_authz.c src/sdp_authz_request.c src/pg_dsm.c src/refresh.c)
target_include_directories(sdpgp-author1 SYSTEM PRIVATE "${gp_include}")
target_compile_definitions(sdpgp-author1 PRIVATE _GNU_SOURCE)
target_compile_options(sdpgp-author1 PRIVATE -Werror=implicit-function-declaration)
target_link_libraries(sdpgp-author1 PRIVATE ranger_http sdp_authz)
set(exports "${CMAKE_CURRENT_SOURCE_DIR}/src/sdpgp-author1.exports")
set_target_properties(sdpgp-author1 PROPERTIES PREFIX "" LINKER_LANGUAGE C LINK_DEPENDS "${exports}"
    BUILD_WITH_INSTALL_RPATH YES INSTALL_RPATH "$ORIGIN")
target_link_options(sdpgp-author1 PRIVATE "-Wl,--version-script=${exports}")

if(SDP_AUTHZ_TEST_PROBES)
    target_compile_definitions(sdpgp-author1 PRIVATE SDP_AUTHZ_TEST_PROBES)
    target_sources(sdpgp-author1 PRIVATE test/gp6/src/hook.c test/gp6/src/api_probe.c)
endif()

install(TARGETS sdpgp-author1 LIBRARY DESTINATION lib)
install(FILES include/sdp_authz.h DESTINATION include)
