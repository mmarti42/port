cmake_minimum_required(VERSION 3.16)
project(sdp_authz LANGUAGES C CXX)

option(SDP_AUTHZ_WITH_KAFKA "Enable experimental Kafka audit delivery" OFF)
option(SDP_AUTHZ_TEST_PROBES "Include the GP6 test hook and SQL diagnostics" OFF)

find_program(PG_CONFIG pg_config HINTS /usr/local/greenplum-db/bin)
execute_process(COMMAND "${PG_CONFIG}" --includedir-server OUTPUT_VARIABLE gp_include
                OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE pg_status)
if(NOT pg_status EQUAL 0 OR NOT EXISTS "${gp_include}/cdb/cdbvars.h")
    message(FATAL_ERROR "Set PG_CONFIG to the Greenplum 6 pg_config executable")
endif()

find_package(CURL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(MIT_KRB5 REQUIRED IMPORTED_TARGET krb5 krb5-gssapi)

add_subdirectory(src)
target_sources(sdp_objects PRIVATE src/image.cpp src/fetch.c src/keytab.c)
target_link_libraries(sdp_objects PUBLIC CURL::libcurl PkgConfig::MIT_KRB5)

add_library(sdp_authz MODULE src/sdp_authz.c src/sdp_authz_request.c src/pg_dsm.c)
target_include_directories(sdp_authz SYSTEM PRIVATE "${gp_include}")
target_compile_definitions(sdp_authz PRIVATE _GNU_SOURCE)
target_link_libraries(sdp_authz PRIVATE sdp_objects)
set(exports "${CMAKE_CURRENT_SOURCE_DIR}/src/sdp_authz.exports")
set_target_properties(sdp_authz PROPERTIES PREFIX "" LINKER_LANGUAGE CXX LINK_DEPENDS "${exports}")
target_link_options(sdp_authz PRIVATE "-Wl,--version-script=${exports}")

if(SDP_AUTHZ_WITH_KAFKA)
    pkg_check_modules(RDKAFKA REQUIRED IMPORTED_TARGET rdkafka)
    target_sources(sdp_objects PRIVATE src/audit_kafka.cpp)
    target_link_libraries(sdp_objects PUBLIC PkgConfig::RDKAFKA)
    target_compile_definitions(sdp_objects PUBLIC SDP_AUTHZ_WITH_KAFKA=1)
    target_sources(sdp_authz PRIVATE src/pg_audit.c)
else()
    target_sources(sdp_authz PRIVATE src/pg_audit_disabled.c)
endif()

if(SDP_AUTHZ_TEST_PROBES)
    target_compile_definitions(sdp_authz PRIVATE SDP_AUTHZ_TEST_PROBES)
    target_sources(sdp_authz PRIVATE src/test/gp6/hook.c src/test/gp6/api_probe.c)
    add_subdirectory(test/gp6 EXCLUDE_FROM_ALL)
endif()

install(TARGETS sdp_authz LIBRARY DESTINATION lib)
install(FILES include/sdp_authz.h DESTINATION include)
