# Shared build rules for the GP6 publisher and the native HTTP tests.
find_package(CURL REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(MIT_KRB5 REQUIRED IMPORTED_TARGET krb5 krb5-gssapi)
add_library(ranger_http OBJECT "${CMAKE_CURRENT_LIST_DIR}/fetch.c" "${CMAKE_CURRENT_LIST_DIR}/keytab.c")
set_target_properties(ranger_http PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(ranger_http PUBLIC "${CMAKE_CURRENT_LIST_DIR}/../include")
target_link_libraries(ranger_http PUBLIC CURL::libcurl PkgConfig::MIT_KRB5)
