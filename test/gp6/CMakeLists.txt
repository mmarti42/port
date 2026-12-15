include(../../src/ranger_http.cmake)

# Manual glibc-only measurements are not part of the portable test run.
add_executable(measure-pdp-objects EXCLUDE_FROM_ALL src/measure_objects.cpp ../../src/image.cpp)
target_link_libraries(measure-pdp-objects PRIVATE sdp_objects)

find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter Development)
add_executable(test-python src/test_python.c ../../src/refresh.c)
set_target_properties(test-python PROPERTIES ENABLE_EXPORTS ON)
# ctypes resolves the engine functions at runtime via CDLL(None).
target_link_options(test-python PRIVATE "-Wl,--no-as-needed")
target_link_libraries(test-python PRIVATE ranger_http sdp_authz Python3::Python)
foreach(suite IN ITEMS image fetch refresh)
    add_test(NAME runtime.${suite} COMMAND test-python -E -B "${CMAKE_CURRENT_SOURCE_DIR}/${suite}_test.py")
    set_tests_properties(runtime.${suite} PROPERTIES TIMEOUT 60
        ENVIRONMENT "TZ=UTC;ICU_TIMEZONE_FILES_DIR=${zone_dir}")
endforeach()

# Control only the clock and ticket issuance in this executable. The regular
# HTTP and Kerberos integration tests use unmodified MIT Kerberos.
add_executable(test-keytab-refresh src/keytab_refresh.c)
target_link_libraries(test-keytab-refresh PRIVATE ranger_http)
target_link_options(test-keytab-refresh PRIVATE
    -Wl,--wrap=time -Wl,--wrap=krb5_get_init_creds_keytab)
add_test(NAME runtime.keytab_refresh COMMAND test-keytab-refresh)
