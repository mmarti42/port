# Optional executables for the GP6 lab. Both use the same object files as sdp_authz.
add_executable(measure-pdp-objects ../../src/test/gp6/measure_objects.cpp)
target_link_libraries(measure-pdp-objects PRIVATE sdp_objects)

find_package(Python3 3.8 QUIET COMPONENTS Development)
if(Python3_Development_FOUND)
    add_executable(test-python ../../src/test/gp6/test_python.c)
    set_target_properties(test-python PROPERTIES ENABLE_EXPORTS ON LINKER_LANGUAGE CXX)
    target_link_libraries(test-python PRIVATE sdp_objects Python3::Python)
endif()
