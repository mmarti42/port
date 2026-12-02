cmake_minimum_required(VERSION 3.16)
project(ranger_greenplum_engine LANGUAGES CXX)

find_package(nlohmann_json 3.11 REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)

set(case_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/requestprocessor/unicode17.json.gz")
set(case_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_casefold.inc")
add_custom_command(
    OUTPUT "${case_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_casefold.py"
            "${case_data}" "${case_header}"
    DEPENDS tools/generate_casefold.py "${case_data}"
    VERBATIM)

add_library(ranger_greenplum_engine STATIC src/engine.cpp src/resource_matcher.cpp "${case_header}")
set_target_properties(ranger_greenplum_engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(ranger_greenplum_engine PUBLIC cxx_std_17)
target_include_directories(ranger_greenplum_engine PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(ranger_greenplum_engine PUBLIC nlohmann_json::nlohmann_json Threads::Threads)

add_executable(greenplum-pdp src/main.cpp)
target_link_libraries(greenplum-pdp PRIVATE ranger_greenplum_engine)
