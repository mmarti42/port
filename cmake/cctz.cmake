# Compile the CCTZ 2.5 time-zone reader into the module. No tools or separate library.
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
set(FETCHCONTENT_SOURCE_DIR_CCTZ "" CACHE PATH "Optional unpacked CCTZ 2.5 source tree")
if(FETCHCONTENT_SOURCE_DIR_CCTZ)
    set(cctz_SOURCE_DIR "${FETCHCONTENT_SOURCE_DIR_CCTZ}")
else()
    FetchContent_Populate(cctz
        URL https://codeload.github.com/google/cctz/tar.gz/refs/tags/v2.5
        URL_HASH SHA256=47d2d68e7cb5af3296dc7e69b0f4a765589f1b2f4af4b9c42e772414c428b421)
endif()

target_include_directories(sdp_objects PRIVATE "${cctz_SOURCE_DIR}/include")
foreach(file IN ITEMS civil_time_detail time_zone_fixed time_zone_format time_zone_if
                      time_zone_impl time_zone_info time_zone_libc time_zone_lookup
                      time_zone_posix zone_info_source)
    target_sources(sdp_objects PRIVATE "${cctz_SOURCE_DIR}/src/${file}.cc")
endforeach()
