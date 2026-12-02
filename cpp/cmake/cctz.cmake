# Use the same TZif reader in the embeddable library and the reference CLI.
# Scoped options leave the parent application's build flags intact.
function(ranger_load_cctz)
    if(TARGET cctz::cctz)
        return()
    endif()
    include(FetchContent)
    if(POLICY CMP0135)
        cmake_policy(SET CMP0135 NEW)
    endif()
    if(POLICY CMP0135)
        cmake_policy(SET CMP0135 NEW)
    endif()
    set(BUILD_TESTING OFF)
    set(BUILD_BENCHMARK OFF)
    set(BUILD_EXAMPLES OFF)
    set(BUILD_TOOLS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    FetchContent_Declare(cctz
        URL https://codeload.github.com/google/cctz/tar.gz/refs/tags/v2.5
        URL_HASH SHA256=47d2d68e7cb5af3296dc7e69b0f4a765589f1b2f4af4b9c42e772414c428b421)
    FetchContent_MakeAvailable(cctz)
endfunction()
ranger_load_cctz()
