set(fixtures "${CMAKE_CURRENT_SOURCE_DIR}/../../testdata/greenplum")
set(zone_archive "${CMAKE_CURRENT_SOURCE_DIR}/../../internal/tzdb/zoneinfo.zip")
set(zone_dir "${CMAKE_CURRENT_BINARY_DIR}/zoneinfo")
add_custom_command(
    OUTPUT "${zone_dir}/.ready"
    COMMAND Python3::Interpreter -m zipfile -e "${zone_archive}" "${zone_dir}"
    COMMAND "${CMAKE_COMMAND}" -E touch "${zone_dir}/.ready"
    DEPENDS "${zone_archive}"
    VERBATIM)
add_custom_target(ranger-test-zoneinfo ALL DEPENDS "${zone_dir}/.ready")

add_test(NAME pdp.embed COMMAND ranger-embed-smoke "${fixtures}/greenplum_access.json")
set_tests_properties(pdp.embed PROPERTIES ENVIRONMENT "TZ=UTC;TZDIR=${zone_dir}")

foreach(mode IN ITEMS json compiled)
    if(mode STREQUAL "compiled")
        set(compiled 1)
    else()
        set(compiled 0)
    endif()
    foreach(suite IN ITEMS greenplum_access greenplum_matchers greenplum_conditions greenplum_composite
                           greenplum_evaluator_order greenplum_transforms greenplum_path_tags
                           zones/greenplum_zones greenplum_programs)
        set(fixture "${fixtures}/${suite}.json")
        get_filename_component(name "${fixture}" NAME_WE)
        set(options)
        if(suite STREQUAL "greenplum_programs")
            set(options --deny-javascript)
        endif()
        add_test(NAME pdp.${mode}.${name}
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/native_decisions.py"
                    $<TARGET_FILE:ranger-engine-probe> "${fixture}" ${options})
        set_tests_properties(pdp.${mode}.${name} PROPERTIES
            ENVIRONMENT "TZ=UTC;TZDIR=${zone_dir};RANGER_TEST_COMPILED=${compiled}")
    endforeach()
endforeach()
