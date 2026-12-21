if (TARGET HuxerUI::huxerui)
    set(DESKTOPUPDATER_TEST_FRAMEWORK HuxerUI::huxerui)
else ()
    set(DESKTOPUPDATER_TEST_FRAMEWORK HuxerUI::huxerui_static)
endif ()

function(desktopupdater_add_test target_name test_name source_file)
    add_executable(${target_name} ${source_file})
    target_compile_features(${target_name} PRIVATE cxx_std_20)
    set_target_properties(${target_name} PROPERTIES CXX_EXTENSIONS OFF)
    target_include_directories(${target_name} PRIVATE "${PROJECT_SOURCE_DIR}/src")
    target_link_libraries(${target_name} PRIVATE
            HuxerUI::DesktopUpdater
            HuxerUI::Archive
            ${DESKTOPUPDATER_TEST_FRAMEWORK}
    )
    if (WIN32)
        add_custom_command(TARGET ${target_name} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        $<TARGET_RUNTIME_DLLS:${target_name}>
                        $<TARGET_FILE_DIR:${target_name}>
                COMMAND_EXPAND_LISTS
        )
    endif ()
    add_test(NAME ${test_name} COMMAND ${target_name})
endfunction()

desktopupdater_add_test(desktopupdater_core_tests desktopupdater_core core_contract_test.cpp)

if (WIN32)
    desktopupdater_add_test(desktopupdater_windows_tests desktopupdater_windows windows_platform_test.cpp)
elseif (APPLE AND NOT IOS)
    desktopupdater_add_test(desktopupdater_macos_tests desktopupdater_macos macos_platform_test.cpp)
elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    desktopupdater_add_test(desktopupdater_linux_tests desktopupdater_linux linux_platform_test.cpp)
    desktopupdater_add_test(desktopupdater_native_tests desktopupdater_native native_package_test.cpp)
    target_include_directories(desktopupdater_native_tests PRIVATE "${PROJECT_SOURCE_DIR}/platform/linux/src")
endif ()

# Always compile and run the non-desktop unsupported backend contract on host CI.
add_executable(desktopupdater_unsupported_tests
        unsupported_platform_test.cpp
        "${PROJECT_SOURCE_DIR}/src/updater_unsupported.cpp"
        "${PROJECT_SOURCE_DIR}/src/semver.cpp"
)
target_compile_definitions(desktopupdater_unsupported_tests PRIVATE HUXERUI_DESKTOPUPDATER_FORCE_UNSUPPORTED=1)
target_compile_features(desktopupdater_unsupported_tests PRIVATE cxx_std_20)
set_target_properties(desktopupdater_unsupported_tests PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(desktopupdater_unsupported_tests PRIVATE
        "${PROJECT_SOURCE_DIR}/include"
        "${PROJECT_SOURCE_DIR}/src"
)
target_link_libraries(desktopupdater_unsupported_tests PRIVATE ${DESKTOPUPDATER_TEST_FRAMEWORK})
if (WIN32)
    add_custom_command(TARGET desktopupdater_unsupported_tests POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    $<TARGET_RUNTIME_DLLS:desktopupdater_unsupported_tests>
                    $<TARGET_FILE_DIR:desktopupdater_unsupported_tests>
            COMMAND_EXPAND_LISTS
    )
endif ()
add_test(NAME desktopupdater_unsupported COMMAND desktopupdater_unsupported_tests)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    find_package(Python3 COMPONENTS Interpreter)
    find_program(DESKTOPUPDATER_OPENSSL openssl)
    if (Python3_Interpreter_FOUND AND DESKTOPUPDATER_OPENSSL)
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(TEST_GIO REQUIRED IMPORTED_TARGET gio-2.0)
        add_executable(desktopupdater_github_tests github_integration.cpp)
        target_link_libraries(desktopupdater_github_tests PRIVATE HuxerUI::DesktopUpdater
                ${DESKTOPUPDATER_TEST_FRAMEWORK} PkgConfig::TEST_GIO)
        add_test(NAME desktopupdater_github COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/github_server.py" $<TARGET_FILE:desktopupdater_github_tests>)
        add_executable(desktopupdater_lifecycle_tests install_lifecycle.cpp)
        target_include_directories(desktopupdater_lifecycle_tests PRIVATE "${PROJECT_SOURCE_DIR}/src")
        target_link_libraries(desktopupdater_lifecycle_tests PRIVATE HuxerUI::DesktopUpdater
                ${DESKTOPUPDATER_TEST_FRAMEWORK} PkgConfig::TEST_GIO)
        add_test(NAME desktopupdater_lifecycle COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/github_server.py" $<TARGET_FILE:desktopupdater_lifecycle_tests> --native)
        add_executable(desktopupdater_portable_lifecycle_tests portable_lifecycle.cpp)
        target_link_libraries(desktopupdater_portable_lifecycle_tests PRIVATE HuxerUI::DesktopUpdater
                ${DESKTOPUPDATER_TEST_FRAMEWORK} PkgConfig::TEST_GIO)
        add_test(NAME desktopupdater_portable_lifecycle COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/github_server.py" $<TARGET_FILE:desktopupdater_portable_lifecycle_tests> --portable)
        set_tests_properties(desktopupdater_github desktopupdater_lifecycle PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 75)
        set_tests_properties(desktopupdater_portable_lifecycle PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 150)
    endif ()
endif ()

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID AND Python3_Interpreter_FOUND)
    add_test(NAME desktopupdater_packaging COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/packaging_test.py")
    add_executable(desktopupdater_portable_tests portable_test.cpp)
    target_include_directories(desktopupdater_portable_tests PRIVATE "${PROJECT_SOURCE_DIR}/src")
    target_link_libraries(desktopupdater_portable_tests PRIVATE HuxerUI::DesktopUpdater ${DESKTOPUPDATER_TEST_FRAMEWORK})
    add_test(NAME desktopupdater_portable COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/portable_test.py" $<TARGET_FILE:desktopupdater_portable_tests>)
    set_tests_properties(desktopupdater_portable PROPERTIES TIMEOUT 300)
endif ()
