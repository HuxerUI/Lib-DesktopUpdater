cmake_minimum_required(VERSION 3.20)

# CMake initializes Apple deployment defaults during the first project() call.
# Explicit settings and toolchains retain ownership of their target platform.
if (CMAKE_HOST_APPLE AND (NOT CMAKE_SYSTEM_NAME OR CMAKE_SYSTEM_NAME STREQUAL "Darwin")
        AND NOT CMAKE_TOOLCHAIN_FILE AND "$ENV{CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
        AND NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS deployment target")
endif ()

project(desktop_updater VERSION 0.1.0 LANGUAGES NONE)

include("${CMAKE_CURRENT_SOURCE_DIR}/HuxerUIProject.cmake")
if (HUXERUI_PROJECT_PLAN_ONLY)
    return()
endif ()

file(GLOB_RECURSE LIBRARY_SOURCE_FILES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx"
)
if (WIN32)
    file(GLOB_RECURSE LIBRARY_WINDOWS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_WINDOWS_SOURCE_FILES})
elseif (APPLE AND NOT IOS)
    file(GLOB_RECURSE LIBRARY_MACOS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cxx"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.mm"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_MACOS_SOURCE_FILES})
elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    file(GLOB_RECURSE LIBRARY_LINUX_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_LINUX_SOURCE_FILES})
else ()
    file(GLOB_RECURSE LIBRARY_UNSUPPORTED_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/unsupported/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/unsupported/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/unsupported/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_UNSUPPORTED_SOURCE_FILES})
endif ()

huxerui_add_library(huxerui_desktopupdater
        SOURCES
            ${LIBRARY_SOURCE_FILES}
        RESOURCES
            resources
        RESOURCE_NAMESPACE
            huxerui_desktopupdater
)

add_library(HuxerUI::DesktopUpdater ALIAS huxerui_desktopupdater)

# Reuse HuxerUI::Archive for safe ZIP / TAR.GZ extraction (MacOsAppZip, PortableZip, LinuxAppImage archives).
if (NOT TARGET HuxerUI::Archive)
    set(HUXERUI_ARCHIVE_ENABLE_ZIP ON CACHE BOOL "Enable ZIP archive format in Lib-Archive")
    set(HUXERUI_ARCHIVE_ENABLE_TAR ON CACHE BOOL "Enable TAR archive format in Lib-Archive")
    set(HUXERUI_ARCHIVE_ENABLE_GZIP ON CACHE BOOL "Enable gzip compression in Lib-Archive")
    set(HUXERUI_ARCHIVE_ENABLE_ZSTD OFF CACHE BOOL "Enable Zstandard compression in Lib-Archive")
    huxerui_use_library(huxerui_desktopupdater
            TARGET HuxerUI::Archive
            URL "https://github.com/HuxerUI/Lib-Archive.git"
            COMMIT "badfa77fbaef503a43ad6c969b4977815dae6f4c"
    )
else ()
    huxerui_use_library(huxerui_desktopupdater TARGET HuxerUI::Archive)
endif ()

if (HUXERUI_LIBRARY_GRAPH_ONLY)
    return()
endif ()

set_target_properties(huxerui_desktopupdater PROPERTIES
        CXX_EXTENSIONS OFF
        POSITION_INDEPENDENT_CODE ON
)
target_compile_features(huxerui_desktopupdater PUBLIC cxx_std_20)
target_include_directories(huxerui_desktopupdater PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
        PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

if (WIN32)
    target_compile_definitions(huxerui_desktopupdater PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(huxerui_desktopupdater PRIVATE wintrust crypt32)
elseif (APPLE AND NOT IOS)
    find_library(DESKTOPUPDATER_COREFOUNDATION CoreFoundation REQUIRED)
    find_library(DESKTOPUPDATER_SECURITY Security REQUIRED)
    target_link_libraries(huxerui_desktopupdater PRIVATE
            "${DESKTOPUPDATER_COREFOUNDATION}"
            "${DESKTOPUPDATER_SECURITY}"
    )
elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    find_package(Threads REQUIRED)
    target_link_libraries(huxerui_desktopupdater PRIVATE Threads::Threads)
endif ()

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR AND NOT CMAKE_CROSSCOMPILING)
    include(CTest)
    option(HUXERUI_DESKTOPUPDATER_BUILD_TESTS "Build Lib-DesktopUpdater unit tests" ${BUILD_TESTING})
    if (HUXERUI_DESKTOPUPDATER_BUILD_TESTS)
        add_subdirectory(tests)
    endif ()
endif ()
