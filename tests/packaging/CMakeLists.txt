cmake_minimum_required(VERSION 3.20)
project(PortableFixture LANGUAGES NONE)
include("../../buildtools/portable/DesktopUpdaterPackaging.cmake")

# Repackage an already built test application using a custom install component.
add_executable(fixture IMPORTED)
set_property(TARGET fixture PROPERTY IMPORTED_LOCATION "${TREE}/fixture")
install(DIRECTORY "${TREE}/" DESTINATION . USE_SOURCE_PERMISSIONS COMPONENT runtime)
install(CODE [[file(WRITE "${CMAKE_INSTALL_PREFIX}/.installed" "installed last")]] COMPONENT runtime)
huxerui_desktopupdater_add_portable_package(fixture ID org.example.fixture COMPONENT runtime ENTRY fixture)
