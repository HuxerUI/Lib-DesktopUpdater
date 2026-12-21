include_guard(GLOBAL)

# Register a separate package target. This does not add files to cmake --install,
# AppImage, DEB or RPM. An explicit call takes precedence over auto-registration.
function(huxerui_desktopupdater_add_portable_package target)
    if (NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID OR HUXERUI_LIBRARY_GRAPH_ONLY)
        return()
    endif ()
    cmake_parse_arguments(PARSE_ARGV 1 pack "" "ID;COMPONENT;SUBTREE;ENTRY" "")
    if (pack_UNPARSED_ARGUMENTS OR pack_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR "Invalid portable package options for ${target}")
    endif ()
    if (NOT pack_COMPONENT)
        if (NOT HUXERUI_PACKAGE OR HUXERUI_LINUX_SYSTEM_PACKAGE)
            return()
        endif ()
        get_target_property(pack_COMPONENT "${target}" HUXERUI_APPLICATION_INSTALL_COMPONENT)
        if (NOT pack_COMPONENT)
            message(FATAL_ERROR "Expected a HuxerUI app or a custom install COMPONENT")
        endif ()
        if (NOT pack_SUBTREE)
            set(pack_SUBTREE usr)
        endif ()
    elseif (NOT pack_SUBTREE)
        set(pack_SUBTREE ".")
    endif ()
    if (IS_ABSOLUTE "${pack_SUBTREE}" OR pack_SUBTREE MATCHES "(^|/)[.][.](/|$)")
        message(FATAL_ERROR "SUBTREE must stay within the install component")
    endif ()
    if (NOT pack_ENTRY)
        set(pack_ENTRY "bin/$<TARGET_FILE_NAME:${target}>")
    endif ()
    get_target_property(binary_dir "${target}" BINARY_DIR)
    if (NOT binary_dir)
        set(binary_dir "${CMAKE_CURRENT_BINARY_DIR}")
    endif ()
    set(plan "${binary_dir}/huxerui-integration/${target}/$<CONFIG>/app.json")
    set(output "${binary_dir}/portable/$<CONFIG>/${target}-linux-${CMAKE_SYSTEM_PROCESSOR}")
    add_custom_target("${target}-portable"
            COMMAND "${CMAKE_COMMAND}" "-DBUILD_DIR=${CMAKE_BINARY_DIR}" "-DCONFIG=$<CONFIG>"
                    "-DCOMPONENT=${pack_COMPONENT}" "-DSUBTREE=${pack_SUBTREE}" "-DENTRY=${pack_ENTRY}"
                    "-DAPP_ID=${pack_ID}" "-DAPP_JSON=${plan}" "-DPROGRAM=${target}" "-DOUTPUT=${output}"
                    -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/Package.cmake"
            DEPENDS "${target}"
            BYPRODUCTS "${output}.zip" "${output}.tar.gz"
            COMMENT "Packaging portable Linux ZIP and TAR.GZ for ${target}"
            VERBATIM)
endfunction()

# huxerui_use_library links the consumer after it adds this subdirectory.
# Wait for all directories to finish and inspect only executable app targets.
function(_desktopupdater_discover_apps directory)
    get_property(targets DIRECTORY "${directory}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach (app IN LISTS targets)
        get_target_property(kind "${app}" TYPE)
        if (NOT kind STREQUAL "EXECUTABLE" OR TARGET "${app}-portable")
            continue()
        endif ()
        get_target_property(component "${app}" HUXERUI_APPLICATION_INSTALL_COMPONENT)
        if (NOT component)
            continue()
        endif ()
        get_target_property(links "${app}" LINK_LIBRARIES)
        foreach (link IN LISTS links)
            if (NOT TARGET "${link}")
                continue()
            endif ()
            get_target_property(alias "${link}" ALIASED_TARGET)
            if (link STREQUAL "huxerui_desktopupdater" OR alias STREQUAL "huxerui_desktopupdater")
                huxerui_desktopupdater_add_portable_package("${app}")
                break()
            endif ()
        endforeach ()
    endforeach ()
    get_property(children DIRECTORY "${directory}" PROPERTY SUBDIRECTORIES)
    foreach (child IN LISTS children)
        _desktopupdater_discover_apps("${child}")
    endforeach ()
endfunction()

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID AND NOT HUXERUI_LIBRARY_GRAPH_ONLY
        AND HUXERUI_PACKAGE AND NOT HUXERUI_LINUX_SYSTEM_PACKAGE)
    cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL _desktopupdater_discover_apps "${CMAKE_SOURCE_DIR}")
endif ()
