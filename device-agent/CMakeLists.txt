cmake_minimum_required(VERSION 3.16)
if(APPLE)
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING
        "Supported macOS architecture (native Apple Silicon only)" FORCE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "26.0" CACHE STRING
        "Minimum supported macOS version" FORCE)
endif()
project(device-agent CXX)
get_filename_component(DEVICEOPS_PROTO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../proto" ABSOLUTE)

if(APPLE)
    enable_language(OBJCXX)
endif()

include(CTest)

option(DEVICE_AGENT_REMOTE_DESKTOP "Build desktop support and allow platform-specific remote pilots" ON)
option(DEVICE_AGENT_JARVIS_RECOVERY "Build the separately configured desktop recovery client" ON)
option(DEVICE_AGENT_TASK_ORCHESTRATION "Build opt-in managed task journal and gRPC client" OFF)
option(DEVICE_AGENT_LAB_RECOVERY "Link experimental recovery to the managed task journal" OFF)
option(DEVICE_AGENT_DIAGNOSTICS "Build opt-in diagnostic collection and reporting library" OFF)
option(DEVICE_AGENT_PROTECTED_BROKER "Build standalone protected release broker (no auto-start)" OFF)
if(DEVICE_AGENT_LAB_RECOVERY AND NOT DEVICE_AGENT_TASK_ORCHESTRATION)
    message(FATAL_ERROR "Lab recovery requires DEVICE_AGENT_TASK_ORCHESTRATION")
endif()
if(NOT DEVICE_AGENT_REMOTE_DESKTOP)
    foreach(pilot MACOS ANDROID LINUX_X11 LINUX_WAYLAND)
        if(DEVICE_AGENT_${pilot}_REMOTE_ASSISTANCE)
            message(FATAL_ERROR "Remote assistance requires DEVICE_AGENT_REMOTE_DESKTOP")
        endif()
    endforeach()
    add_compile_definitions(DEVICE_AGENT_NO_REMOTE)
endif()
if(NOT DEVICE_AGENT_JARVIS_RECOVERY)
    add_compile_definitions(DEVICE_AGENT_NO_JARVIS_RECOVERY)
endif()



set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(DEVICE_AGENT_VERSION "0.0.0-dev" CACHE STRING
    "DeviceAgent SemVer without a leading v")
option(DEVICE_AGENT_RELEASE_BUILD
    "Require an explicit non-development DeviceAgent version" OFF)
if(NOT DEVICE_AGENT_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z.-]+)?$")
    message(FATAL_ERROR
        "DEVICE_AGENT_VERSION must be SemVer without a leading v; got '${DEVICE_AGENT_VERSION}'")
endif()
if(DEVICE_AGENT_RELEASE_BUILD AND DEVICE_AGENT_VERSION STREQUAL "0.0.0-dev")
    message(FATAL_ERROR
        "Release/test package builds must set -DDEVICE_AGENT_VERSION=<semver>")
endif()
add_compile_definitions(DEVICE_AGENT_VERSION="${DEVICE_AGENT_VERSION}")

include(GNUInstallDirs)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

function(find_device_agent_protobuf)
    find_package(protobuf CONFIG QUIET)
    if(NOT protobuf_FOUND)
        find_package(Protobuf REQUIRED)
    endif()
endfunction()

option(DEVICE_AGENT_TERMINAL_FILE_DESKTOP_HTTPS
    "Build the isolated terminal file HTTPS transport on Linux and Windows" ON)

function(add_terminal_file_io)
    set(root_source src/terminal_files/root_posix.cc)
    if(WIN32)
        set(root_source src/terminal_files/root_windows.cc)
    endif()
    add_library(terminal_file_io STATIC
        src/terminal_files/service.cc
        src/terminal_files/policy.cc
        src/terminal_files/archive.cc
        src/terminal_files/upload.cc
        ${root_source})
    set_target_properties(terminal_file_io PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(terminal_file_io PUBLIC src)
    target_link_libraries(terminal_file_io PUBLIC Threads::Threads)

    if(ANDROID)
        target_include_directories(terminal_file_io SYSTEM PRIVATE
            "${CMAKE_SOURCE_DIR}/android/libtorrent-android-prebuilt/include"
            "${LIBTORRENT_ANDROID_INSTALL_DIR}/include")
        target_compile_definitions(terminal_file_io PRIVATE TORRENT_ABI_VERSION=3)
        target_link_libraries(terminal_file_io PUBLIC "${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libtorrent-rasterbar.a"
            ${LIBTORRENT_BOOST_STATIC_LIBS})
    elseif(WIN32)
        target_compile_definitions(terminal_file_io PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        if(MSVC)
            target_compile_options(terminal_file_io PRIVATE /utf-8)
        endif()
        target_link_libraries(terminal_file_io PUBLIC bcrypt advapi32)
    else()
        target_link_libraries(terminal_file_io PUBLIC OpenSSL::Crypto)
    endif()

    if(DEVICE_AGENT_TERMINAL_FILE_DESKTOP_HTTPS AND (WIN32 OR (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)))
        find_package(CURL 7.85 REQUIRED)
        find_package(OpenSSL REQUIRED)
        if(CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
            message(FATAL_ERROR "Terminal file HTTPS requires a native OpenSSL libcurl backend probe")
        endif()
        include(CheckCXXSourceRuns)
        set(CMAKE_REQUIRED_LIBRARIES CURL::libcurl OpenSSL::SSL)
        unset(DEVICE_AGENT_CURL_IS_OPENSSL CACHE)
        check_cxx_source_runs([=[
            #include <curl/curl.h>
            #include <cstring>
            int main() {
                if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
                const auto* info = curl_version_info(CURLVERSION_NOW);
                const bool verified = info && (info->features & CURL_VERSION_SSL) &&
                    info->ssl_version && std::strncmp(info->ssl_version, "OpenSSL/", 8) == 0;
                curl_global_cleanup();
                return verified ? 0 : 1;
            }
        ]=] DEVICE_AGENT_CURL_IS_OPENSSL)
        if(NOT DEVICE_AGENT_CURL_IS_OPENSSL)
            message(FATAL_ERROR "Terminal file HTTPS requires libcurl linked to the OpenSSL TLS backend")
        endif()
        target_compile_definitions(terminal_file_io PRIVATE DEVICE_AGENT_TERMINAL_FILE_CURL)
        target_link_libraries(terminal_file_io PUBLIC CURL::libcurl OpenSSL::SSL)
    endif()

    target_link_libraries(device-agent PRIVATE terminal_file_io)
    if(BUILD_TESTING)
        foreach(name policy archive upload root)
            set(target terminal_file_${name}_test)
            add_executable(${target} src/terminal_files/${target}.cc)
            target_link_libraries(${target} PRIVATE terminal_file_io)
            if(MSVC)
                target_compile_options(${target} PRIVATE /utf-8 /UNDEBUG)
            else()
                target_compile_options(${target} PRIVATE -UNDEBUG)
            endif()
            add_test(NAME ${target} COMMAND ${target})
        endforeach()
        set_tests_properties(terminal_file_root_test PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endfunction()

function(add_terminal_config_runtime generated_dir)
    add_library(terminal_config_runtime STATIC
        src/client/terminal_config_wire.cc
        src/config/runtime_overlay.cc
        src/config/runtime_parameters.cc
        src/config/terminal_config_projection.cc
        src/executor/terminal_config_executor.cc
        src/executor/terminal_config_format.cc)
    if(ANDROID)
        target_sources(terminal_config_runtime PRIVATE src/executor/terminal_config_reload_android.cc)
    elseif(WIN32)
        target_sources(terminal_config_runtime PRIVATE src/executor/terminal_config_reload_windows.cc)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_sources(terminal_config_runtime PRIVATE src/executor/terminal_config_reload_posix.cc)
    endif()
    set_target_properties(terminal_config_runtime PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_include_directories(terminal_config_runtime PUBLIC src "${generated_dir}")
    target_link_libraries(terminal_config_runtime PUBLIC terminal_file_io protobuf::libprotobuf)
    if(WIN32)
        add_dependencies(terminal_config_runtime device_agent_windows_proto)
        target_compile_definitions(terminal_config_runtime PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        if(MSVC)
            target_compile_options(terminal_config_runtime PRIVATE /utf-8)
        endif()
    endif()
    target_link_libraries(device-agent PRIVATE terminal_config_runtime)

    if(BUILD_TESTING AND NOT ANDROID)
        foreach(test_name runtime_parameters terminal_config_executor)
            set(test_source "src/config/${test_name}_test.cc")
            if(test_name STREQUAL "terminal_config_executor")
                set(test_source "src/executor/${test_name}_test.cc")
            endif()
            set(test_target "${test_name}_test")
            add_executable(${test_target} "${test_source}" src/logger/logger.cc
                "${generated_dir}/terminal_agent/v1/device.pb.cc")
            target_link_libraries(${test_target} PRIVATE terminal_config_runtime)
            if(MSVC)
                target_compile_options(${test_target} PRIVATE /utf-8 /UNDEBUG)
            else()
                target_compile_options(${test_target} PRIVATE -UNDEBUG)
            endif()
            add_test(NAME ${test_target} COMMAND ${test_target})
            set_tests_properties(${test_target} PROPERTIES TIMEOUT 30)
        endforeach()
        add_executable(terminal_config_root_test src/terminal_files/terminal_config_root_test.cc)
        target_link_libraries(terminal_config_root_test PRIVATE terminal_file_io)
        if(MSVC)
            target_compile_options(terminal_config_root_test PRIVATE /utf-8 /UNDEBUG)
        else()
            target_compile_options(terminal_config_root_test PRIVATE -UNDEBUG)
        endif()
        add_test(NAME terminal_config_root_test COMMAND terminal_config_root_test)
        set_tests_properties(terminal_config_root_test PROPERTIES TIMEOUT 30)
    endif()
endfunction()

function(add_command_handler_download_test generated_dir executor_source)
    add_executable(command_handler_download_test
        src/client/command_handler_download_test.cc
        src/client/command_handler.cc
        src/config/p2p_config_store.cc
        ${executor_source}
        src/executor/installer_classifier.cc
        src/logger/logger.cc
        src/reboot_state/reboot_state.cc
        "${generated_dir}/terminal_agent/v1/device.pb.cc"
        "${generated_dir}/terminal_agent/v1/service.pb.cc"
    )
    target_include_directories(command_handler_download_test PRIVATE src "${generated_dir}")
    target_link_libraries(command_handler_download_test PRIVATE protobuf::libprotobuf)
    if(MSVC)
        target_compile_options(command_handler_download_test PRIVATE /utf-8 $<$<CONFIG:Release>:/UNDEBUG>)
    endif()
endfunction()

set(COMMON_SOURCES
    $<$<BOOL:${DEVICE_AGENT_JARVIS_RECOVERY}>:src/client/jarvis_reboot_client.cc>
    src/main.cpp
    src/client/device_client.cc
    src/client/grpc_channel.cc
    src/client/terminal_file_client.cc
    src/client/terminal_config_client.cc
    src/capability/capability_manifest.cc
    src/client/network_info.cc
    src/observability/observability.cc
    src/observability/mole_telemetry.cc
    src/observability/mole_platform.cc
    src/observability/platform_observability.cc
    src/observability/android_observability.cc
    src/observability/android_observability_bridge.cc
    src/observability/windows_observability.cc
    src/client/command_handler.cc
    src/config/config.cc
    src/enrollment/enrollment_manager.cc
    src/config/p2p_config_store.cc
    src/logger/logger.cc
    src/bridge/bridge.cc
    src/executor/linux_executor.cc
    src/executor/macos_executor.cc
    src/executor/installer_classifier.cc
    src/reboot_state/reboot_state.cc
    src/download/android_download_manager.cc
    src/download/noop_download_manager.cc
    src/download/network_policy.cc
    src/download/p2p_upload_counters.cc
)

# Windows 下载管理器（WinHTTP + BCrypt 兜底层）。仅在 Windows 编译，
# 其它平台不引入。
if(WIN32)
    list(APPEND COMMON_SOURCES src/download/windows_download_manager.cc)
endif()

set(COMMON_HEADERS
    src/client/device_client.h
    src/client/grpc_channel.h
    src/capability/capability_manifest.h
    src/client/network_info.h
    src/observability/observability.h
    src/observability/mole_telemetry.h
    src/observability/mole_platform.h
    src/observability/platform_observability.h
    src/observability/android_observability.h
    src/observability/android_observability_bridge.h
    src/observability/windows_observability.h
    src/version/build_info.h
    src/client/command_handler.h
    src/config/config.h
    src/enrollment/enrollment_manager.h
    src/config/p2p_config_store.h
    src/logger/logger.h
    src/executor/executor.h
    src/executor/installer_classifier.h
    src/download/idownload_manager.h
    src/download/android_download_manager.h
    src/download/noop_download_manager.h
    src/download/network_policy.h
    src/reboot_state/reboot_state.h
    src/jni_bridge.h
)

if(WIN32)
    list(APPEND COMMON_HEADERS src/download/windows_download_manager.h)
endif()

function(add_s0_observability_tests generated_dir)
    set(proto_sources ${ARGN})
    add_executable(mole_telemetry_test
        src/observability/mole_telemetry_test.cc
        src/observability/mole_telemetry.cc
        src/observability/mole_platform.cc
        ${proto_sources})
    target_include_directories(mole_telemetry_test PRIVATE src "${generated_dir}")
    target_link_libraries(mole_telemetry_test PRIVATE Threads::Threads protobuf::libprotobuf)
    if(WIN32)
        target_link_libraries(mole_telemetry_test PRIVATE psapi wtsapi32)
    elseif(APPLE)
        target_link_libraries(mole_telemetry_test PRIVATE ${Foundation_FRAMEWORK} ${IOKit_FRAMEWORK})
    elseif(DEVICE_AGENT_LINUX_MOLE_LOGIND)
        target_compile_definitions(mole_telemetry_test PRIVATE DEVICE_AGENT_LINUX_MOLE_LOGIND)
        target_link_libraries(mole_telemetry_test PRIVATE PkgConfig::SYSTEMD)
    endif()
    add_test(NAME mole_telemetry_test COMMAND mole_telemetry_test)
    foreach(test_name observability_test platform_observability_test)
        add_executable(${test_name}
            src/observability/${test_name}.cc
            src/observability/observability.cc
            src/observability/platform_observability.cc
            src/observability/android_observability.cc
            src/observability/android_observability_bridge.cc
            src/observability/windows_observability.cc
            ${S0_OBSERVABILITY_PLATFORM_SOURCES}
            src/capability/capability_manifest.cc
            src/download/network_policy.cc
            src/logger/logger.cc
            ${proto_sources}
        )
        target_include_directories(${test_name} PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${generated_dir}
        )
        if(MSVC)
            target_compile_definitions(${test_name} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
            target_compile_options(${test_name} PRIVATE /utf-8 $<$<CONFIG:Release>:/UNDEBUG>)
        else()
            target_compile_options(${test_name} PRIVATE $<$<CONFIG:Release>:-UNDEBUG>)
        endif()
        if(DEVICE_AGENT_WITH_NETWORKMANAGER)
            target_compile_definitions(${test_name} PRIVATE
                DEVICE_AGENT_WITH_NETWORKMANAGER)
        endif()
        target_link_libraries(${test_name} PRIVATE
            Threads::Threads
            protobuf::libprotobuf
            ${S0_OBSERVABILITY_PLATFORM_LIBS}
        )
    endforeach()

    if(NOT TARGET network_info_test)
        add_executable(network_info_test
            src/client/network_info_test.cc
            src/client/network_info.cc
            ${proto_sources}
        )
        target_include_directories(network_info_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${generated_dir}
        )
        if(MSVC)
            target_compile_options(network_info_test PRIVATE /utf-8)
        endif()
        target_link_libraries(network_info_test PRIVATE protobuf::libprotobuf)
    endif()
endfunction()

function(add_linux_observability_tests generated_dir)
    set(proto_sources ${ARGN})
    add_executable(linux_observability_test
        src/observability/linux_observability_test.cc
        src/observability/linux_observability.cc
        src/observability/observability.cc
        src/logger/logger.cc
        ${proto_sources}
    )
    add_executable(linux_networkmanager_test
        src/observability/linux_networkmanager_test.cc
        src/observability/linux_networkmanager.cc
        ${proto_sources}
    )
    foreach(test_name linux_observability_test linux_networkmanager_test)
        target_include_directories(${test_name} PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${generated_dir}
        )
        target_compile_options(${test_name} PRIVATE $<$<CONFIG:Release>:-UNDEBUG>)
        target_link_libraries(${test_name} PRIVATE Threads::Threads protobuf::libprotobuf)
    endforeach()
    if(DEVICE_AGENT_WITH_NETWORKMANAGER)
        target_compile_definitions(linux_networkmanager_test PRIVATE
            DEVICE_AGENT_WITH_NETWORKMANAGER)
        target_link_libraries(linux_networkmanager_test PRIVATE PkgConfig::SYSTEMD)
    endif()
endfunction()

function(add_android_observability_tests generated_dir)
    set(proto_sources ${ARGN})
    add_executable(android_observability_bridge_test
        src/observability/android_observability_bridge_test.cc
        src/observability/android_observability_bridge.cc
        ${proto_sources}
    )
    add_executable(android_observability_test
        src/observability/android_observability_test.cc
        src/observability/android_observability.cc
        src/observability/android_observability_bridge.cc
        src/observability/observability.cc
        src/download/network_policy.cc
        src/logger/logger.cc
        ${proto_sources}
    )
    foreach(test_name android_observability_bridge_test android_observability_test)
        target_include_directories(${test_name} PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${generated_dir}
        )
        if(MSVC)
            target_compile_options(${test_name} PRIVATE /utf-8 $<$<CONFIG:Release>:/UNDEBUG>)
        else()
            target_compile_options(${test_name} PRIVATE $<$<CONFIG:Release>:-UNDEBUG>)
        endif()
        target_link_libraries(${test_name} PRIVATE Threads::Threads protobuf::libprotobuf)
    endforeach()
    if(ANDROID OR __ANDROID__)
        target_link_libraries(android_observability_test PRIVATE log)
    endif()
endfunction()

function(add_macos_observability_tests generated_dir)
    set(proto_sources ${ARGN})
    add_executable(macos_observability_test
        src/observability/macos_observability_test.mm
        src/observability/macos_observability.mm
        src/observability/observability.cc
        src/download/network_policy.cc
        src/logger/logger.cc
        ${proto_sources}
    )
    target_include_directories(macos_observability_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${generated_dir}
    )
    target_compile_options(macos_observability_test PRIVATE
        $<$<CONFIG:Release>:-UNDEBUG>
        $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>
    )
    target_link_libraries(macos_observability_test PRIVATE
        Threads::Threads
        protobuf::libprotobuf
        ${MACOS_OBSERVABILITY_FRAMEWORKS}
    )
endfunction()

if(WIN32)
    # Installation and remote sessions share the desktop session launcher.
    add_library(windows_session STATIC src/platform/windows_session_launcher.cc)
    target_include_directories(windows_session PUBLIC ${CMAKE_SOURCE_DIR}/src)
    target_compile_definitions(windows_session PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(windows_session PRIVATE /utf-8)
    target_link_libraries(windows_session PUBLIC userenv wtsapi32 advapi32)
endif()

if(DEVICE_AGENT_REMOTE_DESKTOP)
    set(REMOTE_DESKTOP_SOURCES
        src/remotedesktop/screen_capturer.cc
        src/remotedesktop/rfb/rfb_protocol.cc
        src/remotedesktop/rfb/rfb_server.cc
        src/remotedesktop/tunnel/tunnel_protocol.cc
    )

    set(REMOTE_DESKTOP_HEADERS
        src/remotedesktop/input_injector.h
        src/remotedesktop/screen_capturer.h
        src/remotedesktop/rfb/rfb_protocol.h
        src/remotedesktop/rfb/rfb_server.h
        src/remotedesktop/tunnel/tunnel_protocol.h
    )

    if(WIN32)
        list(APPEND REMOTE_DESKTOP_SOURCES
            src/remotedesktop/platform/windows/windows_badge.cc
            src/remotedesktop/platform/windows/windows_input_injector.cc
            src/remotedesktop/platform/windows/windows_screen_capturer.cc
        )
        list(APPEND REMOTE_DESKTOP_HEADERS
            src/remotedesktop/platform/windows/windows_badge.h
            src/remotedesktop/platform/windows/windows_input_injector.h
            src/remotedesktop/platform/windows/windows_screen_capturer.h
        )
    endif()

    add_library(remote_desktop STATIC
        ${REMOTE_DESKTOP_SOURCES}
        ${REMOTE_DESKTOP_HEADERS}
    )
    target_include_directories(remote_desktop PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(WIN32)
        target_compile_definitions(remote_desktop PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(remote_desktop PUBLIC /utf-8)
        target_link_libraries(remote_desktop PUBLIC user32 gdi32 dxgi d3d11)

        add_executable(gdi_capture_probe
            src/remotedesktop/platform/windows/gdi_capture_probe.cc
        )
        target_link_libraries(gdi_capture_probe PRIVATE remote_desktop)
    endif()

    if(NOT ANDROID AND NOT __ANDROID__)
        add_executable(rfb_protocol_test
            src/remotedesktop/rfb/rfb_protocol_test.cc
        )
        target_link_libraries(rfb_protocol_test PRIVATE remote_desktop)
        if(MSVC)
            target_compile_options(rfb_protocol_test PRIVATE
                $<$<CONFIG:Release>:/UNDEBUG>)
        else()
            target_compile_options(rfb_protocol_test PRIVATE
                $<$<CONFIG:Release>:-UNDEBUG>)
        endif()
    endif()
endif()

# ─── Android: build as JNI shared library ─────────────────
if(ANDROID OR __ANDROID__)
    message(STATUS "=== Building device-agent for Android ===")

    add_definitions(-D__ANDROID__)
    list(APPEND COMMON_SOURCES src/executor/android_executor.cc)
    list(APPEND COMMON_SOURCES src/jni_wrapper.cpp)
    list(APPEND COMMON_SOURCES src/download/p2p_download_manager.cc src/download/p2p_upload_counters.cc)

    # Exclude desktop executors from Android build
    list(FILTER COMMON_SOURCES EXCLUDE REGEX "src/executor/linux_executor.cc$")
    list(FILTER COMMON_SOURCES EXCLUDE REGEX "src/executor/macos_executor.cc$")

    # Proto files for Android: gen-android/ (protoc 31.1)
    set(GEN_ANDROID_DIR "${CMAKE_SOURCE_DIR}/gen-android")
    file(MAKE_DIRECTORY "${GEN_ANDROID_DIR}/terminal_agent/v1/")
    list(APPEND COMMON_SOURCES
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.pb.cc"
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.grpc.pb.cc"
        "${GEN_ANDROID_DIR}/terminal_agent/v1/service.pb.cc"
        "${GEN_ANDROID_DIR}/terminal_agent/v1/service.grpc.pb.cc"
    )

    # Pre-built gRPC C++ for Android (built from grpc v1.62.2 source for NDK)
    # Each ABI has its own install directory
    set(GRPC_ANDROID_INSTALL_DIR "$ENV{GRPC_ANDROID_INSTALL_DIR}")
    if(NOT GRPC_ANDROID_INSTALL_DIR)
        # Detect from ANDROID_ABI: each ABI has its own install directory
        # Libraries are prebuilt at:
        #   ${CMAKE_SOURCE_DIR}/android/grpc-android-prebuilt/<ABI>/
        if(ANDROID_ABI STREQUAL "arm64-v8a")
            set(GRPC_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/grpc-android-prebuilt/arm64-v8a")
        elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
            set(GRPC_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/grpc-android-prebuilt/armeabi-v7a")
        elseif(ANDROID_ABI STREQUAL "x86_64")
            set(GRPC_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/grpc-android-prebuilt/x86_64")
        elseif(ANDROID_ABI STREQUAL "x86")
            set(GRPC_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/grpc-android-prebuilt/x86")
        else()
            message(FATAL_ERROR "Unknown ANDROID_ABI: ${ANDROID_ABI}")
        endif()
    endif()
    message(STATUS "gRPC Android install dir: ${GRPC_ANDROID_INSTALL_DIR}")

    # Pre-built libtorrent for Android. Built by:
    #   bash scripts/build-libtorrent-android.sh
    set(LIBTORRENT_ANDROID_INSTALL_DIR "$ENV{LIBTORRENT_ANDROID_INSTALL_DIR}")
    if(NOT LIBTORRENT_ANDROID_INSTALL_DIR)
        if(ANDROID_ABI STREQUAL "arm64-v8a")
            set(LIBTORRENT_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/libtorrent-android-prebuilt/arm64-v8a")
        elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
            set(LIBTORRENT_ANDROID_INSTALL_DIR "${CMAKE_SOURCE_DIR}/android/libtorrent-android-prebuilt/armeabi-v7a")
        else()
            message(FATAL_ERROR "libtorrent prebuilt is only required for M3-A on arm64-v8a and armeabi-v7a; got ${ANDROID_ABI}")
        endif()
    endif()
    message(STATUS "libtorrent Android install dir: ${LIBTORRENT_ANDROID_INSTALL_DIR}")

    if(NOT EXISTS "${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libtorrent-rasterbar.a")
        message(FATAL_ERROR "Missing libtorrent prebuilt: ${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libtorrent-rasterbar.a. Run scripts/build-libtorrent-android.sh first.")
    endif()
    if(NOT EXISTS "${LIBTORRENT_ANDROID_INSTALL_DIR}/include/libtorrent/version.hpp")
        message(FATAL_ERROR "Missing libtorrent headers in ${LIBTORRENT_ANDROID_INSTALL_DIR}/include")
    endif()

    file(GLOB LIBTORRENT_BOOST_STATIC_LIBS
        "${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libboost_*.a"
    )
    if(NOT LIBTORRENT_BOOST_STATIC_LIBS)
        message(FATAL_ERROR "Missing Boost static libraries in ${LIBTORRENT_ANDROID_INSTALL_DIR}/lib")
    endif()

    set(LIBTORRENT_SYMBOL_CHECK "${CMAKE_BINARY_DIR}/libtorrent_symbol_check.cc")
    file(WRITE "${LIBTORRENT_SYMBOL_CHECK}" [=[
#include <libtorrent/version.hpp>

extern "C" const char* device_agent_libtorrent_version() {
    return lt::version();
}
]=])
    list(APPEND COMMON_SOURCES "${LIBTORRENT_SYMBOL_CHECK}")

    # Prepend our install prefix so it takes priority over prefab CMAKE_FIND_ROOT_PATH
    list(PREPEND CMAKE_PREFIX_PATH "${GRPC_ANDROID_INSTALL_DIR}")
    find_package(Threads REQUIRED)

    # protobuf: config is at lib/cmake/protobuf/protobuf-config.cmake (kebab-case)
    # find_package(Foo CONFIG) looks for FooConfig.cmake (PascalCase).
    # We use _DIR variables to point directly to the cmake dirs.
    # Set these BEFORE find_package so transitive find_package calls inside
    # protobuf/gRPC cmake configs also use the correct paths.
    set(absl_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/absl" CACHE PATH "" FORCE)
    set(utf8_range_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/utf8_range" CACHE PATH "" FORCE)
    set(c-ares_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/c-ares" CACHE PATH "" FORCE)
    set(re2_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/re2" CACHE PATH "" FORCE)
    set(protobuf_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/protobuf" CACHE PATH "" FORCE)
    set(gRPC_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/grpc" CACHE PATH "" FORCE)
    # Bypass CMake version check for abseil (uses non-standard version "20240116")
    # find_dependency(absl) checks for absl_ABSL_NO_VERSION_CHECK
    set(absl_ABSL_NO_VERSION_CHECK TRUE CACHE BOOL "")
    set(utf8_range_UTF8_RANGE_NO_VERSION_CHECK TRUE CACHE BOOL "")
    find_device_agent_protobuf()

    # gRPC: config is at lib/cmake/grpc/gRPCConfig.cmake
    set(gRPC_DIR "${GRPC_ANDROID_INSTALL_DIR}/lib/cmake/grpc")
    find_package(gRPC CONFIG REQUIRED)

    add_library(device-agent SHARED
        ${COMMON_SOURCES}
        ${COMMON_HEADERS}
    )

    set_target_properties(device-agent PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}
    )

    target_include_directories(device-agent PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${GEN_ANDROID_DIR}
        ${GRPC_ANDROID_INSTALL_DIR}/include
        ${CMAKE_SOURCE_DIR}/android/libtorrent-android-prebuilt/include
        ${LIBTORRENT_ANDROID_INSTALL_DIR}/include
    )
    target_compile_definitions(device-agent PRIVATE TORRENT_ABI_VERSION=3)

    target_link_libraries(device-agent PRIVATE
        android
        log
        Threads::Threads
        protobuf::libprotobuf
        gRPC::grpc++
        gRPC::grpc
        "${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libtorrent-rasterbar.a"
        ${LIBTORRENT_BOOST_STATIC_LIBS}
    )
    add_terminal_file_io()
    add_terminal_config_runtime("${GEN_ANDROID_DIR}")
    option(DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE "Build the attended Android remote assistance pilot" OFF)
    if(DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE)
        set(DEVICE_AGENT_ANDROID_TLS_INCLUDE "" CACHE PATH "BoringSSL headers matching the Android gRPC prebuilt")
        if(NOT EXISTS "${DEVICE_AGENT_ANDROID_TLS_INCLUDE}/openssl/ssl.h")
            message(FATAL_ERROR "Android remote assistance requires BoringSSL headers matching the gRPC prebuilt")
        endif()
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_ANDROID_REMOTE_ASSISTANCE)
        target_include_directories(device-agent SYSTEM PRIVATE "${DEVICE_AGENT_ANDROID_TLS_INCLUDE}")
        target_sources(device-agent PRIVATE
            src/remotedesktop/platform/android/android_remote_assistance.cc
            src/remotedesktop/tunnel/tunnel_client.cc)
        target_link_libraries(device-agent PRIVATE remote_desktop gRPC::ssl)
    endif()

    add_executable(p2p_download_manager_test
        src/download/p2p_download_manager_test.cc
        src/download/p2p_download_manager.cc src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
        src/download/network_policy.cc
        src/config/p2p_config_store.cc
        src/logger/logger.cc
    )
    target_include_directories(p2p_download_manager_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/android/libtorrent-android-prebuilt/include
        ${LIBTORRENT_ANDROID_INSTALL_DIR}/include
    )
    target_compile_definitions(p2p_download_manager_test PRIVATE
        TORRENT_ABI_VERSION=3
        DEVICE_AGENT_TESTING
    )
    target_link_libraries(p2p_download_manager_test PRIVATE
        log
        "${LIBTORRENT_ANDROID_INSTALL_DIR}/lib/libtorrent-rasterbar.a"
        ${LIBTORRENT_BOOST_STATIC_LIBS}
    )

    add_executable(network_policy_test
        src/download/network_policy_test.cc
        src/download/network_policy.cc
    )
    target_include_directories(network_policy_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
    )

    add_executable(p2p_config_store_test
        src/config/p2p_config_store_test.cc
        src/config/p2p_config_store.cc
    )
    target_include_directories(p2p_config_store_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
    )

    add_executable(network_info_test
        src/client/network_info_test.cc
        src/client/network_info.cc
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.pb.cc"
    )
    target_include_directories(network_info_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${GEN_ANDROID_DIR}
        ${GRPC_ANDROID_INSTALL_DIR}/include
    )
    target_link_libraries(network_info_test PRIVATE protobuf::libprotobuf)

    add_executable(capability_manifest_test
        src/capability/capability_manifest_test.cc
        src/capability/capability_manifest.cc
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.pb.cc"
    )
    target_include_directories(capability_manifest_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${GEN_ANDROID_DIR}
    )
    target_compile_options(capability_manifest_test PRIVATE $<$<CONFIG:Release>:-UNDEBUG>)
    target_link_libraries(capability_manifest_test PRIVATE protobuf::libprotobuf)

    set(S0_OBSERVABILITY_PLATFORM_LIBS log)
    add_s0_observability_tests(
        "${GEN_ANDROID_DIR}"
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.pb.cc")
    add_android_observability_tests(
        "${GEN_ANDROID_DIR}"
        "${GEN_ANDROID_DIR}/terminal_agent/v1/device.pb.cc")

    add_executable(p2p_upload_counters_test
        src/download/p2p_upload_counters_test.cc
        src/download/p2p_upload_counters.cc
        src/download/network_policy.cc
    )
    target_include_directories(p2p_upload_counters_test PRIVATE ${CMAKE_SOURCE_DIR}/src)

elseif(WIN32)
    message(STATUS "=== Building device-agent Windows remote desktop targets ===")
    find_package(Threads REQUIRED)

    if(DEVICE_AGENT_REMOTE_DESKTOP)
    add_library(remote_desktop_runtime STATIC
        src/remotedesktop/remote_desktop_runtime.cc
        src/remotedesktop/tunnel/tunnel_client.cc
    )
    target_include_directories(remote_desktop_runtime PUBLIC ${CMAKE_SOURCE_DIR}/src)
    target_compile_definitions(remote_desktop_runtime PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
    target_compile_options(remote_desktop_runtime PUBLIC /utf-8)
    target_link_libraries(remote_desktop_runtime PUBLIC
        remote_desktop windows_session
        ws2_32
        secur32
        crypt32
        userenv
        wtsapi32
    )

    option(BUILD_EXAMPLES "Build example business apps" ON)
    if(BUILD_EXAMPLES)
        add_subdirectory(examples/rd_vnc_standalone)
    endif()

    endif()
    option(DEVICE_AGENT_BUILD_WINDOWS_AGENT "Build full Windows device-agent executable" OFF)
    if(DEVICE_AGENT_BUILD_WINDOWS_AGENT)
        find_device_agent_protobuf()
        find_package(gRPC CONFIG REQUIRED)

        set(GEN_WINDOWS_DIR "${CMAKE_BINARY_DIR}/gen-windows")
        set(WINDOWS_PROTO_ROOT "${CMAKE_BINARY_DIR}/proto-src")
        set(PROTO_SOURCE_ROOT "${DEVICEOPS_PROTO_ROOT}")
        set(PROTO_SOURCE_ROOT_COMMAND "${PROTO_SOURCE_ROOT}")
        if(PROTO_SOURCE_ROOT_COMMAND MATCHES "^/Mac/Home/")
            string(REGEX REPLACE "^/Mac/Home/" "//Mac/Home/" PROTO_SOURCE_ROOT_COMMAND "${PROTO_SOURCE_ROOT_COMMAND}")
        endif()
        set(PROTO_DEVICE_SOURCE "${PROTO_SOURCE_ROOT}/terminal_agent/v1/device.proto")
        set(PROTO_SERVICE_SOURCE "${PROTO_SOURCE_ROOT}/terminal_agent/v1/service.proto")
        set(PROTO_DEVICE "${WINDOWS_PROTO_ROOT}/terminal_agent/v1/device.proto")
        set(PROTO_SERVICE "${WINDOWS_PROTO_ROOT}/terminal_agent/v1/service.proto")
        file(TO_NATIVE_PATH "${WINDOWS_PROTO_ROOT}" PROTO_ROOT_NATIVE)
        file(TO_NATIVE_PATH "${PROTO_DEVICE}" PROTO_DEVICE_NATIVE)
        file(TO_NATIVE_PATH "${PROTO_SERVICE}" PROTO_SERVICE_NATIVE)
        if(TARGET gRPC::grpc_cpp_plugin)
            set(GRPC_CPP_PLUGIN "$<TARGET_FILE:gRPC::grpc_cpp_plugin>")
        else()
            set(GRPC_CPP_PLUGIN
                "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/tools/grpc/grpc_cpp_plugin.exe")
        endif()
        set(WINDOWS_PROTO_SRCS
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/device.pb.cc"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/device.grpc.pb.cc"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/service.pb.cc"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/service.grpc.pb.cc"
        )
        set(WINDOWS_PROTO_HDRS
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/device.pb.h"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/device.grpc.pb.h"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/service.pb.h"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/service.grpc.pb.h"
        )
        add_custom_command(
            OUTPUT ${WINDOWS_PROTO_SRCS} ${WINDOWS_PROTO_HDRS}
            COMMAND ${CMAKE_COMMAND} -E make_directory "${GEN_WINDOWS_DIR}"
            COMMAND ${CMAKE_COMMAND} -E copy_directory
                "${PROTO_SOURCE_ROOT_COMMAND}"
                "${WINDOWS_PROTO_ROOT}"
            COMMAND ${Protobuf_PROTOC_EXECUTABLE}
                --proto_path=${PROTO_ROOT_NATIVE}
                --cpp_out=${GEN_WINDOWS_DIR}
                --grpc_out=${GEN_WINDOWS_DIR}
                --plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN}
                "${PROTO_DEVICE_NATIVE}"
                "${PROTO_SERVICE_NATIVE}"
            DEPENDS "${PROTO_DEVICE_SOURCE}" "${PROTO_SERVICE_SOURCE}"
            COMMENT "Generating Windows protobuf/gRPC sources"
            VERBATIM
        )
        add_custom_target(device_agent_windows_proto DEPENDS ${WINDOWS_PROTO_SRCS} ${WINDOWS_PROTO_HDRS})

        set(WINDOWS_AGENT_SOURCES ${COMMON_SOURCES})
        list(FILTER WINDOWS_AGENT_SOURCES EXCLUDE REGEX "src/executor/linux_executor.cc$")
        list(FILTER WINDOWS_AGENT_SOURCES EXCLUDE REGEX "src/executor/macos_executor.cc$")
        list(FILTER WINDOWS_AGENT_SOURCES EXCLUDE REGEX "src/download/android_download_manager.cc$")
        list(APPEND WINDOWS_AGENT_SOURCES
            src/executor/windows_executor.cc
            ${WINDOWS_PROTO_SRCS}
        )

        add_executable(device-agent
            ${WINDOWS_AGENT_SOURCES}
            ${COMMON_HEADERS}
        )
        target_include_directories(device-agent PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/include
            ${GEN_WINDOWS_DIR}
        )
        target_compile_definitions(device-agent PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(device-agent PRIVATE /utf-8)
        target_link_libraries(device-agent PRIVATE
            windows_session
            Threads::Threads
            protobuf::libprotobuf
            gRPC::grpc++
            ws2_32
            secur32
            crypt32
            userenv
            wtsapi32
            psapi
            winhttp
            bcrypt
            iphlpapi
            advapi32
        )
        if(DEVICE_AGENT_REMOTE_DESKTOP)
            target_link_libraries(device-agent PRIVATE remote_desktop_runtime)
        endif()
        add_terminal_file_io()
        add_terminal_config_runtime("${GEN_WINDOWS_DIR}")

        # ADR-20260831-01 B2：Windows production P2P（混合 manager + WinHTTP
        # fallback + runtime p2p_config 动态声明）。默认 OFF——既有 Windows
        # build/package 不新增 libtorrent 依赖；ON 时 production exe 链接
        # libtorrent/OpenSSL 并编译混合 manager（kit 按 PE 架构核对依赖）。
        # 与 Phase A 测试 option
        # DEVICE_AGENT_BUILD_WINDOWS_P2P 语义互不相干。
        option(DEVICE_AGENT_ENABLE_WINDOWS_P2P
            "Enable Windows production P2P hybrid download manager" OFF)
        if(DEVICE_AGENT_ENABLE_WINDOWS_P2P)
            find_package(OpenSSL REQUIRED)
            find_package(LibtorrentRasterbar CONFIG REQUIRED)
            find_package(nlohmann_json CONFIG REQUIRED)
            target_sources(device-agent PRIVATE
                src/download/p2p_download_manager.cc
                src/download/p2p_seeding_owner.cc
                src/download/windows_p2p_download_manager.cc
                src/download/managed_p2p.cc
                src/download/managed_p2p_manifest.cc
                src/download/managed_p2p_command.cc
                src/download/managed_p2p_peer.cc
                src/download/managed_p2p_winhttp.cc
            )
            target_compile_definitions(device-agent PRIVATE
                DEVICE_AGENT_ENABLE_WINDOWS_P2P)
            target_link_libraries(device-agent PRIVATE
                LibtorrentRasterbar::torrent-rasterbar
                OpenSSL::Crypto
                nlohmann_json::nlohmann_json
            )
        endif()

        add_executable(windows_observability_test
            src/observability/windows_observability_test.cc
            src/observability/observability.cc
            src/observability/windows_observability.cc
            src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/enrollment/enrollment_manager.cc
            src/client/grpc_channel.cc
            src/config/config.cc
            src/logger/logger.cc
            ${WINDOWS_PROTO_SRCS}
        )
        target_include_directories(windows_observability_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${GEN_WINDOWS_DIR}
        )
        target_compile_definitions(windows_observability_test PRIVATE
            WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(windows_observability_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )
        target_link_libraries(windows_observability_test PRIVATE
            Threads::Threads
            protobuf::libprotobuf
            gRPC::grpc++
            ws2_32
            iphlpapi
            bcrypt
            advapi32
        )

        add_executable(capability_manifest_test
            src/capability/capability_manifest_test.cc
            src/capability/capability_manifest.cc
            ${WINDOWS_PROTO_SRCS}
        )
        target_include_directories(capability_manifest_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${GEN_WINDOWS_DIR}
        )
        target_compile_options(capability_manifest_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )
        target_link_libraries(capability_manifest_test PRIVATE
            protobuf::libprotobuf
            gRPC::grpc++
        )

        set(S0_OBSERVABILITY_PLATFORM_LIBS ws2_32 iphlpapi bcrypt advapi32)
        add_s0_observability_tests(
            "${GEN_WINDOWS_DIR}"
            "${GEN_WINDOWS_DIR}/terminal_agent/v1/device.pb.cc")
    endif()

    # Windows P2P Phase A：libtorrent P2PDownloadManager 原生编译 + 离线测试。
    # 仅测试目标；不接入生产 device-agent（仍用 WindowsDownloadManager），
    # 不改变 capability manifest（Windows 不声明 p2p_config）。
    # 依赖 vcpkg x64-windows：vcpkg install libtorrent（传递 openssl/boost）。
    # config package/target 名 = vcpkg libtorrent port / libtorrent 上游 CMake
    # 实际导出（RV-20260831-WIN-P2P-A-01）：LibtorrentRasterbar /
    # LibtorrentRasterbar::torrent-rasterbar；ABI 定义（TORRENT_LINKING_SHARED、
    # TORRENT_USE_OPENSSL 等）由 imported target 传播，不做手工 ABI override。
    option(DEVICE_AGENT_BUILD_WINDOWS_P2P
        "Build Windows libtorrent P2P core + native offline tests (Phase A)" OFF)
    if(DEVICE_AGENT_BUILD_WINDOWS_P2P)
        find_package(OpenSSL REQUIRED)
        find_package(LibtorrentRasterbar CONFIG REQUIRED)

        add_executable(p2p_download_manager_test
            src/download/p2p_download_manager_test.cc
            src/download/p2p_download_manager.cc src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(p2p_download_manager_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(p2p_download_manager_test PRIVATE
            DEVICE_AGENT_TESTING
            WIN32_LEAN_AND_MEAN NOMINMAX
        )
        target_compile_options(p2p_download_manager_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )
        target_link_libraries(p2p_download_manager_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            LibtorrentRasterbar::torrent-rasterbar
        )

        add_executable(network_policy_test
            src/download/network_policy_test.cc
            src/download/network_policy.cc
        )
        target_include_directories(network_policy_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_options(network_policy_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )

        add_executable(p2p_config_store_test
            src/config/p2p_config_store_test.cc
            src/config/p2p_config_store.cc
        )
        target_include_directories(p2p_config_store_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_options(p2p_config_store_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )

        # Windows 混合 manager（ADR-20260831-01 B1）：核心路由平台中立，
        # 生产 WinHTTP 适配经 windows_download_manager.cc 引入。
        add_executable(windows_p2p_download_manager_test
            src/download/windows_p2p_download_manager_test.cc
            src/download/windows_p2p_download_manager.cc
            src/download/windows_download_manager.cc
            src/download/p2p_download_manager.cc src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(windows_p2p_download_manager_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(windows_p2p_download_manager_test PRIVATE
            DEVICE_AGENT_TESTING
            WIN32_LEAN_AND_MEAN NOMINMAX
        )
        target_compile_options(windows_p2p_download_manager_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )
        target_link_libraries(windows_p2p_download_manager_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            LibtorrentRasterbar::torrent-rasterbar
            ws2_32
        )

        # ADR-20260901-01 B5-S1：独立 seeding owner 离线测试（Windows 原生
        # gate 复用；owner 不链接前台 p2p_download_manager.cc）。
        add_executable(p2p_seeding_owner_test
            src/download/p2p_seeding_owner_test.cc
            src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(p2p_seeding_owner_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(p2p_seeding_owner_test PRIVATE
            DEVICE_AGENT_TESTING
            WIN32_LEAN_AND_MEAN NOMINMAX
        )
        target_compile_options(p2p_seeding_owner_test PRIVATE
            /utf-8
            $<$<CONFIG:Release>:/UNDEBUG>
        )
        target_link_libraries(p2p_seeding_owner_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            LibtorrentRasterbar::torrent-rasterbar
            ws2_32
        )
    endif()

# ─── Desktop (Linux/macOS): build as standalone executable ─
else()
    message(STATUS "=== Building device-agent for desktop ===")
    option(BUILD_P2P_DOCKER_TOOLS "Build Linux P2P Docker spike tools" ON)
    option(DEVICE_AGENT_WITH_NETWORKMANAGER
        "Enable read-only NetworkManager observability on native Linux" OFF)
    option(DEVICE_AGENT_LINUX_MOLE_LOGIND
        "Enable read-only Linux logind desktop observation for Mole" OFF)

    find_package(Threads REQUIRED)
    find_device_agent_protobuf()
    find_package(gRPC CONFIG REQUIRED)
    find_package(OpenSSL REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBTORRENT_RASTERBAR REQUIRED IMPORTED_TARGET libtorrent-rasterbar)

    if(DEVICE_AGENT_WITH_NETWORKMANAGER AND (APPLE OR NOT UNIX))
        message(FATAL_ERROR "DEVICE_AGENT_WITH_NETWORKMANAGER is supported only on native Linux")
    endif()
    if(DEVICE_AGENT_LINUX_MOLE_LOGIND AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "DEVICE_AGENT_LINUX_MOLE_LOGIND is supported only on native Linux")
    endif()
    if(DEVICE_AGENT_WITH_NETWORKMANAGER OR DEVICE_AGENT_LINUX_MOLE_LOGIND)
        pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
    endif()

    # The release snapshot contains 35.0 stubs. Build against the local C++ runtime.
    # DevLab and cross-builds may provide an already matched generated directory.
    set(DEVICE_AGENT_DESKTOP_GENERATED_DIR "" CACHE PATH "Pre-generated desktop protobuf/gRPC directory")
    if(DEVICE_AGENT_DESKTOP_GENERATED_DIR)
        set(GEN_DESKTOP_DIR "${DEVICE_AGENT_DESKTOP_GENERATED_DIR}")
    else()
        set(GEN_DESKTOP_DIR "${CMAKE_CURRENT_BINARY_DIR}/gen-desktop")
        set(desktop_proto_inputs
            "${DEVICEOPS_PROTO_ROOT}/terminal_agent/v1/device.proto"
            "${DEVICEOPS_PROTO_ROOT}/terminal_agent/v1/service.proto")
        set(desktop_proto_outputs)
        foreach(stem device service)
            foreach(suffix .pb.cc .pb.h .grpc.pb.cc .grpc.pb.h)
                list(APPEND desktop_proto_outputs "${GEN_DESKTOP_DIR}/terminal_agent/v1/${stem}${suffix}")
            endforeach()
        endforeach()
        if(APPLE)
            list(APPEND desktop_proto_inputs "${DEVICEOPS_PROTO_ROOT}/terminal_agent/download/v1/download.proto")
            foreach(suffix .pb.cc .pb.h .grpc.pb.cc .grpc.pb.h)
                list(APPEND desktop_proto_outputs "${GEN_DESKTOP_DIR}/terminal_agent/download/v1/download${suffix}")
            endforeach()
        endif()
        add_custom_command(OUTPUT ${desktop_proto_outputs}
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${GEN_DESKTOP_DIR}"
            COMMAND protobuf::protoc -I "${DEVICEOPS_PROTO_ROOT}"
                --cpp_out "${GEN_DESKTOP_DIR}" --grpc_out "${GEN_DESKTOP_DIR}"
                "--plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>"
                ${desktop_proto_inputs}
            DEPENDS ${desktop_proto_inputs} protobuf::protoc gRPC::grpc_cpp_plugin VERBATIM)
        # One producer for all desktop targets, including tests that only include a header.
        add_custom_target(device_agent_desktop_proto DEPENDS ${desktop_proto_outputs})
        add_library(device_agent_desktop_headers INTERFACE)
        add_dependencies(device_agent_desktop_headers device_agent_desktop_proto)
        link_libraries(device_agent_desktop_headers)
    endif()
    list(APPEND COMMON_SOURCES
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.grpc.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/service.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/service.grpc.pb.cc"
        src/download/p2p_download_manager.cc src/download/p2p_upload_counters.cc
    )

    if(UNIX AND NOT APPLE)
        option(DEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE
            "Build attended Linux X11 remote assistance into Device Agent" OFF)
        include(CMakeDependentOption)
        cmake_dependent_option(DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE
            "Build GNOME Wayland remote assistance into Device Agent" "${DEVICE_AGENT_RELEASE_BUILD}" "DEVICE_AGENT_REMOTE_DESKTOP" OFF)
        list(APPEND COMMON_SOURCES
            src/observability/linux_observability.cc
            src/observability/linux_networkmanager.cc
        )
        list(APPEND COMMON_HEADERS
            src/observability/linux_observability.h
            src/observability/linux_networkmanager.h
        )
        set(S0_OBSERVABILITY_PLATFORM_SOURCES
            src/observability/linux_observability.cc
            src/observability/linux_networkmanager.cc)
    endif()

    if(APPLE)
        option(DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE
            "Build attended macOS remote assistance into the Device Agent app" OFF)
        foreach(framework Foundation Network SystemConfiguration CoreWLAN AppKit CoreLocation IOKit)
            find_library(${framework}_FRAMEWORK ${framework} REQUIRED)
            list(APPEND MACOS_OBSERVABILITY_FRAMEWORKS ${${framework}_FRAMEWORK})
        endforeach()
        list(APPEND COMMON_SOURCES
            src/observability/macos_observability.mm
            src/client/strict_download.cc
            "${GEN_DESKTOP_DIR}/terminal_agent/download/v1/download.pb.cc"
            "${GEN_DESKTOP_DIR}/terminal_agent/download/v1/download.grpc.pb.cc"
            src/platform/macos_app.mm)
        list(APPEND COMMON_HEADERS
            src/observability/macos_observability.h
            src/platform/macos_app.h)
        set(S0_OBSERVABILITY_PLATFORM_SOURCES src/observability/macos_observability.mm)
        set_source_files_properties(src/observability/macos_observability.mm
            PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
        set_source_files_properties(src/platform/macos_app.mm
            PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    endif()

    add_executable(device-agent
        ${COMMON_SOURCES}
        ${COMMON_HEADERS}
    )

    # Include dirs
    target_include_directories(device-agent PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${GEN_DESKTOP_DIR}
    )

    target_link_libraries(device-agent PRIVATE
        Threads::Threads
        OpenSSL::Crypto
        PkgConfig::LIBTORRENT_RASTERBAR
        protobuf::libprotobuf
        gRPC::grpc++
        z
        ${MACOS_OBSERVABILITY_FRAMEWORKS}
    )
    add_terminal_file_io()
    add_terminal_config_runtime("${GEN_DESKTOP_DIR}")
    if(APPLE AND DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE)
        foreach(framework ScreenCaptureKit CoreGraphics CoreMedia CoreVideo Carbon ApplicationServices)
            find_library(${framework}_FRAMEWORK ${framework} REQUIRED)
            target_link_libraries(device-agent PRIVATE ${${framework}_FRAMEWORK})
        endforeach()
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_MACOS_REMOTE_ASSISTANCE)
        target_sources(device-agent PRIVATE
            src/remotedesktop/platform/macos/macos_remote_assistance.mm
            src/remotedesktop/tunnel/tunnel_client.cc)
        set_source_files_properties(src/remotedesktop/platform/macos/macos_remote_assistance.mm
            PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
        target_link_libraries(device-agent PRIVATE remote_desktop OpenSSL::SSL)
    endif()
    if(DEVICE_AGENT_WITH_NETWORKMANAGER)
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_WITH_NETWORKMANAGER)
    endif()
    if(DEVICE_AGENT_LINUX_MOLE_LOGIND)
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_LINUX_MOLE_LOGIND)
    endif()
    if(DEVICE_AGENT_WITH_NETWORKMANAGER OR DEVICE_AGENT_LINUX_MOLE_LOGIND)
        target_link_libraries(device-agent PRIVATE PkgConfig::SYSTEMD)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
       (DEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE OR DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE))
        target_sources(device-agent PRIVATE src/remotedesktop/tunnel/tunnel_client.cc)
        target_link_libraries(device-agent PRIVATE remote_desktop OpenSSL::SSL)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND DEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE)
        pkg_check_modules(X11_ASSISTANCE REQUIRED IMPORTED_TARGET
            xcb xcb-randr xcb-shm xcb-xtest xkbcommon-x11 libsystemd)
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_LINUX_X11_REMOTE_ASSISTANCE)
        target_sources(device-agent PRIVATE
            src/remotedesktop/platform/linux/linux_x11_assistance.cc
            src/remotedesktop/platform/linux/linux_x11_desktop.cc)
        target_link_libraries(device-agent PRIVATE PkgConfig::X11_ASSISTANCE)
        if(BUILD_TESTING)
            find_program(X11_XVFB_RUN xvfb-run)
            find_program(X11_XAUTH xauth)
            if(X11_XVFB_RUN AND X11_XAUTH)
                add_executable(linux_x11_desktop_test
                    src/remotedesktop/platform/linux/linux_x11_desktop.cc
                    src/remotedesktop/platform/linux/linux_x11_desktop_test.cc)
                target_link_libraries(linux_x11_desktop_test PRIVATE
                    remote_desktop Threads::Threads PkgConfig::X11_ASSISTANCE)
                add_test(NAME linux_x11_desktop_shm COMMAND ${X11_XVFB_RUN} -a
                    -s "-screen 0 960x600x24 -nolisten tcp" $<TARGET_FILE:linux_x11_desktop_test>)
                add_test(NAME linux_x11_desktop_get_image COMMAND ${X11_XVFB_RUN} -a
                    -s "-screen 0 960x600x24 -nolisten tcp -extension MIT-SHM" $<TARGET_FILE:linux_x11_desktop_test>)
                set_tests_properties(linux_x11_desktop_shm linux_x11_desktop_get_image PROPERTIES TIMEOUT 15)
            endif()
        endif()
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE)
        pkg_check_modules(WAYLAND_ASSISTANCE REQUIRED IMPORTED_TARGET
            gtk4 gio-unix-2.0 libpipewire-0.3 libei-1.0 xkbcommon libsystemd)
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_LINUX_WAYLAND_REMOTE_ASSISTANCE)
        target_sources(device-agent PRIVATE
            src/remotedesktop/platform/linux/linux_wayland_assistance.cc
            src/remotedesktop/platform/linux/linux_wayland_desktop.cc
            src/remotedesktop/platform/linux/linux_wayland_portal.cc)
        target_link_libraries(device-agent PRIVATE PkgConfig::WAYLAND_ASSISTANCE)
    endif()

    add_executable(capability_manifest_test
        src/capability/capability_manifest_test.cc
        src/capability/capability_manifest.cc
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc"
    )
    target_include_directories(capability_manifest_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${GEN_DESKTOP_DIR}
    )
    target_compile_options(capability_manifest_test PRIVATE
        $<$<CONFIG:Release>:-UNDEBUG>
    )
    target_link_libraries(capability_manifest_test PRIVATE protobuf::libprotobuf)

    add_executable(network_info_test
        src/client/network_info_test.cc
        src/client/network_info.cc
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc"
    )
    target_include_directories(network_info_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${GEN_DESKTOP_DIR}
    )
    target_compile_options(network_info_test PRIVATE
        $<$<CONFIG:Release>:-UNDEBUG>
    )
    target_link_libraries(network_info_test PRIVATE protobuf::libprotobuf)

    add_executable(windows_observability_test
        src/observability/windows_observability_test.cc
        src/observability/observability.cc
        src/observability/windows_observability.cc
        src/download/p2p_upload_counters.cc
        src/download/network_policy.cc
        src/enrollment/enrollment_manager.cc
        src/client/grpc_channel.cc
        src/config/config.cc
        src/logger/logger.cc
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.grpc.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/service.pb.cc"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/service.grpc.pb.cc"
    )
    target_include_directories(windows_observability_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${GEN_DESKTOP_DIR}
    )
    # RV-20260901-WIN-P2P-B2-03：非 MSVC Release 也保留 assert（target-local），
    # production device-agent flags 不变。
    target_compile_options(windows_observability_test PRIVATE
        $<$<CONFIG:Release>:-UNDEBUG>
    )
    target_link_libraries(windows_observability_test PRIVATE
        Threads::Threads
        protobuf::libprotobuf
        gRPC::grpc++
    )

    set(S0_OBSERVABILITY_PLATFORM_LIBS ${MACOS_OBSERVABILITY_FRAMEWORKS})
    if(DEVICE_AGENT_WITH_NETWORKMANAGER)
        set(S0_OBSERVABILITY_PLATFORM_LIBS PkgConfig::SYSTEMD)
    endif()
    add_s0_observability_tests(
        "${GEN_DESKTOP_DIR}"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc")
    add_android_observability_tests(
        "${GEN_DESKTOP_DIR}"
        "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc")
    if(UNIX AND NOT APPLE)
        add_linux_observability_tests(
            "${GEN_DESKTOP_DIR}"
            "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc")
    endif()
    if(APPLE)
        add_macos_observability_tests(
            "${GEN_DESKTOP_DIR}"
            "${GEN_DESKTOP_DIR}/terminal_agent/v1/device.pb.cc")
    endif()

    add_executable(p2p_upload_counters_test
        src/download/p2p_upload_counters_test.cc
        src/download/p2p_upload_counters.cc
        src/download/network_policy.cc
    )
    target_include_directories(p2p_upload_counters_test PRIVATE ${CMAKE_SOURCE_DIR}/src)

    add_command_handler_download_test("${GEN_DESKTOP_DIR}" src/executor/linux_executor.cc)

    add_executable(installer_classifier_test
        src/executor/installer_classifier_test.cc
        src/executor/installer_classifier.cc
    )
    target_include_directories(installer_classifier_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
    )

    if(UNIX AND NOT APPLE AND BUILD_P2P_DOCKER_TOOLS)
        add_executable(p2p_download_manager_test
            src/download/p2p_download_manager_test.cc
            src/download/p2p_download_manager.cc src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(p2p_download_manager_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(p2p_download_manager_test PRIVATE
            DEVICE_AGENT_TESTING
        )
        target_link_libraries(p2p_download_manager_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            PkgConfig::LIBTORRENT_RASTERBAR
        )

        # Windows 混合 manager 核心路由为平台中立（ADR-20260831-01 B1），
        # Linux 侧同样离线跑路由/回退/guard 逻辑（生产 WinHTTP 适配仅 _WIN32）。
        add_executable(windows_p2p_download_manager_test
            src/download/windows_p2p_download_manager_test.cc
            src/download/windows_p2p_download_manager.cc
            src/download/p2p_download_manager.cc src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(windows_p2p_download_manager_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(windows_p2p_download_manager_test PRIVATE
            DEVICE_AGENT_TESTING
        )
        target_link_libraries(windows_p2p_download_manager_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            PkgConfig::LIBTORRENT_RASTERBAR
        )

        # ADR-20260901-01 B5-S1：独立 seeding owner（seed-only session）离线
        # 测试。owner 不链接前台 p2p_download_manager.cc（live_policy 直接读
        # P2PConfigStore；前台注入 seam 属 B5-S2）。
        add_executable(p2p_seeding_owner_test
            src/download/p2p_seeding_owner_test.cc
            src/download/p2p_seeding_owner.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
        )
        target_include_directories(p2p_seeding_owner_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_compile_definitions(p2p_seeding_owner_test PRIVATE
            DEVICE_AGENT_TESTING
        )
        target_compile_options(p2p_seeding_owner_test PRIVATE
            $<$<CONFIG:Release>:-UNDEBUG>
        )
        target_link_libraries(p2p_seeding_owner_test PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            PkgConfig::LIBTORRENT_RASTERBAR
        )

        add_executable(p2p_docker_runner
            src/download/p2p_docker_runner.cc
            src/download/p2p_download_manager.cc src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc
            src/logger/runner_logger.cc
        )
        target_include_directories(p2p_docker_runner PRIVATE
            ${CMAKE_SOURCE_DIR}/src
        )
        target_link_libraries(p2p_docker_runner PRIVATE
            Threads::Threads
            OpenSSL::Crypto
            PkgConfig::LIBTORRENT_RASTERBAR
        )
    endif()

    # Build examples
    option(BUILD_EXAMPLES "Build example business apps" ON)
    if(BUILD_EXAMPLES)
        add_subdirectory(examples)
    endif()
endif()

if(BUILD_TESTING)
    if(NOT ANDROID)
        add_executable(windows_download_manager_test src/download/windows_download_manager_test.cc)
        target_include_directories(windows_download_manager_test PRIVATE src)
        if(MSVC)
            target_compile_options(windows_download_manager_test PRIVATE /utf-8 $<$<CONFIG:Release>:/UNDEBUG>)
        endif()
        if(WIN32)
            target_sources(windows_download_manager_test PRIVATE
                src/download/windows_download_manager.cc src/logger/logger.cc)
            target_compile_definitions(windows_download_manager_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
            target_link_libraries(windows_download_manager_test PRIVATE Threads::Threads ws2_32 winhttp bcrypt)
        endif()
        add_test(NAME windows_download_manager_test COMMAND windows_download_manager_test)
        set_tests_properties(windows_download_manager_test PROPERTIES TIMEOUT 45)
    endif()
    if(WIN32)
        add_executable(windows_reboot_executor_test
            src/executor/windows_reboot_executor_test.cc
            src/executor/windows_executor.cc
            src/logger/logger.cc)
        target_include_directories(windows_reboot_executor_test PRIVATE src)
        target_compile_definitions(windows_reboot_executor_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        if(MSVC)
            target_compile_options(windows_reboot_executor_test PRIVATE /utf-8)
        endif()
        target_link_libraries(windows_reboot_executor_test PRIVATE Threads::Threads advapi32 shell32)
        add_test(NAME windows_reboot_executor_test COMMAND windows_reboot_executor_test)
    endif()
    if(APPLE)
        add_executable(strict_download_file_test src/client/strict_download_file_test.cc)
        target_include_directories(strict_download_file_test PRIVATE src)
        target_compile_options(strict_download_file_test PRIVATE -UNDEBUG)
        add_test(NAME strict_download_file_test COMMAND strict_download_file_test)
    endif()
    if(TARGET command_handler_download_test)
        find_package(Boost REQUIRED)
        add_executable(p2p_windows_package_test
            src/download/p2p_windows_package_test.cc
            src/download/p2p_download_manager.cc
            src/download/p2p_upload_counters.cc
            src/download/network_policy.cc
            src/config/p2p_config_store.cc
            src/logger/logger.cc)
        target_include_directories(p2p_windows_package_test PRIVATE src)
        if(MSVC)
            target_compile_options(p2p_windows_package_test PRIVATE /utf-8 $<$<CONFIG:Release>:/UNDEBUG>)
        endif()
        target_link_libraries(p2p_windows_package_test PRIVATE
            Threads::Threads OpenSSL::Crypto PkgConfig::LIBTORRENT_RASTERBAR Boost::headers)
        add_test(NAME p2p_windows_package_test COMMAND p2p_windows_package_test)
        set_tests_properties(p2p_windows_package_test PROPERTIES TIMEOUT 20)
    endif()
    if(WIN32 AND TARGET device-agent)
        add_command_handler_download_test("${GEN_WINDOWS_DIR}" src/executor/windows_executor.cc)
        target_compile_definitions(command_handler_download_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        target_link_libraries(command_handler_download_test PRIVATE
            windows_session Threads::Threads advapi32 shell32 userenv wtsapi32)
    endif()
    if(TARGET command_handler_download_test)
        add_test(NAME command_handler_download_test COMMAND command_handler_download_test)
    endif()
    if(TARGET device-agent AND NOT ANDROID)
        if(WIN32)
            set(STRICT_TEST_AGENT_SOURCES ${WINDOWS_AGENT_SOURCES})
            set(STRICT_TEST_GENERATED_DIR "${GEN_WINDOWS_DIR}")
        else()
            set(STRICT_TEST_AGENT_SOURCES ${COMMON_SOURCES})
            set(STRICT_TEST_GENERATED_DIR "${GEN_DESKTOP_DIR}")
        endif()
        list(FILTER STRICT_TEST_AGENT_SOURCES INCLUDE REGEX
            "(^src/(client/(device_client|strict_download|grpc_channel|terminal_file_client|terminal_config_client|network_info)\\.cc|capability/|observability/|config/config\\.cc|download/(p2p_upload_counters|network_policy)\\.cc|logger/logger\\.cc)|\\.pb\\.cc$)")
        add_executable(strict_command_stream_test
            src/client/strict_command_stream_test.cc ${STRICT_TEST_AGENT_SOURCES})
        target_include_directories(strict_command_stream_test PRIVATE src include "${STRICT_TEST_GENERATED_DIR}")
        target_link_libraries(strict_command_stream_test PRIVATE
            $<TARGET_PROPERTY:device-agent,LINK_LIBRARIES>)
        target_compile_definitions(strict_command_stream_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_DEFINITIONS>)
        target_compile_options(strict_command_stream_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_OPTIONS>)
        add_test(NAME strict_command_stream_test COMMAND strict_command_stream_test)
        set_tests_properties(strict_command_stream_test PROPERTIES TIMEOUT 30)
        set(JARVIS_TEST_WIRE_SOURCES ${STRICT_TEST_AGENT_SOURCES})
        list(FILTER JARVIS_TEST_WIRE_SOURCES INCLUDE REGEX "\\.pb\\.cc$")
        if(NOT TARGET OpenSSL::Crypto)
            find_package(OpenSSL REQUIRED)
        endif()
        add_executable(grpc_channel_test
            src/client/grpc_channel_test.cc src/enrollment/enrollment_manager.cc
            ${STRICT_TEST_AGENT_SOURCES})
        target_include_directories(grpc_channel_test PRIVATE src include "${STRICT_TEST_GENERATED_DIR}")
        target_link_libraries(grpc_channel_test PRIVATE
            $<TARGET_PROPERTY:device-agent,LINK_LIBRARIES> OpenSSL::Crypto)
        target_compile_definitions(grpc_channel_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_DEFINITIONS>)
        target_compile_options(grpc_channel_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_OPTIONS>)
        add_test(NAME grpc_channel_test COMMAND grpc_channel_test)
        set_tests_properties(grpc_channel_test PROPERTIES TIMEOUT 45)

        add_executable(terminal_config_client_test
            src/client/terminal_config_client_test.cc src/client/terminal_config_client.cc
            src/capability/capability_manifest.cc src/logger/logger.cc ${JARVIS_TEST_WIRE_SOURCES})
        target_include_directories(terminal_config_client_test PRIVATE src "${STRICT_TEST_GENERATED_DIR}")
        target_link_libraries(terminal_config_client_test PRIVATE terminal_config_runtime gRPC::grpc++ OpenSSL::Crypto)
        target_compile_definitions(terminal_config_client_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_DEFINITIONS>)
        target_compile_options(terminal_config_client_test PRIVATE
            $<TARGET_PROPERTY:device-agent,COMPILE_OPTIONS>)
        add_test(NAME terminal_config_client_test COMMAND terminal_config_client_test)
        set_tests_properties(terminal_config_client_test PROPERTIES TIMEOUT 45)

        # The OTA recorder and carrier are composed only for L1 fixtures.
        # No production target links an OTA adapter or advertises ota_v1.
        find_package(CURL 7.85 REQUIRED)
        add_library(ota_fixture_l1 STATIC
            src/client/ota_client.cc
            src/ota/ota_fixture.cc
            src/ota/ota_fixture_https.cc
            src/ota/ota_journal.cc
            src/ota/ota_manifest.cc
            src/ota/ota_wire.cc)
        target_link_libraries(ota_fixture_l1 PUBLIC terminal_config_runtime gRPC::grpc++
            OpenSSL::Crypto OpenSSL::SSL CURL::libcurl)
        target_compile_definitions(ota_fixture_l1 PRIVATE $<TARGET_PROPERTY:device-agent,COMPILE_DEFINITIONS>)
        target_compile_options(ota_fixture_l1 PRIVATE $<TARGET_PROPERTY:device-agent,COMPILE_OPTIONS>)
        add_executable(ota_fixture_test src/ota/ota_fixture_test.cc ${JARVIS_TEST_WIRE_SOURCES})
        target_link_libraries(ota_fixture_test PRIVATE ota_fixture_l1)
        if(MSVC)
            target_compile_options(ota_fixture_test PRIVATE /utf-8 /UNDEBUG)
        else()
            target_compile_options(ota_fixture_test PRIVATE -UNDEBUG)
        endif()
        add_test(NAME ota_fixture_test COMMAND ota_fixture_test)
        set_tests_properties(ota_fixture_test PROPERTIES TIMEOUT 30)

        add_executable(enrollment_manager_test
            src/enrollment/enrollment_manager_test.cc src/enrollment/enrollment_manager.cc
            src/client/grpc_channel.cc src/config/config.cc src/logger/logger.cc ${JARVIS_TEST_WIRE_SOURCES})
        target_include_directories(enrollment_manager_test PRIVATE src "${STRICT_TEST_GENERATED_DIR}")
        target_link_libraries(enrollment_manager_test PRIVATE Threads::Threads protobuf::libprotobuf gRPC::grpc++)
        if(WIN32)
            target_compile_definitions(enrollment_manager_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
            target_link_libraries(enrollment_manager_test PRIVATE ws2_32)
            target_compile_options(enrollment_manager_test PRIVATE /utf-8 /UNDEBUG)
        else()
            target_compile_options(enrollment_manager_test PRIVATE -UNDEBUG)
        endif()
        add_test(NAME enrollment_manager_test COMMAND enrollment_manager_test)
        set_tests_properties(enrollment_manager_test PROPERTIES TIMEOUT 30)

        add_executable(server_tls_config_test
            src/config/server_tls_config_test.cc src/config/config.cc src/logger/logger.cc)
        target_include_directories(server_tls_config_test PRIVATE src)
        target_link_libraries(server_tls_config_test PRIVATE Threads::Threads protobuf::libprotobuf)
        if(WIN32)
            target_compile_options(server_tls_config_test PRIVATE /utf-8)
        endif()
        add_test(NAME server_tls_config_test COMMAND server_tls_config_test)

        if(DEVICE_AGENT_JARVIS_RECOVERY)
            add_executable(jarvis_reboot_fixture EXCLUDE_FROM_ALL
                src/client/jarvis_reboot_fixture.cc src/client/jarvis_reboot_client.cc ${JARVIS_TEST_WIRE_SOURCES})
            target_include_directories(jarvis_reboot_fixture PRIVATE src "${STRICT_TEST_GENERATED_DIR}")
            target_link_libraries(jarvis_reboot_fixture PRIVATE $<TARGET_PROPERTY:device-agent,LINK_LIBRARIES>)
            target_compile_definitions(jarvis_reboot_fixture PRIVATE $<TARGET_PROPERTY:device-agent,COMPILE_DEFINITIONS>)
            target_compile_options(jarvis_reboot_fixture PRIVATE $<TARGET_PROPERTY:device-agent,COMPILE_OPTIONS>)
        endif()
    endif()
    foreach(test_name
            observability_test
            platform_observability_test
            windows_observability_test
            capability_manifest_test
            network_info_test
            android_observability_test
            android_observability_bridge_test
            linux_observability_test
            linux_networkmanager_test
            macos_observability_test)
        if(TARGET ${test_name})
            add_test(NAME ${test_name} COMMAND ${test_name})
        endif()
    endforeach()
endif()

if(DEVICE_AGENT_DIAGNOSTICS)
    add_subdirectory(src/diagnostics)
endif()

if(DEVICE_AGENT_TASK_ORCHESTRATION)
    add_subdirectory(src/tasks)
endif()
if(DEVICE_AGENT_PROTECTED_BROKER)
    add_subdirectory(src/protected)
endif()
if(DEVICE_AGENT_LAB_RECOVERY)
    if(NOT TARGET device-agent)
        message(FATAL_ERROR "Lab recovery requires an Agent target")
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
        set(DEVICE_AGENT_LINUX_LAB_PLATFORM TRUE)
    endif()
    if(NOT (APPLE OR WIN32 OR ANDROID OR DEVICE_AGENT_LINUX_LAB_PLATFORM))
        message(FATAL_ERROR "Unsupported lab recovery platform")
    endif()
    if(TARGET device-agent)
        target_sources(device-agent PRIVATE src/tasks/lab_recovery_agent.cc)
        target_link_libraries(device-agent PRIVATE device_task_journal)
        target_compile_definitions(device-agent PRIVATE DEVICE_AGENT_LAB_RECOVERY=1)
    endif()
    if(DEVICE_AGENT_LINUX_LAB_PLATFORM AND TARGET device-agent)
        target_sources(device-agent PRIVATE src/platform/linux_lab_recovery.cc)
        if(BUILD_TESTING)
            add_executable(linux_lab_recovery_test
                tests/stage3_linux_lab_test.cc src/platform/linux_lab_recovery.cc)
            target_include_directories(linux_lab_recovery_test PRIVATE src)
            target_link_libraries(linux_lab_recovery_test PRIVATE Threads::Threads)
            add_test(NAME linux_lab_recovery_test COMMAND linux_lab_recovery_test --test)
            set_tests_properties(linux_lab_recovery_test PROPERTIES TIMEOUT 10)
        endif()
    endif()
endif()
