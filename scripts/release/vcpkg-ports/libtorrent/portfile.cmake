vcpkg_download_distfile(
    ARCHIVE
    URLS "https://github.com/arvidn/libtorrent/releases/download/v${VERSION}/libtorrent-rasterbar-${VERSION}.tar.gz"
    FILENAME "libtorrent-rasterbar-${VERSION}.tar.gz"
    SHA512 266e4bbdf0ac5d6073f8c5bddbba7f2f3c1b4423bb941c5302bf9e0398dc888f90c2394cf6c9921f09857e5a5b2122ee62d5972c31d6afdb870349ad7034d503
)

vcpkg_extract_source_archive(
    SOURCE_PATH
    ARCHIVE "${ARCHIVE}"
)

set(_static_runtime OFF)
if(VCPKG_TARGET_IS_WINDOWS AND VCPKG_CRT_LINKAGE STREQUAL "static")
    set(_static_runtime ON)
endif()

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -Dbuild_tests=OFF
        -Dbuild_examples=OFF
        -Dbuild_tools=OFF
        -Dpython-bindings=OFF
        -Ddeprecated-functions=OFF
        -Dencryption=ON
        -Diconv=OFF
        -Dstatic_runtime=${_static_runtime}
)

vcpkg_cmake_install()

vcpkg_cmake_config_fixup(
    PACKAGE_NAME LibtorrentRasterbar
    CONFIG_PATH lib/cmake/LibtorrentRasterbar
)

vcpkg_install_copyright(
    FILE_LIST
        "${SOURCE_PATH}/LICENSE"
        "${SOURCE_PATH}/deps/try_signal/LICENSE"
        "${SOURCE_PATH}/src/ed25519/LICENSE"
)

file(REMOVE_RECURSE
    "${CURRENT_PACKAGES_DIR}/debug/include"
    "${CURRENT_PACKAGES_DIR}/debug/share"
    "${CURRENT_PACKAGES_DIR}/share/cmake"
)

if(VCPKG_LIBRARY_LINKAGE STREQUAL "static")
    file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/bin" "${CURRENT_PACKAGES_DIR}/debug/bin")
endif()

vcpkg_fixup_pkgconfig()
