# Examples for device-agent
#
# Build with:
#   cd examples
#   mkdir build && cd build
#   cmake .. && make

cmake_minimum_required(VERSION 3.16)

add_subdirectory(pharmacy_app)
if(DEVICE_AGENT_REMOTE_DESKTOP)
    add_subdirectory(rd_vnc_standalone)
endif()
