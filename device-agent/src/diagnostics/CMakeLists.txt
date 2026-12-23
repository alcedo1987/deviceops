# Opt-in module; the legacy device service and Android stubs do not depend on it.
find_package(protobuf CONFIG REQUIRED)
find_package(gRPC CONFIG REQUIRED)
set(diag_proto_root "${DEVICEOPS_PROTO_ROOT}")
set(diag_file terminal_agent/diagnostics/v1/diagnostics)
set(diag_generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${diag_generated}")
add_custom_command(
    OUTPUT "${diag_generated}/${diag_file}.pb.cc" "${diag_generated}/${diag_file}.pb.h"
    COMMAND protobuf::protoc -I "${diag_proto_root}" --cpp_out "${diag_generated}" "${diag_proto_root}/${diag_file}.proto"
    DEPENDS "${diag_proto_root}/${diag_file}.proto" protobuf::protoc VERBATIM)
add_library(device_diagnostics diagnostics.cc outbox.cc transport.cc "${diag_generated}/${diag_file}.pb.cc")
target_include_directories(device_diagnostics PUBLIC "${diag_generated}" "${CMAKE_CURRENT_LIST_DIR}/..")
target_compile_features(device_diagnostics PUBLIC cxx_std_17)
target_link_libraries(device_diagnostics PUBLIC protobuf::libprotobuf gRPC::grpc++)
