#include "client/terminal_config_wire.h"

#include <google/protobuf/io/coded_stream.h>
#include <google/protobuf/wire_format_lite.h>

#include <cstdint>
#include <set>

namespace device_agent::terminal_config {
namespace {

using google::protobuf::Descriptor;
using google::protobuf::io::CodedInputStream;
using google::protobuf::internal::WireFormatLite;

bool validate_message(CodedInputStream& input, const Descriptor& descriptor, int end, int depth) {
    if (depth > 16) return false;
    std::set<int> scalars;
    std::set<int> oneofs;
    while (input.CurrentPosition() < end) {
        const auto tag = input.ReadTag();
        const auto* field = descriptor.FindFieldByNumber(WireFormatLite::GetTagFieldNumber(tag));
        if (!field || (!field->is_repeated() && !scalars.insert(field->number()).second)) return false;
        const auto* oneof = field->containing_oneof();
        if (oneof && !oneofs.insert(oneof->index()).second) return false;
        const auto field_type = static_cast<WireFormatLite::FieldType>(field->type());
        if (WireFormatLite::GetTagWireType(tag) != WireFormatLite::WireTypeForFieldType(field_type)) return false;
        if (field->message_type()) {
            uint32_t length = 0;
            if (!input.ReadVarint32(&length) || input.CurrentPosition() > end ||
                length > static_cast<uint32_t>(end - input.CurrentPosition())) return false;
            const auto limit = input.PushLimit(static_cast<int>(length));
            const auto valid = validate_message(input, *field->message_type(),
                                                input.CurrentPosition() + static_cast<int>(length), depth + 1);
            input.PopLimit(limit);
            if (!valid) return false;
        } else if (!WireFormatLite::SkipField(&input, tag)) {
            return false;
        }
    }
    return input.CurrentPosition() == end;
}

}  // namespace

bool DecodeCommand(std::string_view bytes, terminal_agent::v1::Command& out) {
    return DecodeStrictMessage(bytes, out, 512 * 1024);
}

bool DecodeStrictMessage(std::string_view bytes, google::protobuf::Message& out, std::size_t limit) {
    if (bytes.empty() || bytes.size() > limit || bytes.size() > 512 * 1024) return false;
    const auto size = static_cast<int>(bytes.size());
    CodedInputStream scan(reinterpret_cast<const uint8_t*>(bytes.data()), size);
    const auto& descriptor = *out.GetDescriptor();
    return validate_message(scan, descriptor, size, 0) && out.ParseFromArray(bytes.data(), size);
}

}  // namespace device_agent::terminal_config
