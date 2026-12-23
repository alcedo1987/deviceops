#include "config/terminal_config_projection.h"

#include "terminal_files/archive.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <string_view>

namespace device_agent::terminal_config {
namespace {

using terminal_agent::v1::ParameterPatch;

bool valid_utf8(std::string_view text) {
    const auto* p = reinterpret_cast<const unsigned char*>(text.data());
    const auto* end = p + text.size();
    while (p != end) {
        const auto first = *p++;
        if (first < 0x80) continue;
        const auto count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (first < 0xc2 || first > 0xf4 || end - p < count) return false;
        const auto next = *p;
        if ((first == 0xe0 && next < 0xa0) || (first == 0xed && next >= 0xa0) ||
            (first == 0xf0 && next < 0x90) || (first == 0xf4 && next >= 0x90)) return false;
        for (int i = 0; i < count; ++i) {
            if ((*p++ & 0xc0) != 0x80) return false;
        }
    }
    return true;
}

template <typename UInt>
void append_big_endian(std::string& bytes, UInt value) {
    for (std::size_t i = sizeof(value); i > 0; --i) {
        bytes.push_back(static_cast<char>((value >> (8 * (i - 1))) & 0xff));
    }
}

void append_sized(std::string& output, std::string_view value) {
    append_big_endian(output, static_cast<uint32_t>(value.size()));
    output.append(value);
}

}  // namespace

std::string ProjectionDigest(const std::vector<ParameterPatch>& values) {
    std::vector<const ParameterPatch*> ordered;
    ordered.reserve(values.size());
    for (const auto& patch : values) {
        if (patch.key().empty() || patch.key().size() > std::numeric_limits<uint32_t>::max() ||
            patch.key().find('\0') != std::string::npos || !valid_utf8(patch.key()) ||
            patch.definition_revision() == 0 ||
            !patch.GetReflection()->GetUnknownFields(patch).empty()) return {};
        ordered.push_back(&patch);
    }
    std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
        return a->key().compare(b->key()) < 0;
    });
    constexpr char domain[] = "deviceops-terminal-config-projection-v1";
    std::string bytes(domain, sizeof(domain));
    std::string_view last;
    for (const auto* patch : ordered) {
        if (patch->key() == last) return {};
        last = patch->key();
        std::string value;
        char tag = 0;
        switch (patch->value_case()) {
            case ParameterPatch::VALUE_NOT_SET:
                break;
            case ParameterPatch::kInteger:
                tag = 1;
                append_big_endian(value, static_cast<uint64_t>(patch->integer()));
                break;
            case ParameterPatch::kNumber: {
                const auto number = patch->number();
                if (!std::isfinite(number)) return {};
                static_assert(sizeof(number) == sizeof(uint64_t) &&
                              std::numeric_limits<double>::is_iec559, "projection requires binary64");
                uint64_t bits = 0;
                if (number != 0.0) std::memcpy(&bits, &number, sizeof(bits));
                tag = 2;
                append_big_endian(value, bits);
                break;
            }
            case ParameterPatch::kFlag:
                tag = 3;
                value.push_back(patch->flag() ? '\1' : '\0');
                break;
            case ParameterPatch::kText:
                tag = 4;
                if (patch->text().size() > std::numeric_limits<uint32_t>::max() ||
                    !valid_utf8(patch->text())) return {};
                value = patch->text();
                break;
        }
        append_sized(bytes, patch->key());
        append_big_endian(bytes, patch->definition_revision());
        bytes.push_back(tag);
        append_sized(bytes, value);
    }
    return terminal_files::Sha256Digest(bytes);
}

}  // namespace device_agent::terminal_config
