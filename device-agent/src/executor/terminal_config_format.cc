#include "executor/terminal_config_executor.h"

#include "terminal_files/policy.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <set>

namespace device_agent::terminal_config {
namespace {

namespace files = terminal_files;
constexpr unsigned kMaxDepth = 32;

bool Digit(char c) { return c >= '0' && c <= '9'; }
bool Alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool Space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

std::string_view Trim(std::string_view value) {
    while (!value.empty() && Space(value.front())) value.remove_prefix(1);
    while (!value.empty() && Space(value.back())) value.remove_suffix(1);
    return value;
}

bool XmlCharacter(std::uint32_t c) {
    return c == 9 || c == 10 || c == 13 || (c >= 32 && c <= 0xd7ff) ||
        (c >= 0xe000 && c <= 0xfffd) || (c >= 0x10000 && c <= 0x10ffff);
}

bool ValidText(std::string_view value) {
    constexpr std::array<std::uint32_t, 4> minimum{0, 0x80, 0x800, 0x10000};
    for (std::size_t i = 0; i < value.size();) {
        const auto first = static_cast<unsigned char>(value[i++]);
        unsigned rest = 0;
        std::uint32_t code = first;
        if (first >= 0xc2 && first <= 0xdf) { rest = 1; code &= 0x1f; }
        else if (first >= 0xe0 && first <= 0xef) { rest = 2; code &= 0x0f; }
        else if (first >= 0xf0 && first <= 0xf4) { rest = 3; code &= 0x07; }
        else if (first >= 0x80) return false;
        if (rest > value.size() - i) return false;
        for (unsigned n = 0; n < rest; ++n) {
            const auto next = static_cast<unsigned char>(value[i++]);
            if ((next & 0xc0) != 0x80) return false;
            code = (code << 6) | (next & 0x3f);
        }
        if (code < minimum[rest] || !XmlCharacter(code) || (code >= 0x7f && code <= 0x9f)) return false;
    }
    return true;
}

int HexDigit(char c) {
    if (Digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

class Cursor {
public:
    explicit Cursor(std::string_view value) : text(value) {}
    char Peek() const { return text.empty() ? '\0' : text.front(); }
    bool Take(char value) {
        if (Peek() != value || text.empty()) return false;
        text.remove_prefix(1);
        return true;
    }
    bool Take(std::string_view value) {
        if (text.substr(0, value.size()) != value) return false;
        text.remove_prefix(value.size());
        return true;
    }
    bool SkipSpace() {
        const auto before = text.size();
        while (!text.empty() && Space(Peek())) text.remove_prefix(1);
        return text.size() != before;
    }
    std::string_view text;
};

void AppendUtf8(std::string& out, std::uint32_t c) {
    const auto byte = [&](std::uint32_t n) { out.push_back(static_cast<char>(n)); };
    if (c < 0x80) { byte(c); return; }
    if (c < 0x800) {
        byte(0xc0 | (c >> 6));
    } else {
        if (c < 0x10000) byte(0xe0 | (c >> 12));
        else { byte(0xf0 | (c >> 18)); byte(0x80 | ((c >> 12) & 0x3f)); }
        byte(0x80 | ((c >> 6) & 0x3f));
    }
    byte(0x80 | (c & 0x3f));
}

int JsonHexQuad(Cursor& in) {
    int value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const int digit = HexDigit(in.Peek());
        if (digit < 0) return -1;
        value = value * 16 + digit;
        in.text.remove_prefix(1);
    }
    return value;
}

bool JsonString(Cursor& in, std::string& decoded) {
    if (!in.Take('"')) return false;
    while (!in.text.empty()) {
        const char c = in.Peek();
        in.text.remove_prefix(1);
        if (c == '"') return true;
        if (static_cast<unsigned char>(c) < 0x20) return false;
        if (c != '\\') { decoded.push_back(c); continue; }
        const char escape = in.Peek();
        if (escape == '\0') return false;
        in.text.remove_prefix(1);
        switch (escape) {
        case '/': case '\\': case '"': decoded.push_back(escape); break;
        case 'b': decoded.push_back('\b'); break;
        case 'f': decoded.push_back('\f'); break;
        case 'n': decoded.push_back('\n'); break;
        case 'r': decoded.push_back('\r'); break;
        case 't': decoded.push_back('\t'); break;
        case 'u': {
            int code = JsonHexQuad(in);
            if (code < 0 || (code >= 0xdc00 && code <= 0xdfff)) return false;
            if (code >= 0xd800 && code <= 0xdbff) {
                if (!in.Take("\\u")) return false;
                const int low = JsonHexQuad(in);
                if (low < 0xdc00 || low > 0xdfff) return false;
                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
            }
            AppendUtf8(decoded, static_cast<std::uint32_t>(code));
            break;
        }
        default: return false;
        }
    }
    return false;
}

bool JsonNumber(Cursor& in) {
    const auto digits = [&] {
        if (!Digit(in.Peek())) return false;
        while (Digit(in.Peek())) in.text.remove_prefix(1);
        return true;
    };
    in.Take('-');
    if (!in.Take('0') && !digits()) return false;
    if (in.Take('.') && !digits()) return false;
    if (in.Take('e') || in.Take('E')) {
        if (!in.Take('+')) in.Take('-');
        if (!digits()) return false;
    }
    return true;
}

bool JsonValue(Cursor& in, unsigned depth) {
    if (depth > kMaxDepth) return false;
    in.SkipSpace();
    const bool object = in.Take('{');
    if (object || in.Take('[')) {
        const char close = object ? '}' : ']';
        std::set<std::string> keys;
        in.SkipSpace();
        if (in.Take(close)) return true;
        do {
            in.SkipSpace();
            if (object) {
                std::string key;
                if (!JsonString(in, key) || !keys.insert(std::move(key)).second) return false;
                in.SkipSpace();
                if (!in.Take(':')) return false;
            }
            if (!JsonValue(in, depth + 1)) return false;
            in.SkipSpace();
            if (in.Take(close)) return true;
        } while (in.Take(','));
        return false;
    }
    if (in.Peek() == '"') {
        std::string ignored;
        return JsonString(in, ignored);
    }
    return in.Take("true") || in.Take("false") || in.Take("null") || JsonNumber(in);
}

bool StrictJson(std::string_view bytes) {
    Cursor in(bytes);
    if (!JsonValue(in, 0)) return false;
    in.SkipSpace();
    return in.text.empty();
}

std::string_view XmlName(Cursor& in) {
    const auto start = [](char c) { return Alpha(c) || c == '_' || c == ':'; };
    if (!start(in.Peek())) return {};
    const auto original = in.text;
    do { in.text.remove_prefix(1); }
    while (start(in.Peek()) || Digit(in.Peek()) || in.Peek() == '.' || in.Peek() == '-');
    return original.substr(0, original.size() - in.text.size());
}

bool XmlEntity(Cursor& in) {
    const auto end = in.text.find(';');
    if (end == std::string_view::npos || end > 12) return false;
    auto name = in.text.substr(0, end);
    in.text.remove_prefix(end + 1);
    if (name == "amp" || name == "lt" || name == "gt" || name == "apos" || name == "quot") return true;
    if (name.empty() || name.front() != '#') return false;
    name.remove_prefix(1);
    int base = 10;
    if (!name.empty() && name.front() == 'x') { name.remove_prefix(1); base = 16; }
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(name.data(), name.data() + name.size(), value, base);
    return parsed.ec == std::errc() && parsed.ptr == name.data() + name.size() && XmlCharacter(value);
}

bool XmlComment(Cursor& in) {
    const auto end = in.text.find("--");
    if (end == std::string_view::npos || in.text.substr(end, 3) != "-->") return false;
    in.text.remove_prefix(end + 3);
    return true;
}

bool XmlAttribute(Cursor& in) {
    in.SkipSpace();
    if (!in.Take('=')) return false;
    in.SkipSpace();
    const char quote = in.Peek();
    if (quote != '\'' && quote != '"') return false;
    in.text.remove_prefix(1);
    while (!in.text.empty() && in.Peek() != quote) {
        if (in.Peek() == '<') return false;
        if (in.Take('&')) {
            if (!XmlEntity(in)) return false;
        } else in.text.remove_prefix(1);
    }
    return in.Take(quote);
}

bool XmlElement(Cursor& in, unsigned depth) {
    if (depth > kMaxDepth || !in.Take('<')) return false;
    const auto name = XmlName(in);
    if (name.empty()) return false;
    std::set<std::string_view> attributes;
    for (;;) {
        const bool spaced = in.SkipSpace();
        if (in.Take("/>")) return true;
        if (in.Take('>')) break;
        if (!spaced) return false;
        auto attribute = XmlName(in);
        if (attribute.empty() || !attributes.insert(attribute).second || !XmlAttribute(in)) return false;
    }
    while (!in.text.empty()) {
        if (in.Take("</")) {
            if (XmlName(in) != name) return false;
            in.SkipSpace();
            return in.Take('>');
        }
        if (in.Take("<!--")) {
            if (!XmlComment(in)) return false;
        } else if (in.Take("<![CDATA[")) {
            const auto end = in.text.find("]]>");
            if (end == std::string_view::npos) return false;
            in.text.remove_prefix(end + 3);
        } else if (in.Peek() == '<') {
            if (!XmlElement(in, depth + 1)) return false;
        } else if (in.Take('&')) {
            if (!XmlEntity(in)) return false;
        } else {
            if (in.text.substr(0, 3) == "]]>") return false;
            in.text.remove_prefix(1);
        }
    }
    return false;
}

bool StrictXml(std::string_view bytes) {
    Cursor in(bytes);
    if (in.Take("<?xml")) {
        if (!in.SkipSpace() || !in.Take("version")) return false;
        const auto literal = [&](std::string_view wanted) {
            in.SkipSpace();
            if (!in.Take('=')) return false;
            in.SkipSpace();
            const auto quote = in.Peek();
            return (quote == '"' || quote == '\'') && in.Take(quote) && in.Take(wanted) && in.Take(quote);
        };
        if (!literal("1.0")) return false;
        if (in.SkipSpace() && in.Take("encoding") && !literal("UTF-8")) return false;
        in.SkipSpace();
        if (!in.Take("?>")) return false;
    }
    const auto surrounding = [&] {
        in.SkipSpace();
        while (in.Take("<!--")) {
            if (!XmlComment(in)) return false;
            in.SkipSpace();
        }
        return true;
    };
    return surrounding() && XmlElement(in, 0) && surrounding() && in.text.empty();
}

std::string_view NextLine(std::string_view& text) {
    const auto end = text.find('\n');
    auto line = text.substr(0, end);
    text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    return line;
}

bool TextKey(std::string_view key) {
    return !key.empty() && key.size() <= 128 && std::all_of(key.begin(), key.end(), [](char c) {
        return Alpha(c) || Digit(c) || c == '_' || c == '-' || c == '.';
    });
}

bool StrictProperties(std::string_view bytes) {
    std::set<std::string_view> sections, keys;
    bool saw_pair = false;
    while (!bytes.empty()) {
        auto line = Trim(NextLine(bytes));
        if (line.empty() || line.front() == '#' || line.front() == ';') continue;
        if (line.size() > 4096 || line.find('\r') != std::string_view::npos || line.back() == '\\') return false;
        if (line.front() == '[') {
            if (line.back() != ']' || line.size() < 3) return false;
            const auto section = line.substr(1, line.size() - 2);
            if (!TextKey(section) || !sections.insert(section).second) return false;
            keys.clear();
            continue;
        }
        const auto equals = line.find('=');
        if (equals == std::string_view::npos) return false;
        const auto key = Trim(line.substr(0, equals));
        if (!TextKey(key) || !keys.insert(key).second) return false;
        saw_pair = true;
    }
    return saw_pair;
}

struct YamlLine { std::size_t indent; std::string_view value; };

bool YamlScalar(std::string_view value) {
    if (value.empty()) return false;
    if (value.front() == '"' || value.front() == '[' || value.front() == '{') return StrictJson(value);
    if (value.front() == '\'') {
        value.remove_prefix(1);
        if (value.empty() || value.back() != '\'') return false;
        value.remove_suffix(1);
        for (std::size_t i = 0; i < value.size(); ++i)
            if (value[i] == '\'' && (++i == value.size() || value[i] != '\'')) return false;
        return true;
    }
    return value.find_first_of("!&*{}[]%@\x60>|\"'") == std::string_view::npos &&
        value.back() != ':' && value.find(": ") == std::string_view::npos && value != "---" && value != "...";
}

bool YamlBlock(const std::vector<YamlLine>& lines, std::size_t& index, unsigned depth) {
    if (depth > kMaxDepth) return false;
    const auto indent = lines[index].indent;
    const auto sequence = [](std::string_view value) { return value == "-" || value.substr(0, 2) == "- "; };
    const bool list = sequence(lines[index].value);
    std::set<std::string_view> keys;
    while (index < lines.size() && lines[index].indent == indent) {
        auto value = lines[index++].value;
        if (sequence(value) != list) return false;
        if (list) value = Trim(value.substr(1));
        else {
            const auto colon = value.find(':');
            if (colon == std::string_view::npos || (colon + 1 < value.size() && value[colon + 1] != ' ')) return false;
            const auto key = value.substr(0, colon);
            if (!TextKey(key) || !keys.insert(key).second) return false;
            value = Trim(value.substr(colon + 1));
        }
        if (index < lines.size() && lines[index].indent > indent) {
            if (!value.empty() || !YamlBlock(lines, index, depth + 1)) return false;
        } else if (!value.empty() && !YamlScalar(value)) return false;
    }
    return true;
}

bool StrictYaml(std::string_view bytes) {
    const auto trimmed = Trim(bytes);
    if (!trimmed.empty() && (trimmed.front() == '{' || trimmed.front() == '[')) return StrictJson(trimmed);
    std::vector<YamlLine> lines;
    while (!bytes.empty()) {
        auto line = NextLine(bytes);
        const auto indent = line.find_first_not_of(' ');
        if (indent == std::string_view::npos) continue;
        line.remove_prefix(indent);
        if (line.front() == '#') continue;
        if (line.find_first_of("\t\r") != std::string_view::npos || indent > 128 || line.size() > 4096) return false;
        // A plain inline comment begins after whitespace. Quoted/flow values
        // are parsed as a whole so a marker within their data remains literal.
        const auto comment = line.find(" #");
        if (comment != std::string_view::npos && line.substr(0, comment).find_first_of("\"'[{") == std::string_view::npos)
            line = line.substr(0, comment);
        line = Trim(line);
        if (!line.empty()) lines.push_back({indent, line});
    }
    std::size_t index = 0;
    return !lines.empty() && lines.front().indent == 0 && YamlBlock(lines, index, 0) && index == lines.size();
}

enum class Format { Invalid, Json, Yaml, Xml, Properties };
Format ConfigFormat(std::string_view path) {
    const auto dot = path.rfind('.');
    if (dot == std::string_view::npos) return Format::Invalid;
    const auto extension = files::AsciiLower(path.substr(dot));
    if (extension == ".json") return Format::Json;
    if (extension == ".yaml" || extension == ".yml") return Format::Yaml;
    if (extension == ".xml") return Format::Xml;
    if (extension == ".ini" || extension == ".conf") return Format::Properties;
    return Format::Invalid;
}

}  // namespace

namespace detail {
bool ValidBusinessText(std::string_view bytes) { return ValidText(bytes); }
bool ValidBusinessPathFormat(std::string_view path) { return ConfigFormat(path) != Format::Invalid; }
}  // namespace detail

bool ValidateBusinessContent(std::string_view path, std::string_view bytes) {
    if (bytes.empty() || bytes.size() > kBusinessConfigLimit || !ValidText(bytes)) return false;
    switch (ConfigFormat(path)) {
    case Format::Json: return StrictJson(bytes);
    case Format::Yaml: return StrictYaml(bytes);
    case Format::Xml: return StrictXml(bytes);
    case Format::Properties: return StrictProperties(bytes);
    case Format::Invalid: return false;
    }
    return false;
}

}  // namespace device_agent::terminal_config
