#include "TutkSession.hpp"
#include <utility>

namespace obn::camera {
namespace {

// Decode URI query values once. A literal '+' is not a form-space here.
bool decode_query_value(std::string& value)
{
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string decoded;
    decoded.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        char c = value[i];
        if (c == '%') {
            if (i + 2 >= value.size()) return false;
            const int hi = hex(value[i + 1]), lo = hex(value[i + 2]);
            if (hi < 0 || lo < 0) return false;
            c = static_cast<char>((hi << 4) | lo);
            i += 2;
        }
        // The transport passes these values to C-string APIs.
        if (c == '\0') return false;
        decoded += c;
    }
    value = std::move(decoded);
    return true;
}

// Value of `key` in a query string, matched only at a parameter boundary so
// "key" does not match inside "authkey=".
std::string query_param(const std::string& query, const std::string& key)
{
    const std::string needle = key + "=";
    size_t pos = 0;
    for (;;) {
        pos = query.find(needle, pos);
        if (pos == std::string::npos) return {};
        if (pos == 0 || query[pos - 1] == '&') break;
        pos += 1;
    }
    pos += needle.size();
    auto end = query.find('&', pos);
    return end == std::string::npos ? query.substr(pos) : query.substr(pos, end - pos);
}

} // namespace

bool parse_tutk_url(const std::string& url, tutk::TutkSessionParams& p)
{
    const std::string scheme = "bambu://";
    if (url.compare(0, scheme.size(), scheme) != 0) return false;
    auto q = url.find('?');
    if (q == std::string::npos) return false;
    const std::string query = url.substr(q + 1);

    p.uid      = query_param(query, "uid");
    p.passwd   = query_param(query, "passwd");
    p.authkey  = query_param(query, "authkey");
    p.region   = query_param(query, "region");
    p.relay_id = query_param(query, "channel");
    if (!decode_query_value(p.uid) || !decode_query_value(p.passwd) ||
        !decode_query_value(p.authkey) || !decode_query_value(p.region) ||
        !decode_query_value(p.relay_id)) return false;
    if (p.uid.empty() || p.passwd.empty()) return false;

    for (char& c : p.uid)
        if (c >= 'a' && c <= 'z') c -= 0x20;
    if (p.region != "cn" && p.region != "eu") p.region = "us";
    if (p.relay_id.empty()) p.relay_id = p.uid;
    return true;
}

} // namespace obn::camera
