#include "camera/TutkCameraSource.hpp"
#include "obn/camera_url.hpp"
#include <cstdio>
#include <string>

#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)
int main() {
    using namespace obn::camera;
    tutk::TutkSessionParams p;
    const std::string uid = "ABCDEFGHIJKLMNOPQRST";
    CHECK(parse_tutk_url(build_tutk_url(uid, "abcdefgh", "plain123", "eu"), p));
    CHECK(p.uid == uid && p.passwd == "plain123" && p.region == "eu" && p.relay_id == uid);
    // Synthetic values only. The builder escapes these URI characters.
    for (const auto& password : {"a+b/c=d", "a&b?c#d", "a%b", "%2F", "a b"}) {
        CHECK(parse_tutk_url(build_tutk_url(uid, "a+b/c=d&", password, "eu"), p));
        CHECK(p.passwd == password);
        CHECK(p.authkey == "a+b/c=d&");
    }
    CHECK(parse_tutk_url("bambu:///tutk?uid=abcdefghijklmnopqrst&passwd=a+b&channel=relay%2Btest", p));
    CHECK(p.uid == uid && p.passwd == "a+b" && p.relay_id == "relay+test");
    CHECK(parse_tutk_url("bambu:///tutk?uid=ABCDEFGHIJKLMNOPQRST&authkey=x&passwd=x%2fy&region=cn", p));
    CHECK(p.passwd == "x/y" && p.region == "cn");
    for (const auto& password : {"%", "%0", "%GG", "%00"})
        CHECK(!parse_tutk_url("bambu:///tutk?uid=ABCDEFGHIJKLMNOPQRST&passwd=" + std::string(password), p));
    for (const auto& field : {"uid", "passwd", "authkey", "region", "channel"}) {
        const std::string bad = "bambu:///tutk?" + std::string(field) +
            "=%00&uid=ABCDEFGHIJKLMNOPQRST&passwd=test";
        CHECK(!parse_tutk_url(bad, p));
    }
    CHECK(!parse_tutk_url("bambu:///tutk?uid=ABCDEFGHIJKLMNOPQRST&passwd=" + std::string("a\0b", 3), p));
    CHECK(!parse_tutk_url("bambu:///tutk?uid=ABCDEFGHIJKLMNOPQRST", p));
    CHECK(!parse_tutk_url("bambu:///tutk?passwd=test", p));
    std::puts("tutk_url_test: OK");
}
