#pragma once

// High-level wrappers for Bambu's cloud auth endpoints.
//
// Studio drives the interactive sign-in through its own wxWebView /
// system-browser flow and hands the resulting tokens back via
// `bambu_network_change_user` (see Agent::apply_login_info). On our
// side we need:
//   * a ticket->token exchange (for the "system browser" callback),
//   * a refresh_token rotation (to keep the session alive),
//   * a profile fetch (uid / nickname / avatar), and
//   * a cloud logout revoke when Studio passes request=true.
// The global host is `api.bambulab.com`, with a CN mirror at
// `api.bambulab.cn`.

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace obn::cloud {

struct AuthResult {
    bool        ok           = false;
    long        http_status  = 0;
    std::string raw_body;       // server response body (verbatim); we keep it so
                                // Studio-side code that expects the JSON shape
                                // of "login_info" gets the real thing.
    std::string access_token;
    std::string refresh_token;
    long        expires_in         = 0; // seconds until access_token dies, as reported
    long        refresh_expires_in = 0; // seconds until refresh_token dies, as reported
    std::string login_type;      // "", "verifyCode", "tfa"
    std::string tfa_key;         // present when login_type == "tfa"
    std::string error_message;   // human-readable; populated on !ok
};

struct ProfileResult {
    bool        ok           = false;
    long        http_status  = 0;
    std::string raw_body;
    std::string user_id;
    std::string user_name;
    std::string nick_name;
    std::string avatar;
    std::string account;    // email
    bool        firmware_beta_open = false; // setting.isFirmwareBetaOpen
    std::string error_message;
};

// Endpoint host helpers. `region` is "CN" or anything else (global).
//   api_host  -> REST API base, e.g. "https://api.bambulab.com" (no slash).
//   web_host  -> portal base Studio injects into wxWebView, e.g.
//                "https://bambulab.com/" (WITH trailing slash). Studio
//                concatenates different suffixes onto this base
//                ("/sign-in", "api/sign-in/ticket?..." without a leading
//                slash, "/<lang>/sign-in"). The trailing slash on our side
//                is mandatory - otherwise "host + api/..." produces
//                "bambulab.comapi/..." and DNS fails.
std::string api_host(const std::string& region);
std::string web_host(const std::string& region);

// Compile-time OS identity of the host ("windows" / "macos" / "linux"). This
// is what X-BBL-OS-Type reports unless config::os_override overrides it. The
// cloud binds the app leaf to a platform: POST /my/task and POST /user/ttcode
// accept the PoP only when X-BBL-OS-Type matches the leaf's platform, so a
// cross-platform leaf needs os_override (research/06.06-cloud-rest.md,
// research/10.02-secrets.md).
const char* os_type();

// Real OS version string of the host, best-effort and purely informational
// (X-BBL-OS-Version is not checked by the cloud). Empty if it cannot be read.
std::string os_version();

// X-BBL-Executable-info value. Always {"verify_result":"0"}: the cloud accepts
// a verify_result that is a non-negative integer string and ignores every other
// field as long as no non-stock serial_number is present, so sending no
// serial_number is accepted on every leaf and platform
// (research/06.06-cloud-rest.md#x-bbl-executable-info).
const char* executable_info();

// Shared X-BBL headers captured from the stock plugin. Most endpoints ignore
// them, but POST /my/task and POST /iot-service/api/user/ttcode enforce
// X-BBL-Client-Name (must be "BambuStudio"; see config::client_name), and
// accept the PoP from obn::signing::add_pop_headers() only when X-BBL-OS-Type
// matches the app leaf's platform (config::os_override overrides it).
std::map<std::string, std::string> bbl_headers(const std::string& access_token,
                                               const std::string& user_id);

// Ticket-exchange: the "system browser" / wxWebView login lands on the
// local HTTP server Studio stands up and hands us a short-lived
// `ticket`. We POST it to /v1/user-service/user/ticket/<TICKET> (the
// body is ignored) and the server replies with accessToken /
// refreshToken. On success the populated AuthResult's raw_body is the
// JSON Studio feeds back into `bambu_network_change_user`.
AuthResult login_with_ticket(const std::string& region,
                             const std::string& ticket);

// Stock: POST …/user/refreshtoken with Authorization: Bearer <access>
// and body {"refreshToken":"<refresh>"}.
AuthResult refresh_token(const std::string& region,
                         const std::string& access_token,
                         const std::string& refresh_token);

ProfileResult get_profile(const std::string& region,
                          const std::string& access_token);

// Cloud session revoke for `bambu_network_user_logout(..., request=true)`.
// Stock: POST /v1/user-service/my/logout with Bearer + body
// `{"refreshtoken":""}` (lowercase key; empty string even when a refresh
// token is cached). Returns true on HTTP 2xx or when there is nothing to
// revoke (empty access_token).
bool logout(const std::string& region,
            const std::string& access_token,
            const std::string& refresh_token);

} // namespace obn::cloud
