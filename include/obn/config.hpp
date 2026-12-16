#pragma once

// User-editable settings in <config_dir>/obn.conf (INI-like key = value).
// Loaded once from bambu_network_create_agent(log_dir). Environment
// variables override individual keys where documented (see log.hpp).

#include <string>

namespace obn::config {

inline constexpr const char* kConfigFileName = "obn.conf";

// Idle device-panel JPEG (MediaPlayCtrl downloads this slot).
inline constexpr const char* kCameraPreviewMemPath = "mem:/26";

// How start_local_print_with_record / start_print deliver the job; the
// per-entry route lists live in obn/print_route.hpp.
// Orthogonal to block_cloud (background MQTT/REST).
enum class CloudPrintMode {
    CloudOnly,    // always a cloud print: LAN copy + record, else full upload (default)
    TryLanFirst,  // local print, then full cloud upload
    LanOnly,      // local print only; never uploads the model
    // Per job: CloudOnly when the .3mf carries a MakerWorld DesignModelId,
    // LanOnly otherwise.
    CloudForMakerWorldOnly,
};

struct Settings {
    // Logging (empty string = use built-in default for that key)
    std::string log_level;
    std::string log_stderr;
    std::string log_to_file;
    std::string log_file;

    // Cloud endpoints (per region; empty value falls back to production default)
    std::string cloud_global_api_host;
    std::string cloud_global_web_host;
    std::string cloud_global_mqtt_host;
    std::string cloud_cn_api_host;
    std::string cloud_cn_web_host;
    std::string cloud_cn_mqtt_host;

    // LAN / cloud networking
    bool lan_tls_skip_verify      = false;
    int  cloud_mqtt_port          = 8883;
    bool block_cloud              = true;

    // Print delivery for cloud-facing ABIs (see CloudPrintMode)
    CloudPrintMode cloud_print    = CloudPrintMode::CloudOnly;

    // Hybrid cloud print (LanRecord route): stop after registering the
    // ftp:// copy instead of also uploading the full model to S3. Not every
    // printer / firmware prints from an ftp:// dispatch.
    bool slim_cloud               = false;

    // When true, get_user_tasks returns an empty history envelope.
    bool cloud_hide_history       = false;

    // Ask each freshly subscribed cloud device for a full status snapshot
    // (pushing.pushall) once per session instead of waiting for the printer
    // to volunteer telemetry.
    bool cloud_pushall_on_connect = true;

    // Print behavior overrides
    bool force_timelapse_external = false;

    // File transfer
    bool force_ftps               = false;

    // Device panel: static "Printer Preview" JPEG (kCameraPreviewMemPath).
    bool disable_camera_preview      = false;

    // get_camera_url for a cloud-bound printer: prefer the LAN URL
    // (RTSP(S) / :6000) when the printer's video port answers a short TCP
    // probe; fall back to TUTK if LAN is down or LAN liveview is off and
    // credentials can be minted.
    // Off by default, matching the stock plugin.
    bool prefer_lan_over_tutk        = false;

    // MQTT connection persistence: Orca Slicer unconditionally tears down
    // and re-establishes the MQTT session after every print job, causing a
    // 5-30s reconnection delay.  Enabled by default to work around this.
    bool mqtt_keep_connection        = true;

    // Replace the LAN IP reported by the printer in push_status with the
    // IP used in connect_printer.  Needed for NAT / port-forwarding setups
    // where the printer advertises its internal LAN address but the slicer
    // must reach it via a different (public) IP.
    bool override_lan_ip             = false;

    // MQTT push_status patches (all off by default)
    bool patch_mqtt_home_flag        = false;
    bool patch_mqtt_ipcam_file       = false;
    bool patch_mqtt_internal_storage = false;
    bool filter_mqtt_hms_65543       = false;

    // Slicer signing key and app-cert provisioning files.
    // Empty = look for the corresponding file in config_dir:
    //   slicer_key_pem  -> slicer_key.pem
    //   slicer_cert_pem -> slicer_cert.pem   (app cert chain; MQTT/HTTP cert_id
    //                                         is derived from the leaf)
    //   slicer_crl_pem  -> slicer_crl.pem    (app CRL for app_cert_install)
    std::string slicer_key_pem;
    std::string slicer_cert_pem;
    std::string slicer_crl_pem;

    // Value sent in the `X-BBL-Client-Name` HTTP header on cloud REST calls.
    // The MakerWorld `POST /my/task` endpoint authorizes access to the
    // uploaded print content ONLY for the stock client name "BambuStudio";
    // any other value is rejected with HTTP 403 ("no access rights to the
    // content"), which blocks cloud printing and "local print with record".
    // Empty = honest default "OpenBambooNetworking" (cloud /my/task will 403).
    // Set to "BambuStudio" to make cloud printing work by presenting the
    // stock client identity.
    std::string client_name;

    // Overrides X-BBL-OS-Type / X-BBL-Agent-OS-Type on cloud API calls. Empty
    // = report the host OS honestly ("windows" / "linux" / "macos"). The cloud
    // binds the app leaf to a platform and rejects the PoP on POST /my/task and
    // POST /user/ttcode when X-BBL-OS-Type does not match, so set this to the
    // leaf's platform when using a cross-platform leaf (e.g. "windows" with a
    // Windows leaf on Linux). Any string is sent verbatim; correctness is the
    // user's responsibility. Does not affect X-BBL-OS-Version.
    std::string os_override;

    // BambuSource logging — propagated to libBambuSource via obn.env
    std::string bambusource_log_level;
    std::string bambusource_log_stderr;
    std::string bambusource_log_to_file;
    std::string bambusource_log_file;
};

// Parse "0"/"1"/"true"/"false"/"yes"/"no" (case-insensitive) into a bool.
// Returns `fallback` for unrecognised values.
bool truthy(const std::string& val, bool fallback = false);

// Load from <config_dir>/obn.conf; create a commented template if missing.
// Thread-safe; subsequent calls return the same cached Settings until
// load_or_create is called with a different non-empty directory.
Settings load_or_create(const std::string& config_dir);

// Parse an existing obn.conf without creating a template if absent.
// Returns default Settings when the file does not exist.
Settings load_if_exists(const std::string& config_dir);

// Valid only after load_or_create(); otherwise returns default Settings.
const Settings& current();

// The config_dir passed to the most recent load_or_create() call.
// All default file paths (key, cert, CRL, …) are relative to this.
const std::string& dir();

// Join `basename` onto the active config_dir() using the platform's native
// path separator (via std::filesystem). Returns "" when no config_dir has
// been set. Always use this for files living in the config directory instead
// of hand-concatenating "dir + \"/\" + name", which is not portable to
// Windows.
std::string path_in_dir(const std::string& basename);

// Resolve cloud endpoints for `region` ("CN"/"cn" = China, else global).
// Empty configured values fall back to production defaults.
std::string cloud_api_host_for(const Settings& s, const std::string& region);
std::string cloud_web_host_for(const Settings& s, const std::string& region);
std::string cloud_mqtt_host_for(const Settings& s, const std::string& region);

} // namespace obn::config
