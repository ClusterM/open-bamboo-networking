#include "obn/lan_tls.hpp"

#include "obn/config.hpp"
#include "obn/lan_tls_env.hpp"
#include "obn/log.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <vector>
#include <atomic>

#include <filesystem>

#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <cerrno>
#  include <dlfcn.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace obn::lan_tls {
namespace {

std::mutex g_mu;
std::string g_config_dir;
std::string g_ca_file;
std::unordered_map<std::string, std::string> g_ip_to_serial;
std::unordered_map<std::string, std::string> g_ip_to_peer_cert;
std::atomic<bool> g_skip_warn_logged{false};
bool g_force_ftps{false};
bool g_lan_tls_skip_verify{false};
bool g_disable_camera_preview{false};
std::string g_bs_log_level;
std::string g_bs_log_stderr;
std::string g_bs_log_to_file;
std::string g_bs_log_file;

#if defined(_WIN32)
bool set_env_var(const char* key, const char* value)
{
    if (!key) return false;
    if (!value) value = "";
    const bool ok = ::SetEnvironmentVariableA(key, value) != 0;
    (void)::_putenv_s(key, value); // best-effort CRT sync for legacy getenv callers
    return ok;
}
#else
bool set_env_var(const char* key, const char* value)
{
    if (!key) return false;
    if (!value) value = "";
    return ::setenv(key, value, /*overwrite=*/1) == 0;
}
#endif

const char* env_var_get_os(const char* key)
{
    if (!key || !*key) return nullptr;
#if defined(_WIN32)
    thread_local std::string buf;
    buf.assign(32768, '\0');
    const DWORD n = ::GetEnvironmentVariableA(
        key, buf.data(), static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) return nullptr;
    buf.resize(n);
    return buf.c_str();
#else
    const char* v = std::getenv(key);
    return (v && *v) ? v : nullptr;
#endif
}

bool is_lan_tls_ipc_key(const char* key)
{
    return key && std::strncmp(key, "OBN_LAN_TLS_", 12) == 0;
}

bool is_obn_ipc_env_key(const char* key)
{
    if (!key) return false;
    if (std::strcmp(key, kEnvForceFtps) == 0) return true;
    if (std::strcmp(key, kEnvSkipVerify) == 0) return true;
    if (std::strcmp(key, kEnvDisableCameraPreview) == 0) return true;
    if (std::strcmp(key, kEnvBsLogLevel) == 0) return true;
    if (std::strcmp(key, kEnvBsLogStderr) == 0) return true;
    if (std::strcmp(key, kEnvBsLogToFile) == 0) return true;
    if (std::strcmp(key, kEnvBsLogFile) == 0) return true;
    return is_lan_tls_ipc_key(key);
}

std::string config_dir_snapshot()
{
    std::lock_guard<std::mutex> lk(g_mu);
    return g_config_dir;
}

// Directory holding the shared object this code is linked into, absolute and
// symlink-resolved. Empty when the platform cannot tell us.
std::filesystem::path this_module_dir()
{
    static const std::filesystem::path cached = [] {
        std::filesystem::path self;
#if defined(_WIN32)
        HMODULE mod = nullptr;
        if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                     GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 reinterpret_cast<LPCWSTR>(&this_module_dir),
                                 &mod) &&
            mod) {
            std::wstring buf(MAX_PATH, L'\0');
            for (;;) {
                const DWORD n = ::GetModuleFileNameW(
                    mod, buf.data(), static_cast<DWORD>(buf.size()));
                if (n == 0) break;
                if (n < buf.size()) {
                    buf.resize(n);
                    self = buf;
                    break;
                }
                if (buf.size() >= 32768) break;
                buf.resize(buf.size() * 2);
            }
        }
#else
        Dl_info info{};
        if (::dladdr(reinterpret_cast<void*>(&this_module_dir), &info) &&
            info.dli_fname && *info.dli_fname) {
            self = info.dli_fname;
        }
#endif
        if (self.empty()) return std::filesystem::path{};
        std::error_code ec;
        const auto resolved = std::filesystem::weakly_canonical(self, ec);
        return (ec ? self : resolved).parent_path();
    }();
    return cached;
}

std::vector<std::filesystem::path> state_file_search_paths()
{
    std::vector<std::filesystem::path> out;
    auto add = [&](const std::filesystem::path& base) {
        if (base.empty()) return;
        out.push_back(base / kLanTlsStateFile);
    };
    if (const std::string cfg = config_dir_snapshot(); !cfg.empty()) add(cfg);
    if (const char* cfg = env_var_get_os(kEnvConfigDir)) add(cfg);
    // Last resort, for libBambuSource: it never receives set_config_dir, and on
    // Windows it may not see the process env the plugin wrote either. Both
    // libraries are installed into <config_dir>/plugins, so the config dir is
    // the parent of our own directory. The flat case is kept for unpacked
    // builds that keep obn.env next to the library.
    if (const std::filesystem::path self = this_module_dir(); !self.empty()) {
        add(self.parent_path());
        add(self);
    }
    return out;
}

bool apply_state_line(const std::string& line)
{
    if (line.empty() || line[0] == '#') return false;
    const auto eq = line.find('=');
    if (eq == std::string::npos || eq == 0) return false;
    const std::string key = line.substr(0, eq);
    const std::string val = line.substr(eq + 1);
    if (key.empty()) return false;
    if (key != kEnvConfigDir && !is_obn_ipc_env_key(key.c_str())) return false;
    // A value already in the environment (set by the user, or by the main
    // plugin in this process) is newer than the file.
    if (env_var_get_os(key.c_str())) return false;
    return set_env_var(key.c_str(), val.c_str());
}

#if !defined(_WIN32)
void restrict_user_readwrite(const std::filesystem::path& path)
{
    if (path.empty()) return;
    if (::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) {
        OBN_WARN("lan_tls: chmod(0600) failed on %s: %s",
                 path.c_str(), std::strerror(errno));
    }
}
#endif

void hydrate_env_from_state_file_once()
{
    // Log outside call_once: in libBambuSource the log threshold itself
    // reads OBN_* env through env_var_get and would re-enter this once.
    static std::once_flag once;
    static std::string    hydrated_from;
    bool                  first = false;
    std::call_once(once, [&first]() {
        first = true;
        for (const auto& path : state_file_search_paths()) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(path, ec)) continue;
            std::ifstream in(path);
            if (!in) continue;
            std::string line;
            while (std::getline(in, line)) {
                (void)apply_state_line(line);
            }
            hydrated_from = path.string();
            return;
        }
    });
    if (first && !hydrated_from.empty())
        OBN_INFO("lan_tls: hydrated env from %s", hydrated_from.c_str());
}

void write_state_file_locked()
{
    if (g_config_dir.empty()) return;
    namespace fs = std::filesystem;
    const fs::path out = fs::path(g_config_dir) / kLanTlsStateFile;
    const fs::path tmp = out.string() + ".tmp";
    std::ofstream f(tmp, std::ios::binary);
    if (!f) {
        OBN_WARN("lan_tls: cannot write %s", tmp.string().c_str());
        return;
    }
    f << "# Open Bamboo Networking LAN TLS IPC (auto-generated)\n";
    if (!g_ca_file.empty()) {
        f << kEnvCaFile << '=' << g_ca_file << '\n';
    }
    for (const auto& [ip, serial] : g_ip_to_serial) {
        if (serial.empty()) continue;
        f << env_key_for_ip(ip) << '=' << serial << '\n';
    }
    for (const auto& [ip, path] : g_ip_to_peer_cert) {
        if (path.empty()) continue;
        f << peer_env_key_for_ip(ip) << '=' << path << '\n';
    }
    f << kEnvForceFtps << '=' << (g_force_ftps ? '1' : '0') << '\n';
    f << kEnvSkipVerify << '=' << (g_lan_tls_skip_verify ? '1' : '0') << '\n';
    f << kEnvDisableCameraPreview << '='
      << (g_disable_camera_preview ? '1' : '0') << '\n';
    if (!g_bs_log_level.empty())
        f << kEnvBsLogLevel << '=' << g_bs_log_level << '\n';
    if (!g_bs_log_stderr.empty())
        f << kEnvBsLogStderr << '=' << g_bs_log_stderr << '\n';
    if (!g_bs_log_to_file.empty())
        f << kEnvBsLogToFile << '=' << g_bs_log_to_file << '\n';
    if (!g_bs_log_file.empty())
        f << kEnvBsLogFile << '=' << g_bs_log_file << '\n';
    if (!f) {
        OBN_WARN("lan_tls: write failed for %s", tmp.string().c_str());
        f.close();
        std::error_code rmec;
        fs::remove(tmp, rmec);
        return;
    }
    f.close();
    std::error_code ec;
#if defined(_WIN32)
    fs::remove(out, ec);
#endif
    fs::rename(tmp, out, ec);
    if (ec) {
        OBN_WARN("lan_tls: rename %s -> %s failed", tmp.string().c_str(),
                 out.string().c_str());
        std::error_code rmec;
        fs::remove(tmp, rmec);
        return;
    }
#if !defined(_WIN32)
    restrict_user_readwrite(out);
#endif
    OBN_TRACE("lan_tls: wrote %s", out.string().c_str());
}

void sync_ca_env_locked()
{
    if (g_ca_file.empty()) {
        (void)set_env_var(kEnvCaFile, "");
        return;
    }
    if (!set_env_var(kEnvCaFile, g_ca_file.c_str())) {
        OBN_WARN("lan_tls: setenv(%s) failed", kEnvCaFile);
    }
}

void sync_ip_env_locked(const std::string& ip, const std::string& serial)
{
    const std::string key = env_key_for_ip(ip);
    if (!set_env_var(key.c_str(), serial.c_str())) {
        OBN_WARN("lan_tls: setenv(%s) failed", key.c_str());
    }
}

void sync_peer_env_locked(const std::string& ip, const std::string& path)
{
    const std::string key = peer_env_key_for_ip(ip);
    if (!set_env_var(key.c_str(), path.c_str())) {
        OBN_WARN("lan_tls: setenv(%s) failed", key.c_str());
    }
}

void sync_registry_locked()
{
    sync_ca_env_locked();
    for (const auto& [ip, serial] : g_ip_to_serial) sync_ip_env_locked(ip, serial);
    for (const auto& [ip, path] : g_ip_to_peer_cert) sync_peer_env_locked(ip, path);
    write_state_file_locked();
}

void warn_skip_once()
{
    if (g_skip_warn_logged.exchange(true)) return;
    OBN_WARN("lan_tls_skip_verify / OBN_SKIP_TLS_VERIFY set — TLS verification "
             "disabled for printer (LAN) and cloud MQTT connections");
}

} // namespace

const char* env_var_get(const char* key)
{
    if (!key || !*key) return nullptr;
    if (const char* v = env_var_get_os(key)) return v;
    if (!is_obn_ipc_env_key(key)) return nullptr;
    hydrate_env_from_state_file_once();
    return env_var_get_os(key);
}

bool verify_enabled()
{
    if (skip_verify_from_env() || obn::config::current().lan_tls_skip_verify) {
        warn_skip_once();
        return false;
    }
    return true;
}

void registry_set_config_dir(const std::string& dir)
{
    std::lock_guard<std::mutex> lk(g_mu);
    if (g_config_dir == dir) return;
    g_config_dir = dir;
    if (!dir.empty()) {
        (void)set_env_var(kEnvConfigDir, dir.c_str());
    }
    sync_registry_locked();
    OBN_DEBUG("lan_tls: config_dir=%s", dir.c_str());
}

void registry_set_ca_file(const std::string& path)
{
    std::lock_guard<std::mutex> lk(g_mu);
    if (g_ca_file == path) return;
    g_ca_file = path;
    sync_ca_env_locked();
    write_state_file_locked();
    if (path.empty()) {
        OBN_WARN("lan_tls: ca_file empty (printer.cer missing?)");
    } else {
        OBN_INFO("lan_tls: ca_file=%s", path.c_str());
    }
}

void registry_put_ip_serial(const std::string& ip, const std::string& serial)
{
    if (ip.empty() || serial.empty()) return;
    std::lock_guard<std::mutex> lk(g_mu);
    const auto it = g_ip_to_serial.find(ip);
    if (it != g_ip_to_serial.end() && it->second == serial) return;
    g_ip_to_serial[ip] = serial;
    sync_ip_env_locked(ip, serial);
    write_state_file_locked();
    OBN_DEBUG("lan_tls: ip=%s serial=%s", ip.c_str(), serial.c_str());
}

void registry_set_peer_cert(const std::string& ip, const std::string& path)
{
    if (ip.empty()) return;
    std::lock_guard<std::mutex> lk(g_mu);
    if (path.empty()) {
        if (g_ip_to_peer_cert.erase(ip) == 0) return;
    } else {
        const auto it = g_ip_to_peer_cert.find(ip);
        if (it != g_ip_to_peer_cert.end() && it->second == path) return;
        g_ip_to_peer_cert[ip] = path;
    }
    sync_peer_env_locked(ip, path);
    write_state_file_locked();
    OBN_DEBUG("lan_tls: ip=%s peer_cert=%s", ip.c_str(), path.c_str());
}

bool configure_lan_ssl_verify(SSL_CTX*           ctx,
                              const std::string& ca_file,
                              const std::string& peer_cert_file,
                              std::string*       err)
{
    if (!ctx) {
        if (err) *err = "null SSL_CTX";
        return false;
    }
    if (ca_file.empty()) {
        if (err) *err = "empty ca_file";
        return false;
    }
    if (::SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
        if (err) *err = "load_verify_locations(ca)";
        return false;
    }
    if (!peer_cert_file.empty()) {
        if (::SSL_CTX_load_verify_locations(ctx, peer_cert_file.c_str(), nullptr) != 1) {
            if (err) *err = "load_verify_locations(peer)";
            return false;
        }
    }
    if (X509_VERIFY_PARAM* vpm = ::SSL_CTX_get0_param(ctx)) {
        const unsigned long flags = ::X509_VERIFY_PARAM_get_flags(vpm);
        ::X509_VERIFY_PARAM_set_flags(vpm, flags | X509_V_FLAG_PARTIAL_CHAIN);

        // Printer leaves are CN=<serial> with no subjectAltName at all
        // (research/06-channels.md), and OpenSSL 4.1 stopped consulting the
        // subject DN when the certificate has no SAN of the requested type,
        // which broke every LAN TLS path (#157). Ask for the CN explicitly.
        // Not version-gated: for a SAN-less certificate this is what the
        // default did on 3.x anyway, and CI only ever builds against 3.x.
        const unsigned int host_flags = ::X509_VERIFY_PARAM_get_hostflags(vpm);
        ::X509_VERIFY_PARAM_set_hostflags(
            vpm, host_flags | X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT);
    }
    ::SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    return true;
}

std::string read_pem_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::string merged_trust_bundle_path(const std::string& ca_file,
                                     const std::string& peer_cert_file)
{
    if (peer_cert_file.empty()) return ca_file;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(ca_file, ec)
        || !std::filesystem::is_regular_file(peer_cert_file, ec)) {
        return ca_file;
    }
    const std::string ca   = read_pem_file(ca_file);
    const std::string peer = read_pem_file(peer_cert_file);
    if (ca.empty() || peer.empty()) return ca_file;

    std::ostringstream name;
    name << "obn-trust-"
#if !defined(_WIN32)
         << ::getpid() << '-'
#endif
         << std::chrono::steady_clock::now().time_since_epoch().count() << ".pem";
#if defined(__ANDROID__)
    // libc++ falls back to /data/local/tmp, which apps cannot write: without
    // TMPDIR use the config dir.
    const char* tmpdir = std::getenv("TMPDIR");
    std::filesystem::path tmp = (tmpdir && *tmpdir) ? std::filesystem::path(tmpdir)
                                                    : std::filesystem::path(config_dir_snapshot());
#else
    std::filesystem::path tmp = std::filesystem::temp_directory_path(ec);
#endif
    std::filesystem::path out = tmp / name.str();
    if (out.empty()) return ca_file;

    std::ofstream f(out, std::ios::binary);
    if (!f) return ca_file;
    f << ca;
    if (!ca.empty() && ca.back() != '\n') f << '\n';
    f << peer;
    if (!peer.empty() && peer.back() != '\n') f << '\n';
    if (!f) return ca_file;
    return out.string();
}

std::string registry_ca_file()
{
    std::lock_guard<std::mutex> lk(g_mu);
    return g_ca_file;
}

std::optional<std::string> registry_lookup_serial(const std::string& ip)
{
    std::lock_guard<std::mutex> lk(g_mu);
    auto it = g_ip_to_serial.find(ip);
    if (it == g_ip_to_serial.end()) return std::nullopt;
    return it->second;
}

const char* resolve_lan_ca_file()
{
    return env_var_get(kEnvCaFile);
}

const char* resolve_lan_peer_cert(const char* ip, const char* /*serial*/)
{
    return peer_cert_path_for_ip(ip);
}

void propagate_cross_so_env(const obn::config::Settings& cfg)
{
    // libBambuSource has its own config.cpp; mirror flags into obn.env
    // (primary IPC on Windows) and process env (best-effort within this load).
    std::lock_guard<std::mutex> lk(g_mu);
    g_force_ftps              = cfg.force_ftps;
    g_lan_tls_skip_verify     = cfg.lan_tls_skip_verify;
    g_disable_camera_preview  = cfg.disable_camera_preview;
    g_bs_log_level            = cfg.bambusource_log_level;
    g_bs_log_stderr           = cfg.bambusource_log_stderr;
    g_bs_log_to_file          = cfg.bambusource_log_to_file;
    g_bs_log_file             = cfg.bambusource_log_file;
    (void)set_env_var(kEnvForceFtps, cfg.force_ftps ? "1" : "0");
    (void)set_env_var(kEnvSkipVerify, cfg.lan_tls_skip_verify ? "1" : "0");
    (void)set_env_var(kEnvDisableCameraPreview,
                      cfg.disable_camera_preview ? "1" : "0");
    if (!g_bs_log_level.empty())
        (void)set_env_var(kEnvBsLogLevel, g_bs_log_level.c_str());
    if (!g_bs_log_stderr.empty())
        (void)set_env_var(kEnvBsLogStderr, g_bs_log_stderr.c_str());
    if (!g_bs_log_to_file.empty())
        (void)set_env_var(kEnvBsLogToFile, g_bs_log_to_file.c_str());
    if (!g_bs_log_file.empty())
        (void)set_env_var(kEnvBsLogFile, g_bs_log_file.c_str());
    if (cfg.lan_tls_skip_verify) warn_skip_once();
    write_state_file_locked();
}

} // namespace obn::lan_tls
