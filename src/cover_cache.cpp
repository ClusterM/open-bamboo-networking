#include "obn/cover_cache.hpp"

#include "obn/ftps.hpp"
#include "obn/log.hpp"
#include "obn/tunnel_upload.hpp"
#include "obn/zip_read.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

namespace obn::cover_cache {

namespace {

std::uint32_t fnv1a_32(const std::string& s)
{
    std::uint32_t h = 2166136261u;
    for (unsigned char c : s) { h ^= c; h *= 16777619u; }
    return h;
}

std::mutex                      g_inflight_mu;
std::unordered_set<std::string> g_inflight;

using SteadyClock = std::chrono::steady_clock;
constexpr auto kNegCacheTimeout = std::chrono::seconds(60);

std::unordered_map<std::string, SteadyClock::time_point> g_neg_cache;

// Jobs every source answered for without an image: the same file would
// give the same answer, so they are not fetched again this session.
std::unordered_set<std::string> g_missed;

// Printers whose :6000 did not complete a file-service login. A failed
// login holds the connection for its whole timeout, and on a printer whose
// :6000 is busy or is not the file service that connection can keep the
// camera out; one failure ends :6000 cover fetches for the session.
std::unordered_set<std::string> g_tunnel_down;

// :6000 TLS plus the file-service login, all together. A healthy printer
// answers in well under a second.
constexpr int kTunnelHandshakeMs = 5000;

// FTPS: the plate image sits near the start of a Studio .3mf, a few tens
// of KB in. The limits bound the download for archives laid out otherwise.
constexpr std::size_t kFtpsMaxDownload = std::size_t{4} << 20;
constexpr int         kFtpsControlTimeoutS = 10;
constexpr int         kFtpsDataTimeoutS    = 15;

#ifdef OBN_TESTING
int g_tunnel_dials = 0;
#endif

// Bounds how long another job of the same name and plate gets a staged image.
constexpr auto kStagedMaxAge = std::chrono::hours(3);

// Plate PNGs are tens of KB; the cap keeps an odd archive from pinning memory.
constexpr std::size_t kMaxLocalThumbnailBytes = std::size_t{4} << 20;

struct StagedCover {
    std::vector<std::uint8_t> png;
    std::string               source;  // "<3mf>#<entry>", for the log
    SteadyClock::time_point   staged_at;
};

// Not used up when written: the project_file ack (task_id "0") fetches its
// own cover file before the job's task_id is reported.
std::mutex                                   g_staged_mu;
std::unordered_map<std::string, StagedCover> g_staged;

std::string staged_key(const std::string& dev_id,
                       const std::string& subtask_name,
                       int                plate_idx)
{
    return dev_id + "\x01" + subtask_name + "\x01" +
           std::to_string(plate_idx > 0 ? plate_idx : 1);
}

std::string inflight_key(const std::string& name, int plate, const std::string& version)
{
    return std::to_string(plate) + "\x01" + name + "\x01" + version;
}

bool claim_inflight(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    return g_inflight.insert(key).second;
}

void release_inflight(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    g_inflight.erase(key);
}

bool write_atomic(const fs::path& final_path,
                  const std::vector<std::uint8_t>& bytes)
{
    fs::path tmp = final_path;
    tmp += ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        f.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
        if (!f) return false;
    }
    std::error_code ec;
    fs::rename(tmp, final_path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

void mark_neg_cache(const std::string& key)
{
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    g_neg_cache[key] = SteadyClock::now();
}

bool is_neg_cached(const std::string& key)
{
    auto it = g_neg_cache.find(key);
    if (it == g_neg_cache.end()) return false;
    if (SteadyClock::now() - it->second >= kNegCacheTimeout) {
        g_neg_cache.erase(it);
        return false;
    }
    return true;
}

// True when a staged image became the cover.
bool write_staged(const std::string& dev_id,
                  const std::string& subtask_name,
                  int                plate_idx,
                  const std::string& version)
{
    StagedCover staged;
    {
        std::lock_guard<std::mutex> lk(g_staged_mu);
        const auto it = g_staged.find(staged_key(dev_id, subtask_name, plate_idx));
        if (it == g_staged.end()) return false;
        if (SteadyClock::now() - it->second.staged_at >= kStagedMaxAge) {
            g_staged.erase(it);
            return false;
        }
        staged = it->second;
    }
    const fs::path out = path_for(subtask_name, plate_idx, version);
    if (!write_atomic(out, staged.png)) {
        OBN_DEBUG("cover_cache: write %s failed", out.string().c_str());
        return false;
    }
    OBN_INFO("cover_cache: wrote %s (%zu bytes) from staged %s",
             out.string().c_str(), staged.png.size(), staged.source.c_str());
    return true;
}

long long ms_since(SteadyClock::time_point t0)
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               SteadyClock::now() - t0).count();
}

bool tunnel_is_down(const std::string& dev_id)
{
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    return g_tunnel_down.count(dev_id) != 0;
}

void mark_tunnel_down(const std::string& dev_id)
{
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    g_tunnel_down.insert(dev_id);
}

// What one source did for a print.
enum class Outcome {
    Got,        // image in hand
    Miss,       // the source answered: no file, or no image for the plate
    Transient,  // could not tell (connect failed, timeout, read error)
};

struct Fetched {
    Outcome                   outcome = Outcome::Transient;
    std::vector<std::uint8_t> png;
    std::string               source;  // for the log
    std::string               error;
};

Fetched fetch_tunnel(const obn::tunnel_upload::ConnectParams& cp,
                     const std::string& subtask_name, int plate_idx,
                     SteadyClock::time_point t0)
{
    Fetched r;
#ifdef OBN_TESTING
    ++g_tunnel_dials;
#endif
    obn::tunnel_upload::Connection conn;
    if (conn.connect(cp, &r.error) != 0) {
        mark_tunnel_down(cp.dev_id);
        OBN_INFO("cover_cache: :6000 on %s failed after %lld ms (%s); covers "
                 "for this printer come over FTPS until restart",
                 cp.dev_ip.c_str(), ms_since(t0), r.error.c_str());
        return r;
    }
    const obn::tunnel_upload::ModelThumbnailOutcome thumb =
        conn.fetch_model_tile_thumbnail(subtask_name, plate_idx);
    if (!thumb.ok) {
        r.error = thumb.error;
        return r;
    }
    r.outcome = Outcome::Got;
    r.png     = thumb.data;
    r.source  = thumb.path;
    return r;
}

// The print's .3mf over FTPS, read from the front only as far as the plate
// image: the printer's FTP has no REST, so the transfer is cut off instead.
// Only `subtask_name` names the file; a print started on the printer's
// screen may report the project title instead and is not found here.
Fetched fetch_ftps(const obn::tunnel_upload::ConnectParams& cp,
                   const Sources& src, const std::string& subtask_name,
                   int plate_idx, SteadyClock::time_point t0)
{
    Fetched r;
    obn::ftps::ConnectConfig cfg;
    cfg.host                = cp.dev_ip;
    cfg.use_tls             = src.ftp_tls;
    cfg.port                = src.ftp_port > 0 ? src.ftp_port
                                               : (src.ftp_tls ? 990 : 21);
    cfg.username            = cp.username.empty() ? std::string{"bblp"}
                                                  : cp.username;
    cfg.password            = cp.password;
    cfg.ca_file             = src.ca_file;
    cfg.tls_verify_hostname = cp.dev_id;
    cfg.control_timeout_s   = kFtpsControlTimeoutS;
    cfg.data_timeout_s      = kFtpsDataTimeoutS;

    obn::ftps::Client cli;
    if (std::string e = cli.connect(cfg); !e.empty()) {
        r.error = "ftp connect: " + e;
        return r;
    }

    // Where Studio's uploads and the printer's own downloads land.
    const std::vector<std::string> names = {subtask_name + ".gcode.3mf",
                                            subtask_name + ".3mf"};
    std::string path;
    bool        listed = false;
    for (const char* dir : {"/cache", "/"}) {
        std::vector<obn::ftps::Entry> entries;
        if (!cli.list_entries(dir, &entries).empty()) continue;
        listed = true;
        for (const std::string& want : names) {
            for (const auto& e : entries) {
                if (!e.is_dir && e.name == want) {
                    path = std::string(dir == std::string("/") ? "" : dir) +
                           "/" + want;
                    break;
                }
            }
            if (!path.empty()) break;
        }
        if (!path.empty()) break;
    }
    if (path.empty()) {
        cli.quit();
        if (listed) {
            r.outcome = Outcome::Miss;
            r.error   = "no '" + subtask_name + ".gcode.3mf' on the printer";
        } else {
            r.error = "ftp listing failed";
        }
        return r;
    }

    const std::string n = std::to_string(plate_idx > 0 ? plate_idx : 1);
    obn::zip::StreamReader reader(
        {"Metadata/plate_" + n + ".png", "Metadata/plate_no_light_" + n + ".png"},
        kMaxLocalThumbnailBytes, kFtpsMaxDownload);
    const std::string rerr = cli.retr(path, [&](const void* d, std::size_t len) {
        return reader.feed(static_cast<const std::uint8_t*>(d), len);
    });
    // A stream that ended on its own is a complete one.
    if (rerr.empty()) reader.feed(nullptr, 0);
    cli.quit();

    std::string entry;
    if (reader.best(&r.png, &entry)) {
        r.outcome = Outcome::Got;
        r.source  = "ftp:" + path + "#" + entry + " (" +
                    std::to_string(reader.bytes_fed()) + " bytes read)";
        return r;
    }
    const std::string why = reader.stop_reason();
    if (!why.empty()) {
        // The archive itself gave the answer; the same file gives it again.
        r.outcome = Outcome::Miss;
        r.error   = path + ": no plate " + n + " image (" + why + ")";
    } else {
        r.error = path + ": " + (rerr.empty() ? "archive ended early" : rerr);
    }
    OBN_DEBUG("cover_cache: FTPS %s after %lld ms", r.error.c_str(),
              ms_since(t0));
    return r;
}

// Sources, best first: the archive this plugin uploaded for the print (no
// network, always this plate's image), the printer's copy over :6000 where
// the printer has that service, then its copy over FTPS.
void fetch_worker(obn::tunnel_upload::ConnectParams cp,
                  Sources     src,
                  std::string subtask_name,
                  int         plate_idx,
                  std::string version,
                  std::string inflight)
{
    struct ScopeRelease {
        std::string key;
        ~ScopeRelease() { release_inflight(key); }
    } release{inflight};
    const auto t0 = SteadyClock::now();

    if (write_staged(cp.dev_id, subtask_name, plate_idx, version)) return;

    OBN_DEBUG("cover_cache: fetching '%s' plate %d ver=%s from %s",
              subtask_name.c_str(), plate_idx,
              version.empty() ? "-" : version.c_str(), cp.dev_ip.c_str());

    Fetched got;
    bool    all_missed = true;
    if (src.tunnel && !tunnel_is_down(cp.dev_id)) {
        got = fetch_tunnel(cp, subtask_name, plate_idx, t0);
        if (got.outcome != Outcome::Got) {
            OBN_DEBUG("cover_cache: :6000 %s for '%s' plate %d after %lld ms",
                      got.error.c_str(), subtask_name.c_str(), plate_idx,
                      ms_since(t0));
            // A login that failed marked the printer; it is not tried
            // again, so it does not keep the job open. Errors after the
            // login can be passing ones.
            if (!tunnel_is_down(cp.dev_id)) all_missed = false;
        }
    }
    if (got.outcome != Outcome::Got) {
        got = fetch_ftps(cp, src, subtask_name, plate_idx, t0);
        if (got.outcome == Outcome::Transient) all_missed = false;
    }
    // FTPS sees only the external storage; before the printer said whether
    // it has :6000, a miss there is not the last word.
    if (!src.tunnel_known) all_missed = false;

    if (got.outcome != Outcome::Got) {
        if (all_missed) {
            {
                std::lock_guard<std::mutex> lk(g_inflight_mu);
                g_missed.insert(inflight);
            }
            OBN_INFO("cover_cache: no cover for '%s' plate %d: %s",
                     subtask_name.c_str(), plate_idx, got.error.c_str());
        } else {
            OBN_DEBUG("cover_cache: no cover for '%s' plate %d after %lld ms "
                      "(%s); retry in %lld s",
                      subtask_name.c_str(), plate_idx, ms_since(t0),
                      got.error.c_str(),
                      static_cast<long long>(kNegCacheTimeout.count()));
            mark_neg_cache(inflight);
        }
        return;
    }

    fs::path out = path_for(subtask_name, plate_idx, version);
    if (!write_atomic(out, got.png)) {
        OBN_DEBUG("cover_cache: write %s failed", out.string().c_str());
        mark_neg_cache(inflight);
        return;
    }
    OBN_INFO("cover_cache: wrote %s (%zu bytes) from %s in %lld ms",
             out.string().c_str(), got.png.size(), got.source.c_str(),
             ms_since(t0));
}

} // namespace

std::string temp_dir()
{
    if (const char* v = std::getenv("OBN_COVER_DIR")) {
        if (*v) return v;
    }
    std::error_code ec;
    fs::path base = fs::temp_directory_path(ec);
    if (ec || base.empty()) {
#ifdef _WIN32
        base = "C:\\Windows\\Temp";
#else
        base = "/tmp";
#endif
    }
    fs::path dir = base / "obn-covers";
    fs::create_directories(dir, ec);
    return dir.string();
}

std::string path_for(const std::string& subtask_name,
                     int                plate_idx,
                     const std::string& version)
{
    if (subtask_name.empty()) return {};
    std::string keyed = subtask_name;
    if (!version.empty()) {
        keyed.push_back('\x01');
        keyed.append(version);
    }
    std::uint32_t h = fnv1a_32(keyed);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "cover-%08x-p%d.png", h,
                  plate_idx > 0 ? plate_idx : 1);
    return (fs::path(temp_dir()) / buf).string();
}

bool read_local_thumbnail(const std::string&         path_3mf,
                          int                        plate_idx,
                          std::vector<std::uint8_t>* png,
                          std::string*               entry,
                          std::string*               err)
{
    if (!png) return false;
    if (plate_idx < 1) plate_idx = 1;
    const std::string n = std::to_string(plate_idx);
    // Same order as plate_image_sub_paths() in tunnel_upload.cpp. Only this
    // plate's images: another plate's would be the wrong cover.
    const std::vector<std::string> names = {
        "Metadata/plate_" + n + ".png",
        "Metadata/plate_no_light_" + n + ".png",
    };
    std::string first_err;
    for (const std::string& name : names) {
        std::vector<std::uint8_t> data;
        std::string               e;
        if (obn::zip::read_entry(path_3mf, name, kMaxLocalThumbnailBytes,
                                 &data, &e) && !data.empty()) {
            *png = std::move(data);
            if (entry) *entry = name;
            return true;
        }
        if (first_err.empty()) {
            first_err = name + ": " + (e.empty() ? "empty entry" : e);
        }
    }
    if (err) *err = first_err;
    return false;
}

bool stage_from_3mf(const std::string& dev_id,
                    const std::string& subtask_name,
                    const std::string& path_3mf,
                    int                plate_idx)
{
    if (subtask_name.empty()) return false;
    StagedCover staged;
    std::string entry, err;
    const bool have = !path_3mf.empty() &&
        read_local_thumbnail(path_3mf, plate_idx, &staged.png, &entry, &err);
    const auto now = SteadyClock::now();
    {
        std::lock_guard<std::mutex> lk(g_staged_mu);
        for (auto it = g_staged.begin(); it != g_staged.end();) {
            if (now - it->second.staged_at >= kStagedMaxAge) {
                it = g_staged.erase(it);
            } else {
                ++it;
            }
        }
        const std::string key = staged_key(dev_id, subtask_name, plate_idx);
        if (!have) {
            // An image staged for an earlier print of the name must not
            // become this print's cover.
            g_staged.erase(key);
        } else {
            staged.source    = path_3mf + "#" + entry;
            staged.staged_at = now;
            g_staged[key]    = staged;
        }
    }
    if (!have) {
        OBN_DEBUG("cover_cache: no plate image in %s (%s) for '%s'",
                  path_3mf.c_str(), err.c_str(), subtask_name.c_str());
        return false;
    }
    OBN_INFO("cover_cache: staged %zu bytes from %s for '%s'",
             staged.png.size(), staged.source.c_str(), subtask_name.c_str());
    return true;
}

void unstage(const std::string& dev_id,
             const std::string& subtask_name,
             int                plate_idx)
{
    std::lock_guard<std::mutex> lk(g_staged_mu);
    if (g_staged.erase(staged_key(dev_id, subtask_name, plate_idx)))
        OBN_DEBUG("cover_cache: dropped the staged image for '%s'",
                  subtask_name.c_str());
}

void ensure(const std::string& host,
            const std::string& dev_id,
            const std::string& user,
            const std::string& password,
            const std::string& subtask_name,
            int                plate_idx,
            const std::string& version,
            const Sources&     sources)
{
    if (host.empty() || subtask_name.empty()) return;

    std::string target = path_for(subtask_name, plate_idx, version);
    if (target.empty()) return;
    std::error_code ec;
    if (fs::exists(target, ec) && !ec) {
        auto sz = fs::file_size(target, ec);
        if (!ec && sz > 0) return;
    }

    std::string key = inflight_key(subtask_name, plate_idx, version);
    {
        std::lock_guard<std::mutex> lk(g_inflight_mu);
        if (g_missed.count(key) || is_neg_cached(key)) return;
    }
    if (!claim_inflight(key)) return;

    obn::tunnel_upload::ConnectParams cp;
    cp.dev_ip   = host;
    cp.dev_id   = dev_id;
    cp.password = password;
    cp.username = user.empty() ? "bblp" : user;
    cp.handshake_deadline_ms = kTunnelHandshakeMs;

    std::thread(fetch_worker, std::move(cp), sources, subtask_name, plate_idx,
                version, std::move(key)).detach();
}

#ifdef OBN_TESTING
// Test hooks: one fetch run on the calling thread (ensure() runs it on a
// thread of its own), and a way to age staged images without sleeping.
void test_fetch(const obn::tunnel_upload::ConnectParams& cp,
                const Sources&                           sources,
                const std::string&                       subtask_name,
                int                                      plate_idx,
                const std::string&                       version)
{
    fetch_worker(cp, sources, subtask_name, plate_idx, version,
                 inflight_key(subtask_name, plate_idx, version));
}

int test_tunnel_dials() { return g_tunnel_dials; }

bool test_tunnel_down(const std::string& dev_id) { return tunnel_is_down(dev_id); }

// True when the job is cached as answered without an image for good.
bool test_missed(const std::string& subtask_name, int plate_idx,
                 const std::string& version)
{
    const std::string key = inflight_key(subtask_name, plate_idx, version);
    std::lock_guard<std::mutex> lk(g_inflight_mu);
    return g_missed.count(key) != 0;
}

void test_age_staged(std::chrono::seconds by)
{
    std::lock_guard<std::mutex> lk(g_staged_mu);
    for (auto& kv : g_staged) kv.second.staged_at -= by;
}

std::chrono::seconds test_staged_max_age()
{
    return std::chrono::duration_cast<std::chrono::seconds>(kStagedMaxAge);
}
#endif

} // namespace obn::cover_cache
