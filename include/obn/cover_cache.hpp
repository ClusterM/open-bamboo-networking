#pragma once

// Cover-image cache for the "currently printing" thumbnail in Studio's
// Device tab.
//
// Sources, best first: for LAN prints this plugin uploaded itself, the
// image staged from their .3mf (stage_from_3mf); then the printer's copy
// via tunnel_upload::fetch_model_tile_thumbnail on :6000, the same
// LIST_INFO + SUB_FILE path as Device → Storage → Model, when the printer
// has that service; then the printer's copy over FTPS, read from the front
// of the .3mf only as far as the plate image.

#include <cstdint>
#include <string>
#include <vector>

namespace obn::cover_cache {

std::string temp_dir();

std::string path_for(const std::string& subtask_name,
                     int                plate_idx,
                     const std::string& version = {});

// Plate image of a local .3mf: Metadata/plate_N.png, else
// plate_no_light_N.png, as the :6000 fetch; never another plate's image.
// `*entry` (optional) gets the archive entry that was used.
bool read_local_thumbnail(const std::string&         path_3mf,
                          int                        plate_idx,
                          std::vector<std::uint8_t>* png,
                          std::string*               entry = nullptr,
                          std::string*               err = nullptr);

// Keeps the plate image of a .3mf this plugin uploads for a few hours; a
// cover fetch for that printer, name and plate writes it before trying :6000.
// The next call for the name and plate replaces it, or removes it when
// that archive has no plate image. True when an image was staged.
bool stage_from_3mf(const std::string& dev_id,
                    const std::string& subtask_name,
                    const std::string& path_3mf,
                    int                plate_idx);

// Drops the staged image again when the print it was staged for never
// started (project_file could not be published).
void unstage(const std::string& dev_id,
             const std::string& subtask_name,
             int                plate_idx);

// How a fetch may reach the printer.
struct Sources {
    // Try :6000 first. Only where that port runs the file service: the
    // printer reports print.fun bit 31 (Studio's is_support_brtc). On A1 /
    // P1 it is the camera's MJPEG port, and a connection that waits there
    // for a file-service login takes one of the few camera slots (#156).
    bool        tunnel = false;
    // False while the printer has not sent fun yet (or never does): then
    // `tunnel` is only a default, and a miss elsewhere is retried rather
    // than kept for good, since :6000 may still turn out to be there.
    bool        tunnel_known = true;
    // FTPS settings, as the slicer's print path uses them: implicit TLS on
    // 990 or plain FTP on 21, never a silent switch from one to the other.
    bool        ftp_tls = true;
    int         ftp_port = 0;  // 0: 990 with TLS, 21 without
    std::string ca_file;
};

// Background fetcher: if path_for(...) is missing, spawn a thread that
// tries the sources above in order and writes the PNG.
void ensure(const std::string& host,
            const std::string& dev_id,
            const std::string& user,
            const std::string& password,
            const std::string& subtask_name,
            int                plate_idx,
            const std::string& version,
            const Sources&     sources);

} // namespace obn::cover_cache
