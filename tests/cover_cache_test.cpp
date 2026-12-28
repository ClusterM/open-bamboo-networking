// Tests for the .3mf entry readers (zip_read.cpp), the Device-tab cover
// staged from the archive of a print this plugin starts, and the order of
// the printer sources behind it (cover_cache.cpp). Archives are built
// in-process with zlib; covers go to a temp OBN_COVER_DIR; the FTP source
// talks to a small plain-FTP server on loopback. Nothing here needs the
// Agent.

#include "obn/cover_cache.hpp"
#include "obn/os_compat.hpp"
#include "obn/tls_dial.hpp"
#include "obn/tunnel_upload.hpp"
#include "obn/zip_read.hpp"

#include "zip_fixture.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;

namespace obn::cover_cache {
void test_fetch(const obn::tunnel_upload::ConnectParams& cp,
                const Sources&                           sources,
                const std::string&                       subtask_name,
                int                                      plate_idx,
                const std::string&                       version);
int  test_tunnel_dials();
bool test_tunnel_down(const std::string& dev_id);
bool test_missed(const std::string& subtask_name, int plate_idx,
                 const std::string& version);
void test_age_staged(std::chrono::seconds by);
std::chrono::seconds test_staged_max_age();
} // namespace obn::cover_cache

static int fail_count = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s\n",                      \
                         __FILE__, __LINE__, #cond);                       \
            ++fail_count;                                                  \
        }                                                                  \
    } while (0)

using obn_test::Bytes;
using obn_test::Entry;
using obn_test::make_zip;
using obn_test::deflate_raw;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static fs::path g_dir;

static Bytes bytes_of(const std::string& s) { return Bytes(s.begin(), s.end()); }

// Deterministic stand-in for a PNG: the reader never looks inside.
static Bytes fake_png(const std::string& tag, std::size_t size = 9016)
{
    Bytes b = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
    for (std::size_t i = b.size(); i < size; ++i) {
        b.push_back(static_cast<std::uint8_t>(tag[i % tag.size()] + i % 7));
    }
    return b;
}

static std::string write_file(const std::string& name, const Bytes& data)
{
    const fs::path p = g_dir / name;
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
    return p.string();
}

static Bytes read_file(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

// Mirrors a Studio print archive: plate images first, then the model,
// configs and the deflated G-code.
static std::vector<Entry> studio_entries(const Bytes& plate_png, int plate = 1)
{
    const std::string n = std::to_string(plate);
    return {
        {"Metadata/plate_" + n + ".png", plate_png},
        {"Metadata/plate_" + n + "_small.png", fake_png("small", 4154)},
        {"Metadata/plate_no_light_" + n + ".png", fake_png("nolight", 3782)},
        {"Metadata/top_" + n + ".png", fake_png("top", 7209)},
        {"3D/3dmodel.model", bytes_of(std::string(1081, 'm')), 8},
        {"Metadata/plate_1.gcode", bytes_of(std::string(200000, 'G')), 8},
        {"Metadata/slice_info.config", bytes_of(std::string(1685, 's')), 8},
    };
}

// ---------------------------------------------------------------------------
// zip_read
// ---------------------------------------------------------------------------

static void test_zip_reads_stored_entry_with_data_descriptor()
{
    const Bytes png = fake_png("plate1");
    const std::string path = write_file("studio.3mf", make_zip(studio_entries(png)));
    Bytes out;
    std::string err;
    CHECK(obn::zip::read_entry(path, "Metadata/plate_1.png", 1 << 20, &out, &err));
    CHECK(out == png);
    CHECK(err.empty());
}

static void test_zip_reads_deflated_entry()
{
    const std::string path = write_file("studio.3mf",
                                        make_zip(studio_entries(fake_png("p"))));
    Bytes out;
    CHECK(obn::zip::read_entry(path, "Metadata/plate_1.gcode", 1 << 20, &out));
    CHECK(out == bytes_of(std::string(200000, 'G')));
}

// A streaming writer's sync flushes can make a valid entry larger than
// compressBound(); size checks must not reject it.
static void test_zip_reads_sync_flushed_entry()
{
    const Bytes png = fake_png("flushed", 69);
    Entry e{"Metadata/plate_1.png", png, 8};
    e.sync_every = 1;
    const Bytes packed = deflate_raw(png, 1);
    CHECK(packed.size() > compressBound(static_cast<uLong>(png.size())));
    const std::string path = write_file("flushed.3mf", make_zip({e}));
    Bytes out;
    std::string err;
    CHECK(obn::zip::read_entry(path, "Metadata/plate_1.png", 1 << 20, &out, &err));
    CHECK(out == png);
}

static void test_zip_reads_empty_deflated_entry()
{
    const std::string path = write_file("empty.zip",
        make_zip({{"empty.txt", Bytes{}, 8}}));
    Bytes out = bytes_of("sentinel");
    CHECK(obn::zip::read_entry(path, "empty.txt", 16, &out));
    CHECK(out.empty());
}

static void test_zip_reads_archive_with_comment()
{
    // The comment contains an end-of-central-directory signature whose
    // comment length does not run to the end of the file.
    const std::string comment = std::string("PK\x05\x06", 4) + std::string(40, 'c');
    const Bytes png = fake_png("comment");
    const std::string path = write_file("comment.3mf",
        make_zip({{"Metadata/plate_1.png", png}}, comment));
    Bytes out;
    CHECK(obn::zip::read_entry(path, "Metadata/plate_1.png", 1 << 20, &out));
    CHECK(out == png);
}

static void expect_reject(const std::string& path, const std::string& name,
                          std::size_t max_size, const std::string& why)
{
    Bytes out = bytes_of("sentinel");
    std::string err;
    CHECK(!obn::zip::read_entry(path, name, max_size, &out, &err));
    CHECK(out == bytes_of("sentinel"));
    if (err != why) {
        std::fprintf(stderr, "  %s: expected '%s', got '%s'\n",
                     path.c_str(), why.c_str(), err.c_str());
    }
    CHECK(err == why);
}

static void test_zip_rejects_bad_input()
{
    const Bytes png = fake_png("x");
    const std::string ok = write_file("ok.3mf", make_zip(studio_entries(png)));
    expect_reject(ok, "Metadata/plate_2.png", 1 << 20, "entry not found");
    expect_reject(ok, "metadata/plate_1.png", 1 << 20, "entry not found");
    expect_reject(ok, "Metadata/plate_1.png", png.size() - 1, "entry too large");

    expect_reject(write_file("crc.3mf",
                      make_zip({{"Metadata/plate_1.png", png, 0, true, 0, true}})),
                  "Metadata/plate_1.png", 1 << 20, "crc mismatch");
    expect_reject(write_file("crc8.3mf",
                      make_zip({{"Metadata/plate_1.png", png, 8, true, 0, true}})),
                  "Metadata/plate_1.png", 1 << 20, "crc mismatch");
    expect_reject(write_file("enc.3mf",
                      make_zip({{"Metadata/plate_1.png", png, 0, true, 0x1}})),
                  "Metadata/plate_1.png", 1 << 20, "encrypted entry");
    expect_reject(write_file("bzip2.3mf",
                      make_zip({{"Metadata/plate_1.png", png, 0, true, 0, false, 12}})),
                  "Metadata/plate_1.png", 1 << 20, "unsupported compression method");
    expect_reject(write_file("zip64.3mf",
                      make_zip({{"Metadata/plate_1.png", png}}, {}, true)),
                  "Metadata/plate_1.png", 1 << 20, "zip64 archive");

    Bytes truncated = make_zip(studio_entries(png));
    truncated.resize(truncated.size() - 10);
    expect_reject(write_file("truncated.3mf", truncated),
                  "Metadata/plate_1.png", 1 << 20,
                  "no end of central directory record");
    expect_reject(write_file("text.3mf", bytes_of(std::string(4096, 't'))),
                  "Metadata/plate_1.png", 1 << 20,
                  "no end of central directory record");
    expect_reject(write_file("tiny.3mf", bytes_of("PK")),
                  "Metadata/plate_1.png", 1 << 20, "not a zip archive");
    expect_reject((g_dir / "missing.3mf").string(),
                  "Metadata/plate_1.png", 1 << 20, "cannot open archive");
}

// ---------------------------------------------------------------------------
// read_local_thumbnail
// ---------------------------------------------------------------------------

static void test_local_thumbnail_priority()
{
    const Bytes p2 = fake_png("plate2"), nl2 = fake_png("nolight2");
    const Bytes p1 = fake_png("plate1"), nl1 = fake_png("nolight1");
    Bytes png;
    std::string entry;

    const std::string all = write_file("all.3mf", make_zip({
        {"Metadata/plate_no_light_2.png", nl2}, {"Metadata/plate_1.png", p1},
        {"Metadata/plate_2.png", p2}}));
    CHECK(obn::cover_cache::read_local_thumbnail(all, 2, &png, &entry));
    CHECK(png == p2);
    CHECK(entry == "Metadata/plate_2.png");

    const std::string no_lit = write_file("nolit.3mf", make_zip({
        {"Metadata/plate_1.png", p1}, {"Metadata/plate_no_light_2.png", nl2}}));
    CHECK(obn::cover_cache::read_local_thumbnail(no_lit, 2, &png, &entry));
    CHECK(png == nl2);
    CHECK(entry == "Metadata/plate_no_light_2.png");

    const std::string only1 = write_file("only1.3mf", make_zip({
        {"Metadata/plate_no_light_1.png", nl1}, {"Metadata/plate_1.png", p1}}));
    // Plate index 0 (Orca's "plate_0") means plate 1.
    CHECK(obn::cover_cache::read_local_thumbnail(only1, 0, &png, &entry));
    CHECK(entry == "Metadata/plate_1.png");

    // No plate ever falls back to another plate's image.
    Bytes untouched = bytes_of("sentinel");
    std::string err;
    CHECK(!obn::cover_cache::read_local_thumbnail(only1, 2, &untouched, &entry, &err));
    CHECK(untouched == bytes_of("sentinel"));
    CHECK(err == "Metadata/plate_2.png: entry not found");
    const std::string only2 = write_file("only2.3mf",
        make_zip({{"Metadata/plate_2.png", p2}}));
    CHECK(!obn::cover_cache::read_local_thumbnail(only2, 1, &untouched, &entry, &err));
    CHECK(err == "Metadata/plate_1.png: entry not found");

    // A zero-byte image counts as missing.
    const std::string empty = write_file("emptypng.3mf", make_zip({
        {"Metadata/plate_1.png", Bytes{}}, {"Metadata/plate_no_light_1.png", nl1}}));
    CHECK(obn::cover_cache::read_local_thumbnail(empty, 1, &png, &entry));
    CHECK(entry == "Metadata/plate_no_light_1.png");
}

// ---------------------------------------------------------------------------
// Staged cover: the first source a fetch tries, before :6000
// ---------------------------------------------------------------------------

using obn::cover_cache::stage_from_3mf;

// Runs one cover fetch for a printer that never answers (nothing listens
// on port 1; without a LAN CA configured it fails even before dialing)
// and returns the cover file it left, empty when there is none.
static Bytes fetch_failing(const std::string& dev_id, const std::string& name,
                           int plate, const std::string& version)
{
    obn::tunnel_upload::ConnectParams cp;
    cp.dev_ip   = "127.0.0.1";
    cp.dev_id   = dev_id;
    cp.port     = 1;
    cp.password = "12345678";
    obn::cover_cache::Sources src;
    src.ftp_tls  = false;
    src.ftp_port = 1;
    const std::string out = obn::cover_cache::path_for(name, plate, version);
    std::error_code ec;
    fs::remove(out, ec);
    obn::cover_cache::test_fetch(cp, src, name, plate, version);
    return read_file(out);
}

static std::string studio_3mf(const std::string& file, const Bytes& plate_png,
                              int plate = 1)
{
    return write_file(file, make_zip(studio_entries(plate_png, plate)));
}

static void test_fetch_writes_the_staged_image()
{
    const Bytes png = fake_png("cube");
    CHECK(stage_from_3mf("DEV1", "Cube", studio_3mf("cube.3mf", png), 1));
    // The project_file ack (task_id still "0") asks for a cover file of its
    // own before the job's task_id is reported: both get the image.
    CHECK(fetch_failing("DEV1", "Cube", 1, "") == png);
    CHECK(fetch_failing("DEV1", "Cube", 1, "8442") == png);
    // Nothing staged for the name and no printer: no cover.
    CHECK(fetch_failing("DEV1", "Sphere", 1, "8443").empty());
}

static void test_newer_stage_replaces_the_older_one()
{
    const Bytes v1 = fake_png("bracket-v1"), v2 = fake_png("bracket-v2");
    CHECK(stage_from_3mf("DEV1", "Bracket", studio_3mf("bracket1.3mf", v1), 1));
    CHECK(stage_from_3mf("DEV1", "Bracket", studio_3mf("bracket2.3mf", v2), 1));
    CHECK(fetch_failing("DEV1", "Bracket", 1, "9001") == v2);

    // A later print of the name whose archive has no plate image removes
    // the entry.
    const std::string bare = write_file("bare.3mf",
        make_zip({{"3D/3dmodel.model", bytes_of(std::string(64, 'm')), 8}}));
    CHECK(!stage_from_3mf("DEV1", "Bracket", bare, 1));
    CHECK(fetch_failing("DEV1", "Bracket", 1, "9002").empty());
}

static void test_unstage_drops_only_that_entry()
{
    // project_file could not be published: that print never started, so
    // its image must not reach a later job of the name.
    const Bytes p1 = fake_png("hinge-p1"), p2 = fake_png("hinge-p2");
    CHECK(stage_from_3mf("DEV1", "Hinge", studio_3mf("hinge1.3mf", p1), 1));
    CHECK(stage_from_3mf("DEV1", "Hinge", studio_3mf("hinge2.3mf", p2, 2), 2));
    obn::cover_cache::unstage("DEV1", "Hinge", 1);
    CHECK(fetch_failing("DEV1", "Hinge", 1, "5001").empty());
    CHECK(fetch_failing("DEV1", "Hinge", 2, "5001") == p2);
}

static void test_expired_stage_is_ignored()
{
    const Bytes png = fake_png("old");
    CHECK(stage_from_3mf("DEV1", "Old", studio_3mf("old.3mf", png), 1));
    const auto max_age = obn::cover_cache::test_staged_max_age();
    obn::cover_cache::test_age_staged(max_age - std::chrono::seconds(60));
    CHECK(fetch_failing("DEV1", "Old", 1, "7001") == png);
    obn::cover_cache::test_age_staged(std::chrono::seconds(60));
    CHECK(fetch_failing("DEV1", "Old", 1, "7002").empty());
}

static void test_stage_is_per_printer_name_and_plate()
{
    const Bytes png = fake_png("gear");
    CHECK(stage_from_3mf("DEV1", "Gear", studio_3mf("gear.3mf", png, 2), 2));
    CHECK(fetch_failing("DEV2", "Gear", 2, "6001").empty());
    CHECK(fetch_failing("DEV1", "Gear", 1, "6001").empty());
    CHECK(fetch_failing("DEV1", "Gear box", 2, "6001").empty());
    CHECK(fetch_failing("DEV1", "Gear", 2, "6001") == png);

    // Plate 0 (Orca's "plate_0") is plate 1, as for the cover file.
    CHECK(stage_from_3mf("DEV1", "Nut", studio_3mf("nut.3mf", png), 0));
    CHECK(fetch_failing("DEV1", "Nut", 1, "6002") == png);
}

// ---------------------------------------------------------------------------
// StreamReader: the front of an archive as a download delivers it
// ---------------------------------------------------------------------------

using obn::zip::StreamReader;

// Studio's order: content types, then the plate images, then the rest.
static std::vector<Entry> studio_stream_entries(const Bytes& plate_png,
                                                int          plate = 1)
{
    std::vector<Entry> e = {
        {"[Content_Types].xml", bytes_of(std::string(500, 'x')), 8}};
    for (Entry& s : studio_entries(plate_png, plate)) e.push_back(s);
    return e;
}

static StreamReader plate_reader(int plate, std::size_t max_entry = 1 << 20,
                                 std::size_t max_total = 16 << 20)
{
    const std::string n = std::to_string(plate);
    return StreamReader({"Metadata/plate_" + n + ".png",
                         "Metadata/plate_no_light_" + n + ".png"},
                        max_entry, max_total);
}

// Feeds `zip` in chunks of `chunk` bytes until the reader stops.
static void feed_all(StreamReader& r, const Bytes& zip, std::size_t chunk)
{
    for (std::size_t off = 0; off < zip.size(); off += chunk) {
        const std::size_t n = std::min(chunk, zip.size() - off);
        if (!r.feed(zip.data() + off, n)) return;
    }
    r.feed(nullptr, 0);
}

static void test_stream_stops_after_the_plate_image()
{
    const Bytes png = fake_png("stream-plate");
    const Bytes zip = make_zip(studio_stream_entries(png));
    for (std::size_t chunk : {std::size_t{1}, std::size_t{7}, std::size_t{4096},
                              zip.size()}) {
        StreamReader r = plate_reader(1);
        feed_all(r, zip, chunk);
        Bytes out;
        std::string name;
        CHECK(r.best(&out, &name));
        CHECK(out == png);
        CHECK(name == "Metadata/plate_1.png");
        CHECK(r.stop_reason() == "found");
        CHECK(r.complete());
        // Stopped before the G-code: a few KB of a 200 KB+ archive.
        if (chunk < zip.size()) CHECK(r.bytes_fed() < png.size() + 2048 + chunk);
    }
}

static void test_stream_falls_back_to_the_unlit_image()
{
    const Bytes nl = fake_png("stream-nolight");
    const Bytes zip = make_zip({
        {"[Content_Types].xml", bytes_of(std::string(300, 'x')), 8},
        {"Metadata/plate_1.png", fake_png("other-plate")},
        {"Metadata/plate_no_light_2.png", nl},
        {"Metadata/plate_2.gcode", bytes_of(std::string(50000, 'G')), 8},
    });
    StreamReader r = plate_reader(2);
    feed_all(r, zip, 1000);
    Bytes out;
    std::string name;
    CHECK(r.best(&out, &name));
    CHECK(out == nl);
    CHECK(name == "Metadata/plate_no_light_2.png");
    CHECK(r.stop_reason() == "end of entries");
    CHECK(r.complete());
}

static void test_stream_never_takes_another_plate()
{
    const Bytes zip = make_zip(studio_stream_entries(fake_png("p1"), 1));
    StreamReader r = plate_reader(2);
    feed_all(r, zip, 512);
    CHECK(!r.best(nullptr));
    CHECK(r.stop_reason() == "end of entries");
    CHECK(r.complete());
}

static void test_stream_reads_entries_with_sizes_in_the_header()
{
    Entry content{"[Content_Types].xml", bytes_of(std::string(400, 'c')), 8};
    content.descriptor = false;
    Entry png{"Metadata/plate_1.png", fake_png("sized")};
    png.descriptor = false;
    Entry deflated_png{"Metadata/plate_3.png", fake_png("sized3"), 8};
    deflated_png.descriptor = false;
    const Bytes zip = make_zip({content, png, deflated_png});

    StreamReader r1 = plate_reader(1);
    feed_all(r1, zip, 333);
    Bytes out;
    CHECK(r1.best(&out));
    CHECK(out == png.data);

    StreamReader r3 = plate_reader(3);
    feed_all(r3, zip, 333);
    CHECK(r3.best(&out));
    CHECK(out == deflated_png.data);
}

// Image bytes that contain a descriptor signature with the wrong CRC.
static void test_stream_ignores_descriptor_lookalikes()
{
    Bytes png = fake_png("lookalike", 2000);
    const std::uint8_t fake[] = {'P', 'K', 7, 8, 1, 2, 3, 4, 0x20, 3, 0, 0,
                                 0x20, 3, 0, 0};
    std::copy(std::begin(fake), std::end(fake), png.begin() + 800);
    const Bytes zip = make_zip(studio_stream_entries(png));
    StreamReader r = plate_reader(1);
    feed_all(r, zip, 64);
    Bytes out;
    CHECK(r.best(&out));
    CHECK(out == png);
}

static void test_stream_stops_on_bad_input()
{
    const Bytes png = fake_png("bad");

    // Deflated entry whose descriptor CRC is wrong.
    {
        const Bytes zip = make_zip({
            {"[Content_Types].xml", bytes_of(std::string(300, 'x')), 8, true, 0, true},
            {"Metadata/plate_1.png", png}});
        StreamReader r = plate_reader(1);
        feed_all(r, zip, 100);
        CHECK(!r.best(nullptr));
        CHECK(r.stop_reason() == "crc mismatch");
        CHECK(!r.complete());
    }
    // Stored image whose CRC is wrong: its end is never found.
    {
        const Bytes zip = make_zip({{"Metadata/plate_1.png", png, 0, true, 0, true}});
        StreamReader r = plate_reader(1, /*max_entry=*/png.size() + 64);
        feed_all(r, zip, 100);
        CHECK(!r.best(nullptr));
        CHECK(!r.complete());
    }
    // Download cap.
    {
        Bytes noise(300000);
        std::uint32_t x = 12345;
        for (auto& b : noise) { x = x * 1103515245u + 12345u; b = static_cast<std::uint8_t>(x >> 24); }
        const Bytes zip = make_zip({{"Metadata/plate_1.gcode", noise, 8},
                                    {"Metadata/plate_1.png", png}});
        StreamReader r = plate_reader(1, 1 << 20, /*max_total=*/100000);
        feed_all(r, zip, 4096);
        CHECK(!r.best(nullptr));
        CHECK(r.stop_reason() == "download limit reached");
        CHECK(r.bytes_fed() <= 100000 + 4096);
    }
    // Not an archive.
    {
        StreamReader r = plate_reader(1);
        const Bytes text = bytes_of("<html>not a zip</html>");
        feed_all(r, text, text.size());
        CHECK(r.stop_reason() == "bad local header");
        CHECK(!r.complete());
    }
    // Encrypted.
    {
        const Bytes zip = make_zip({{"Metadata/plate_1.png", png, 0, true, 0x1}});
        StreamReader r = plate_reader(1);
        feed_all(r, zip, zip.size());
        CHECK(r.stop_reason() == "encrypted entry");
    }
}

// ---------------------------------------------------------------------------
// Printer sources: :6000 only where reported, then FTP
// ---------------------------------------------------------------------------

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <map>
#include <thread>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0  // macOS: SIGPIPE is ignored in test_ftp_source()
#endif

// Plain FTP on loopback, enough for the client: USER/PASS/TYPE, PASV,
// LIST <dir>, RETR <path>, QUIT. Files are given by full path.
class FakeFtp {
public:
    explicit FakeFtp(std::map<std::string, Bytes> files)
        : files_(std::move(files))
    {
        lfd_ = listen_any(&port_);
        th_  = std::thread([this] { run(); });
    }
    ~FakeFtp()
    {
        stop_ = true;
        ::shutdown(lfd_, SHUT_RDWR);
        ::close(lfd_);
        th_.join();
    }
    int port() const { return port_; }
    int sessions() const { return sessions_; }

private:
    static int listen_any(int* port)
    {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family      = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
        ::listen(fd, 4);
        socklen_t len = sizeof(a);
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        *port = ntohs(a.sin_port);
        return fd;
    }
    static void say(int fd, const std::string& s)
    {
        const std::string line = s + "\r\n";
        ::send(fd, line.data(), line.size(), MSG_NOSIGNAL);
    }
    static bool read_line(int fd, std::string* line)
    {
        line->clear();
        char c;
        while (::recv(fd, &c, 1, 0) == 1) {
            if (c == '\n') return true;
            if (c != '\r') line->push_back(c);
        }
        return false;
    }
    void run()
    {
        while (!stop_) {
            int c = ::accept(lfd_, nullptr, nullptr);
            if (c < 0) return;
            ++sessions_;
            session(c);
            ::close(c);
        }
    }
    void session(int c)
    {
        say(c, "220 fake");
        int         pasv = -1;
        std::string line;
        while (read_line(c, &line)) {
            const std::string cmd = line.substr(0, line.find(' '));
            const std::string arg =
                line.find(' ') == std::string::npos ? "" : line.substr(line.find(' ') + 1);
            if (cmd == "USER") say(c, "331 pass");
            else if (cmd == "PASS") say(c, "230 in");
            else if (cmd == "TYPE") say(c, "200 ok");
            else if (cmd == "PASV") {
                int p = 0;
                pasv = listen_any(&p);
                say(c, "227 Entering Passive Mode (127,0,0,1," +
                           std::to_string(p >> 8) + "," + std::to_string(p & 255) + ")");
            } else if (cmd == "LIST" || cmd == "RETR") {
                std::string body;
                bool        found = cmd == "LIST";
                if (cmd == "LIST") {
                    const std::string dir = arg == "/" ? "" : arg;
                    for (const auto& kv : files_) {
                        const auto slash = kv.first.rfind('/');
                        if (kv.first.substr(0, slash) != dir) continue;
                        body += "-rw-r--r-- 1 root root " +
                                std::to_string(kv.second.size()) +
                                " Jan 01 2026 " + kv.first.substr(slash + 1) + "\r\n";
                    }
                } else if (files_.count(arg)) {
                    const Bytes& b = files_.at(arg);
                    body.assign(b.begin(), b.end());
                    found = true;
                } else {
                    found = false;
                }
                if (!found) {
                    if (pasv >= 0) ::close(pasv);
                    pasv = -1;
                    say(c, "550 no such file");
                    continue;
                }
                say(c, "150 data");
                int d = ::accept(pasv, nullptr, nullptr);
                ::close(pasv);
                pasv = -1;
                bool ok = true;
                for (std::size_t off = 0; ok && off < body.size(); off += 4096) {
                    const std::size_t n = std::min<std::size_t>(4096, body.size() - off);
                    ok = ::send(d, body.data() + off, n, MSG_NOSIGNAL) ==
                         static_cast<ssize_t>(n);
                }
                ::close(d);
                say(c, ok ? "226 done" : "426 aborted");
            } else if (cmd == "QUIT") {
                say(c, "221 bye");
                return;
            } else {
                say(c, "502 no");
            }
        }
    }

    std::map<std::string, Bytes> files_;
    int                          lfd_  = -1;
    int                          port_ = 0;
    std::atomic<bool>            stop_{false};
    std::atomic<int>             sessions_{0};
    std::thread                  th_;
};

static Bytes fetch_with(const std::string& dev_id, const std::string& name,
                        int plate, const std::string& version, bool tunnel,
                        int ftp_port, bool tunnel_known = true)
{
    obn::tunnel_upload::ConnectParams cp;
    cp.dev_ip   = "127.0.0.1";
    cp.dev_id   = dev_id;
    cp.port     = 1;  // :6000 stand-in: nothing listens
    cp.password = "12345678";
    obn::cover_cache::Sources src;
    src.tunnel       = tunnel;
    src.tunnel_known = tunnel_known;
    src.ftp_tls      = false;
    src.ftp_port     = ftp_port;
    const std::string out = obn::cover_cache::path_for(name, plate, version);
    std::error_code ec;
    fs::remove(out, ec);
    obn::cover_cache::test_fetch(cp, src, name, plate, version);
    return read_file(out);
}

static void test_ftp_source()
{
    // A client that cuts a download short makes the server's send fail.
    std::signal(SIGPIPE, SIG_IGN);
    const Bytes cube = fake_png("ftp-cube"), gear2 = fake_png("ftp-gear2");
    Bytes big_gcode(400000);
    std::uint32_t x = 7;
    for (auto& b : big_gcode) { x = x * 1103515245u + 12345u; b = static_cast<std::uint8_t>(x >> 24); }
    std::vector<Entry> cube_entries = studio_stream_entries(cube);
    cube_entries.push_back({"Metadata/plate_9.gcode", big_gcode, 8});
    FakeFtp ftp({
        {"/cache/Cube.gcode.3mf", make_zip(cube_entries)},
        {"/Gear box.3mf", make_zip(studio_stream_entries(gear2, 2))},
        {"/cache/Bare.gcode.3mf",
         make_zip({{"3D/3dmodel.model", bytes_of(std::string(64, 'm')), 8}})},
    });

    // Without the :6000 report the printer is never dialed on it.
    const int dials = obn::cover_cache::test_tunnel_dials();
    CHECK(fetch_with("FTP1", "Cube", 1, "1", false, ftp.port()) == cube);
    CHECK(obn::cover_cache::test_tunnel_dials() == dials);

    // Root directory, the plain .3mf name, a name with a space.
    CHECK(fetch_with("FTP1", "Gear box", 2, "1", false, ftp.port()) == gear2);

    // Answered without an image: cached for good, not retried.
    CHECK(fetch_with("FTP1", "Missing", 1, "1", false, ftp.port()).empty());
    CHECK(obn::cover_cache::test_missed("Missing", 1, "1"));
    CHECK(fetch_with("FTP1", "Bare", 1, "1", false, ftp.port()).empty());
    CHECK(obn::cover_cache::test_missed("Bare", 1, "1"));
    CHECK(fetch_with("FTP1", "Cube", 2, "1", false, ftp.port()).empty());
    CHECK(obn::cover_cache::test_missed("Cube", 2, "1"));

    // FTP unreachable: only the short retry delay, not a permanent miss.
    CHECK(fetch_with("FTP1", "Cube", 1, "2", false, 1).empty());
    CHECK(!obn::cover_cache::test_missed("Cube", 1, "2"));

    // No fun seen yet: a miss is retried, :6000 may still be there.
    CHECK(fetch_with("FTP1", "Missing", 1, "2", false, ftp.port(), false).empty());
    CHECK(!obn::cover_cache::test_missed("Missing", 1, "2"));
}

static void test_failed_tunnel_login_is_not_retried()
{
    FakeFtp ftp({{"/cache/Cube.gcode.3mf",
                  make_zip(studio_stream_entries(fake_png("tunnel-cube")))}});
    const int dials = obn::cover_cache::test_tunnel_dials();
    CHECK(!obn::cover_cache::test_tunnel_down("TUN1"));
    // :6000 reported but refusing: FTP serves the same fetch.
    CHECK(fetch_with("TUN1", "Cube", 1, "1", true, ftp.port()) ==
          fake_png("tunnel-cube"));
    CHECK(obn::cover_cache::test_tunnel_dials() == dials + 1);
    CHECK(obn::cover_cache::test_tunnel_down("TUN1"));
    // The next job on that printer does not dial :6000 again; another
    // printer still does.
    CHECK(fetch_with("TUN1", "Cube", 1, "2", true, ftp.port()) ==
          fake_png("tunnel-cube"));
    CHECK(obn::cover_cache::test_tunnel_dials() == dials + 1);
    CHECK(fetch_with("TUN2", "Cube", 1, "1", true, ftp.port()) ==
          fake_png("tunnel-cube"));
    CHECK(obn::cover_cache::test_tunnel_dials() == dials + 2);
}
#endif // !_WIN32

static void set_cover_dir(const fs::path& dir)
{
#ifdef _WIN32
    _putenv_s("OBN_COVER_DIR", dir.string().c_str());
#else
    setenv("OBN_COVER_DIR", dir.string().c_str(), 1);
#endif
}

// dial() must honor timeout_ms. The LAN camera probe asks for 400ms, but a
// blocking connect() ignores SO_SNDTIMEO on Windows and ran the OS's ~21s
// SYN-retry window against a black-holed IP (2026-11-19, every off-LAN
// camera attempt). 203.0.113.0/24 is TEST-NET-3 (unrouted), so only the
// dial deadline can end this connect.
static void test_dial_honors_timeout()
{
    const auto t0 = std::chrono::steady_clock::now();
    const obn::os::socket_t fd = obn::tls::dial("203.0.113.1", 80, 500);
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
    CHECK(elapsed_ms < 8000); // pre-fix Windows: ~21000
    if (obn::os::socket_valid(fd)) obn::os::close_socket(fd);
}

int main()
{
    g_dir = fs::temp_directory_path() /
            ("obn-cover-cache-test-" + std::to_string(std::random_device{}()));
    std::error_code ec;
    fs::remove_all(g_dir, ec);
    fs::create_directories(g_dir / "covers");
    set_cover_dir(g_dir / "covers");

    // .3mf entry reader.
    test_zip_reads_stored_entry_with_data_descriptor();
    test_zip_reads_deflated_entry();
    test_zip_reads_sync_flushed_entry();
    test_zip_reads_empty_deflated_entry();
    test_zip_reads_archive_with_comment();
    test_zip_rejects_bad_input();

    // Plate image selection.
    test_local_thumbnail_priority();

    // Streaming reader for the FTP source.
    test_stream_stops_after_the_plate_image();
    test_stream_falls_back_to_the_unlit_image();
    test_stream_never_takes_another_plate();
    test_stream_reads_entries_with_sizes_in_the_header();
    test_stream_ignores_descriptor_lookalikes();
    test_stream_stops_on_bad_input();

    // Staged cover for prints this plugin starts.
    test_fetch_writes_the_staged_image();
    test_newer_stage_replaces_the_older_one();
    test_unstage_drops_only_that_entry();
    test_expired_stage_is_ignored();
    test_stage_is_per_printer_name_and_plate();

#ifndef _WIN32
    // Printer sources.
    test_ftp_source();
    test_failed_tunnel_login_is_not_retried();
#endif

    // Transport: dial deadline against TEST-NET-3 (unrouted IP).
    test_dial_honors_timeout();

    fs::remove_all(g_dir, ec);
    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::fprintf(stdout, "cover_cache_test: ok\n");
    return 0;
}
