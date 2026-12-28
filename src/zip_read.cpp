#include "obn/zip_read.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <fstream>

namespace obn::zip {

namespace {

constexpr std::uint32_t kEocdSig    = 0x06054b50;
constexpr std::uint32_t kCentralSig = 0x02014b50;
constexpr std::uint32_t kLocalSig   = 0x04034b50;
constexpr std::size_t   kEocdLen    = 22;
constexpr std::size_t   kCentralLen = 46;
constexpr std::size_t   kLocalLen   = 30;
constexpr std::size_t   kMaxComment = 0xffff;

// A .3mf has a few dozen entries (~100 bytes each in the central
// directory); these caps only bound the reads for a damaged archive.
constexpr std::uint32_t kMaxCentralDir = std::uint32_t{16} << 20;
constexpr std::uint32_t kMaxPacked     = std::uint32_t{16} << 20;

std::uint16_t le16(const std::uint8_t* p)
{
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

std::uint32_t le32(const std::uint8_t* p)
{
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

bool fail(std::string* err, const char* why)
{
    if (err) *err = why;
    return false;
}

bool read_at(std::ifstream& f, std::uint64_t off, std::size_t n,
             std::vector<std::uint8_t>* buf)
{
    buf->assign(n, 0);
    f.clear();
    f.seekg(static_cast<std::streamoff>(off));
    if (!f) return false;
    if (n == 0) return true;
    f.read(reinterpret_cast<char*>(buf->data()),
           static_cast<std::streamsize>(n));
    return static_cast<std::size_t>(f.gcount()) == n;
}

bool inflate_raw(const std::vector<std::uint8_t>& in,
                 std::vector<std::uint8_t>*       out)
{
    z_stream zs{};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
    std::uint8_t none = 0;
    zs.next_in   = const_cast<Bytef*>(in.data());
    zs.avail_in  = static_cast<uInt>(in.size());
    zs.next_out  = out->empty() ? &none : out->data();
    zs.avail_out = static_cast<uInt>(out->size());
    const int rc = inflate(&zs, Z_FINISH);
    const uLong produced = zs.total_out;
    inflateEnd(&zs);
    return rc == Z_STREAM_END && produced == out->size();
}

} // namespace

bool read_entry(const std::string&         zip_path,
                const std::string&         name,
                std::size_t                max_size,
                std::vector<std::uint8_t>* out,
                std::string*               err)
{
    if (!out) return fail(err, "no output buffer");
    std::ifstream f(zip_path, std::ios::binary | std::ios::ate);
    if (!f) return fail(err, "cannot open archive");
    const std::streamoff end = f.tellg();
    if (end < static_cast<std::streamoff>(kEocdLen)) {
        return fail(err, "not a zip archive");
    }
    const std::uint64_t size = static_cast<std::uint64_t>(end);

    // The end-of-central-directory record is the last 22 bytes plus an
    // optional comment of up to 64 KiB; scan backwards for a signature
    // whose comment length runs exactly to the end of the file.
    const std::size_t tail_len = static_cast<std::size_t>(
        std::min<std::uint64_t>(size, kEocdLen + kMaxComment));
    std::vector<std::uint8_t> tail;
    if (!read_at(f, size - tail_len, tail_len, &tail)) {
        return fail(err, "read failed");
    }
    std::size_t eocd = std::string::npos;
    for (std::size_t i = tail_len - kEocdLen + 1; i-- > 0;) {
        if (le32(&tail[i]) == kEocdSig &&
            i + kEocdLen + le16(&tail[i + 20]) == tail_len) {
            eocd = i;
            break;
        }
    }
    if (eocd == std::string::npos) {
        return fail(err, "no end of central directory record");
    }
    const std::uint8_t* e        = &tail[eocd];
    const std::uint16_t disk     = le16(e + 4);
    const std::uint16_t cd_disk  = le16(e + 6);
    const std::uint16_t on_disk  = le16(e + 8);
    const std::uint16_t entries  = le16(e + 10);
    const std::uint32_t cd_size  = le32(e + 12);
    const std::uint32_t cd_off   = le32(e + 16);
    if (entries == 0xffff || cd_size == 0xffffffffu || cd_off == 0xffffffffu) {
        return fail(err, "zip64 archive");
    }
    if (disk != 0 || cd_disk != 0 || on_disk != entries) {
        return fail(err, "multi-disk archive");
    }
    const std::uint64_t eocd_off = size - tail_len + eocd;
    if (static_cast<std::uint64_t>(cd_off) + cd_size > eocd_off ||
        cd_size > kMaxCentralDir) {
        return fail(err, "central directory out of bounds");
    }
    std::vector<std::uint8_t> cd;
    if (!read_at(f, cd_off, cd_size, &cd)) return fail(err, "read failed");

    std::size_t pos = 0;
    for (std::uint16_t i = 0; i < entries; ++i) {
        if (cd.size() - pos < kCentralLen || le32(&cd[pos]) != kCentralSig) {
            return fail(err, "bad central directory entry");
        }
        const std::uint8_t* c      = &cd[pos];
        const std::uint16_t flags  = le16(c + 8);
        const std::uint16_t method = le16(c + 10);
        const std::uint32_t crc    = le32(c + 16);
        const std::uint32_t csize  = le32(c + 20);
        const std::uint32_t usize  = le32(c + 24);
        const std::uint16_t nlen   = le16(c + 28);
        const std::size_t   rec    = kCentralLen + nlen + le16(c + 30) +
                                     le16(c + 32);
        const std::uint32_t loff   = le32(c + 42);
        if (cd.size() - pos < rec) {
            return fail(err, "bad central directory entry");
        }
        const bool hit = nlen == name.size() &&
            std::memcmp(c + kCentralLen, name.data(), nlen) == 0;
        pos += rec;
        if (!hit) continue;

        if (flags & 0x1) return fail(err, "encrypted entry");
        if (csize == 0xffffffffu || usize == 0xffffffffu ||
            loff == 0xffffffffu) {
            return fail(err, "zip64 entry");
        }
        if (usize > max_size) return fail(err, "entry too large");
        if (method != 0 && method != 8) {
            return fail(err, "unsupported compression method");
        }
        if (method == 0 ? csize != usize : csize > kMaxPacked) {
            return fail(err, "bad entry sizes");
        }

        std::vector<std::uint8_t> lh;
        if (!read_at(f, loff, kLocalLen, &lh) || le32(lh.data()) != kLocalSig) {
            return fail(err, "bad local header");
        }
        const std::uint64_t data_off = static_cast<std::uint64_t>(loff) +
            kLocalLen + le16(&lh[26]) + le16(&lh[28]);
        if (data_off + csize > cd_off) {
            return fail(err, "entry data out of bounds");
        }
        std::vector<std::uint8_t> packed;
        if (!read_at(f, data_off, csize, &packed)) {
            return fail(err, "read failed");
        }

        std::vector<std::uint8_t> data;
        if (method == 0) {
            data = std::move(packed);
        } else {
            data.assign(usize, 0);
            if (!inflate_raw(packed, &data)) return fail(err, "inflate failed");
        }
        uLong sum = crc32(0L, Z_NULL, 0);
        if (!data.empty()) {
            sum = crc32(sum, data.data(), static_cast<uInt>(data.size()));
        }
        if (sum != crc) return fail(err, "crc mismatch");
        *out = std::move(data);
        return true;
    }
    return fail(err, "entry not found");
}

// ---------------------------------------------------------------------------
// StreamReader
// ---------------------------------------------------------------------------

namespace {
constexpr std::uint32_t kDescriptorSig = 0x08074b50;
}

struct StreamReader::Impl {
    enum class St { Header, Known, StoredScan, Inflate, Descriptor, Stopped };

    std::vector<std::string> wanted;
    std::size_t              max_entry = 0;
    std::size_t              max_total = 0;
    std::uint64_t            fed       = 0;
    std::vector<std::uint8_t> in;  // input not consumed yet
    St                       st = St::Header;
    std::string              reason;

    // Entry being read.
    std::string               name;
    int                       rank   = -1;  // index in `wanted`, -1: skip
    std::uint16_t             method = 0;
    std::uint32_t             crc    = 0;   // local header (no descriptor)
    std::uint32_t             usize  = 0;
    std::uint32_t             remaining = 0;
    std::vector<std::uint8_t> data;         // kept bytes (rank >= 0)
    // Stored entry with a descriptor: `in` holds its bytes from index 0.
    std::size_t               scan    = 0;
    std::size_t               crc_pos = 0;
    uLong                     run_crc = 0;
    // Deflated entry with a descriptor.
    z_stream                  zs{};
    bool                      zs_live = false;
    uLong                     out_crc = 0;
    std::uint64_t             out_len = 0;
    std::uint64_t             packed_len = 0;

    int                       best_rank = -1;
    std::vector<std::uint8_t> best;
    std::string               best_name;

    ~Impl() { end_inflate(); }

    void end_inflate()
    {
        if (zs_live) inflateEnd(&zs);
        zs_live = false;
    }

    void stop(const char* why)
    {
        if (st == St::Stopped) return;
        st     = St::Stopped;
        reason = why;
        end_inflate();
        in.clear();
        in.shrink_to_fit();
    }

    void consume(std::size_t n) { in.erase(in.begin(), in.begin() + n); }

    void keep(const std::uint8_t* p, std::size_t n)
    {
        if (rank < 0 || n == 0) return;
        if (data.size() + n > max_entry) {
            rank = -1;  // too large to keep; still walked past
            data.clear();
            return;
        }
        data.insert(data.end(), p, p + n);
    }

    void commit(std::vector<std::uint8_t> bytes)
    {
        if (rank < 0 || bytes.empty()) return;
        if (best_rank < 0 || rank < best_rank) {
            best_rank = rank;
            best      = std::move(bytes);
            best_name = name;
        }
        if (best_rank == 0) stop("found");
    }

    // One step of the state machine; false when it needs more input or has
    // stopped.
    bool step()
    {
        switch (st) {
        case St::Header:     return header();
        case St::Known:      return known();
        case St::StoredScan: return stored_scan();
        case St::Inflate:    return inflate_some();
        case St::Descriptor: return descriptor();
        case St::Stopped:    return false;
        }
        return false;
    }

    bool header()
    {
        if (in.size() < 4) return false;
        const std::uint32_t sig = le32(in.data());
        if (sig == kCentralSig || sig == kEocdSig) {
            stop("end of entries");
            return false;
        }
        if (sig != kLocalSig) {
            stop("bad local header");
            return false;
        }
        if (in.size() < kLocalLen) return false;
        const std::uint8_t* h     = in.data();
        const std::uint16_t flags = le16(h + 6);
        method                    = le16(h + 8);
        crc                       = le32(h + 14);
        const std::uint32_t csize = le32(h + 18);
        usize                     = le32(h + 22);
        const std::size_t   nlen  = le16(h + 26);
        const std::size_t   hlen  = kLocalLen + nlen + le16(h + 28);
        if (in.size() < hlen) return false;
        name.assign(reinterpret_cast<const char*>(h + kLocalLen), nlen);
        consume(hlen);

        if (flags & 0x1) {
            stop("encrypted entry");
            return false;
        }
        rank = -1;
        for (std::size_t i = 0; i < wanted.size(); ++i) {
            if (wanted[i] == name) {
                rank = static_cast<int>(i);
                break;
            }
        }
        data.clear();

        if (!(flags & 0x8)) {
            if (csize == 0xffffffffu || usize == 0xffffffffu) {
                stop("zip64 entry");
                return false;
            }
            if ((method != 0 && method != 8) || usize > max_entry ||
                (method == 0 && csize != usize)) {
                rank = -1;  // skipped by its size, never kept
            }
            remaining = csize;
            st        = St::Known;
            return true;
        }
        if (method == 8) {
            zs = z_stream{};
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
                stop("inflate failed");
                return false;
            }
            zs_live    = true;
            out_crc    = crc32(0L, Z_NULL, 0);
            out_len    = 0;
            st         = St::Inflate;
            return true;
        }
        if (method == 0) {
            scan    = 0;
            crc_pos = 0;
            run_crc = crc32(0L, Z_NULL, 0);
            st      = St::StoredScan;
            return true;
        }
        // Neither the local header nor the data says where it ends.
        stop("unsupported compression method");
        return false;
    }

    bool known()
    {
        const std::size_t n = std::min<std::size_t>(remaining, in.size());
        keep(in.data(), n);
        consume(n);
        remaining -= static_cast<std::uint32_t>(n);
        if (remaining > 0) return false;
        if (rank >= 0) {
            std::vector<std::uint8_t> out;
            if (method == 0) {
                out = std::move(data);
            } else {
                out.assign(usize, 0);
                if (!inflate_raw(data, &out)) {
                    stop("inflate failed");
                    return false;
                }
            }
            uLong sum = crc32(0L, Z_NULL, 0);
            if (!out.empty()) {
                sum = crc32(sum, out.data(), static_cast<uInt>(out.size()));
            }
            if (sum != crc) {
                stop("crc mismatch");
                return false;
            }
            commit(std::move(out));
            if (st == St::Stopped) return false;
        }
        st = St::Header;
        return true;
    }

    // A stored entry ends at the first descriptor signature that is
    // followed by the CRC-32 and the size of the bytes before it.
    bool stored_scan()
    {
        while (scan + 16 <= in.size()) {
            if (le32(&in[scan]) == kDescriptorSig) {
                if (scan > crc_pos) {
                    run_crc = crc32(run_crc, &in[crc_pos],
                                    static_cast<uInt>(scan - crc_pos));
                    crc_pos = scan;
                }
                const std::uint8_t* d = &in[scan + 4];
                if (le32(d) == run_crc && le32(d + 4) == scan &&
                    le32(d + 8) == scan) {
                    std::vector<std::uint8_t> out;
                    if (rank >= 0) out.assign(in.begin(), in.begin() + scan);
                    consume(scan + 16);
                    commit(std::move(out));
                    if (st == St::Stopped) return false;
                    st = St::Header;
                    return true;
                }
            }
            ++scan;
        }
        if (in.size() > max_entry + 16) stop("stored entry too large");
        return false;
    }

    bool inflate_some()
    {
        if (in.empty()) return false;
        zs.next_in  = in.data();
        zs.avail_in = static_cast<uInt>(in.size());
        std::uint8_t chunk[16 * 1024];
        int rc = Z_OK;
        do {
            zs.next_out  = chunk;
            zs.avail_out = sizeof(chunk);
            rc = inflate(&zs, Z_NO_FLUSH);
            const std::size_t got = sizeof(chunk) - zs.avail_out;
            if (got) {
                out_crc = crc32(out_crc, chunk, static_cast<uInt>(got));
                out_len += got;
                keep(chunk, got);
            }
            if (rc == Z_BUF_ERROR && zs.avail_in == 0) {
                rc = Z_OK;  // needs more input
                break;
            }
            if (rc != Z_OK && rc != Z_STREAM_END) {
                stop("inflate failed");
                return false;
            }
        } while (rc == Z_OK && (zs.avail_in > 0 || zs.avail_out == 0));
        consume(in.size() - zs.avail_in);
        if (rc != Z_STREAM_END) return false;
        packed_len = zs.total_in;
        end_inflate();
        st = St::Descriptor;
        return true;
    }

    bool descriptor()
    {
        if (in.size() < 4) return false;
        const bool        has_sig = le32(in.data()) == kDescriptorSig;
        const std::size_t len     = has_sig ? 16 : 12;
        if (in.size() < len) return false;
        const std::uint8_t* d = in.data() + (has_sig ? 4 : 0);
        if (le32(d) != out_crc) {
            stop("crc mismatch");
            return false;
        }
        if (le32(d + 4) != static_cast<std::uint32_t>(packed_len) ||
            le32(d + 8) != static_cast<std::uint32_t>(out_len)) {
            stop("bad data descriptor");
            return false;
        }
        consume(len);
        commit(std::move(data));
        if (st == St::Stopped) return false;
        st = St::Header;
        return true;
    }
};

StreamReader::StreamReader(std::vector<std::string> wanted,
                           std::size_t              max_entry,
                           std::size_t              max_total)
    : p_(new Impl)
{
    p_->wanted    = std::move(wanted);
    p_->max_entry = max_entry;
    p_->max_total = max_total;
    if (p_->wanted.empty()) p_->stop("nothing wanted");
}

StreamReader::~StreamReader() { delete p_; }

bool StreamReader::feed(const std::uint8_t* data, std::size_t len)
{
    if (p_->st == Impl::St::Stopped) return false;
    if (len) {
        p_->fed += len;
        p_->in.insert(p_->in.end(), data, data + len);
    }
    while (p_->step()) {}
    if (p_->st != Impl::St::Stopped && p_->fed > p_->max_total) {
        p_->stop("download limit reached");
    }
    return p_->st != Impl::St::Stopped;
}

bool StreamReader::best(std::vector<std::uint8_t>* out, std::string* name) const
{
    if (p_->best_rank < 0) return false;
    if (out) *out = p_->best;
    if (name) *name = p_->best_name;
    return true;
}

const std::string& StreamReader::stop_reason() const { return p_->reason; }

bool StreamReader::complete() const
{
    return p_->reason == "found" || p_->reason == "end of entries";
}

std::uint64_t StreamReader::bytes_fed() const { return p_->fed; }

} // namespace obn::zip
