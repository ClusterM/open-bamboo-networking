#pragma once

// Reads entries of ZIP archives (.3mf projects): one entry of a local file
// by its central directory (read_entry), or the leading entries of a
// stream (StreamReader).
//
// Covers what Bambu Studio and Orca Slicer write: stored or deflated
// entries, with or without data descriptors. Zip64, encrypted and
// multi-disk archives are rejected.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace obn::zip {

// Reads entry `name` (exact match, '/' separators) of the archive at
// `zip_path` into `*out`. Returns false and leaves `*out` untouched when
// the archive cannot be parsed, the entry is missing, encrypted, uses a
// method other than stored / deflate, would inflate to more than
// `max_size` bytes, or fails its CRC-32 check. `*err` (optional) gets a
// short reason.
bool read_entry(const std::string&         zip_path,
                const std::string&         name,
                std::size_t                max_size,
                std::vector<std::uint8_t>* out,
                std::string*               err = nullptr);

// Reads entries from the front of a ZIP archive as its bytes arrive, for a
// download that cannot seek (the printer's FTP has no REST) and should stop
// as soon as the wanted entry has gone by.
//
// It walks the local headers in file order. An entry with a data
// descriptor (flag bit 3, sizes zero in the local header, which is how
// Studio writes every entry) is delimited by its content: a deflated one by
// the end of its deflate stream, a stored one by the first descriptor
// signature whose CRC-32 and sizes match the bytes before it. Each
// entry's CRC-32 is checked. Reading stops at the central directory.
class StreamReader {
public:
    // `wanted`: entry names in order of preference. The reader is done as
    // soon as wanted[0] is read. `max_entry` caps a kept entry and the
    // bytes searched for the end of a stored entry; `max_total` caps all
    // bytes fed.
    StreamReader(std::vector<std::string> wanted,
                 std::size_t              max_entry,
                 std::size_t              max_total);
    ~StreamReader();
    StreamReader(const StreamReader&)            = delete;
    StreamReader& operator=(const StreamReader&) = delete;

    // Feeds the next bytes of the archive. Returns true while more input
    // is useful; false once the reader has stopped: wanted[0] was read,
    // the local entries ended, a limit was hit, or the input is not an
    // archive it can walk (see stop_reason()).
    bool feed(const std::uint8_t* data, std::size_t len);

    // The most preferred wanted entry read so far; false when none was.
    bool best(std::vector<std::uint8_t>* out, std::string* name = nullptr) const;

    // Why feed() returned false: "found", "end of entries", or an error
    // such as "crc mismatch". Empty while the reader still takes input.
    const std::string& stop_reason() const;

    // True when stop_reason() is "found" or "end of entries": the archive
    // was walked as far as needed, so a miss is a real miss.
    bool complete() const;

    std::uint64_t bytes_fed() const;

private:
    struct Impl;
    Impl* p_;
};

} // namespace obn::zip
