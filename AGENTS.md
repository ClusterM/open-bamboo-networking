# AGENTS.md

Guide for AI coding agents working in this repository. Read it before changing
code or documentation.

**Keep this file current.** Agents may edit `AGENTS.md` themselves whenever
they learn something about the project that the next agent would need: a new
tool, a changed build or test step, a new trap with the stock plugin, a moved
document, a convention the user stated. Fix or remove statements here that turn
out to be wrong or obsolete in the same change. Keep it a guide for agents: put
protocol facts in `research/` and implementation status in `STATUS.md`, and
link to them instead of copying. Mention the edit to the user in chat.

## Project

Open Bamboo Networking (OBN) is an open-source drop-in replacement for the
proprietary network plugin that Bambu Studio and Orca Slicer download at first
start. It builds two libraries the slicer loads by file name:

- **`bambu_networking`**: the main plugin. Between 100 and 130
  `bambu_network_*` entry points, depending on the ABI series, plus the pure-C
  `ft_*` file-transfer ABI. Sources in `src/`, headers in `include/obn/`.
- **`BambuSource`**: camera live view and the on-printer file browser
  (`Bambu_*` ABI). Sources in `stubs/`.

The ABI belongs to the slicer, not to us. One source tree is compiled once per
supported Studio ABI series (`MM.mm.pp`), selected by `OBN_VERSION`
(`MM.mm.pp.99`) and exposed to the code as `ABI_VERSION` (`0xMMmmpp`).

## Repository map

| Path | What it is |
| --- | --- |
| `include/obn/` | Headers. `bambu_networking.hpp` mirrors Studio's ABI structs for every supported series behind `#if ABI_VERSION >= 0xMMmmpp` gates. |
| `src/abi_*.cpp` | The exported ABI entry points, one file per functional area (`abi_print`, `abi_cloud`, `abi_lan`, `abi_camera`, …). |
| `src/` (rest) | Implementation: `agent.cpp` (core), LAN and cloud sessions, MQTT, FTPS, `:6000` tunnel, signing, cert store, print jobs, cover cache, `camera/` (TUTK). |
| `stubs/` | The `BambuSource` library: tunnel ABI, RTSP client, Windows DirectShow filter, macOS `BambuPlayer`, `live555` stub. |
| `tests/` | ctest unit tests. `probe_plugin.cpp` checks every ABI symbol Studio resolves. `lan_live` is the only test that talks to a printer and skips itself without `OBN_PRINTER_IP` / `OBN_ACCESS_CODE`. |
| `tools/` | Reverse-engineering and maintenance tools, see [Tools](#tools). |
| `research/` | Reverse-engineering reference, see [research/](#research). |
| `packaging/`, `scripts/` | Release installers, the `obn.conf.in` template, `package-dist.sh`. |
| `cmake/` | Vendored dependency setup and slicer conf patching. |
| `.github/workflows/` | `build.yml` (matrix built from `tools/abi_snapshot/v*/`), `abi-compat.yml` (nightly ABI check), `release.yml`. |
| `3rd_party/` | Gitignored local checkouts of BambuStudio, OrcaSlicer and protocol references. May be absent. |

## Documentation: what goes where

Each document has one job. Putting a fact in the wrong one is the most common
review comment.

| Document | Reader | Contains | Does not contain |
| --- | --- | --- | --- |
| [README.md](README.md) | Users | What the project is, downloads, installation, the two ways to run (Developer Mode / cloud mode), feature overview, `obn.conf` keys and environment variables, logging, known issues. | Reverse-engineering detail, evidence, source permalinks, per-model findings. Those go to `research/`. |
| [BUILDING.md](BUILDING.md) | People building from source | Per-platform build steps, `configure` options, manual installation. | — |
| [STATUS.md](STATUS.md) | Contributors | What OBN implements: per-symbol status with the legend marks, deviations from stock, limitations, open risks, how an ABI call maps to our implementation. Section numbers `8.n` match `research/` §8.n. | Protocol facts that are not about our implementation. Link to `research/` instead. |
| [research/](research/INDEX.md) | Anyone writing a compatible plugin | Reverse-engineering facts about Bambu's software, firmware and cloud. | Anything about OBN. See below. |
| [NETWORK_PLUGIN.md](NETWORK_PLUGIN.md) | — | A one-line pointer to `research/INDEX.md`. Leave it as is. | — |
| [tools/plugin_runner/README.md](tools/plugin_runner/README.md) | Tool users | CLI reference of the stock-plugin runner. | — |
| Code comments | Maintainers | Why a field, guard or magic value is the way it is, and where it comes from. May cite a `research/` section. | — |

Rule of thumb:

- A fact about Bambu's plugin, firmware, cloud or slicer goes to `research/`.
- A fact about what our plugin does goes to `STATUS.md` (for contributors) or
  `README.md` (for users).
- The reason behind a line of code goes into a comment next to it.

A new `obn.conf` option touches `include/obn/config.hpp`, `src/config.cpp`,
`packaging/obn.conf.in`, `tests/config_test.cpp` and the configuration table in
`README.md`.

## research/

### Scope: reverse engineering only

`research/` documents how the **stock** system behaves: protocols, wire
formats, firmware behaviour, and what the slicer expects from a plugin. Its
sources are the BambuStudio and OrcaSlicer source trees, MITM captures of the
stock plugin, cross-ABI runs of the stock plugin, and printer-side captures.

It never describes OBN. Do not write there:

- OBN class, method, file or variable names (`Agent::…`,
  `maybe_install_app_cert`, `app_cert_install_sent_`, …);
- OBN policy: when *we* send a command, our latches, our `obn.conf` options;
- "OBN does X", "our plugin sends Y", "we work around Z".

A finding made while running OBN is welcome if it is phrased as a protocol or
firmware finding:

| Wrong | Right |
| --- | --- |
| OBN re-sends `app_cert_install` after a reboot because the cert is gone. | The printer keeps the installed app cert in RAM; it is lost on reboot. |
| Non-stock: our plugin stops after step 5. | If a client stops after step 5 (stock continues with step 6), the printer … |

Sections and table rows that describe stock describe stock only, without the
nuances of other clients.

### Evidence and citations

- Primary evidence is a GitHub permalink into BambuStudio or OrcaSlicer at the
  pinned SHAs. The SHAs and the citation convention are in
  [research/00-intro.md](research/00-intro.md) (**Source citations**). Link
  function ranges (`File.cpp#Lstart-Lend`), not bare files.
- Secondary evidence is a MITM capture or a matrix run. Mark it with an
  **Evidence:** tag naming the kind of evidence, the printer model and the
  firmware or agent version.
- Flag every unconfirmed claim. Never invent symbols, file names or methods.

### Gaps: `**TODO**` lines

When a section lacks a fact that reverse engineering still has to supply:

1. Write what is known. Do not cover the gap with "opaque", "whatever stock
   does" or invented detail.
2. End that subsection with a bold line that states a concrete ask:

   ```markdown
   **TODO**: need capture of stock `update_cert` HTTPS under MITM.
   ```

3. Remove or narrow the TODO in the same edit that brings the evidence.
4. If the gap blocks a compatible plugin, tell the user in chat as well.

### Chapter shape for ABI surfaces (§8.x)

Canonical examples: [08.15-filament.md](research/08.15-filament.md),
[08.01-initialization.md](research/08.01-initialization.md),
[08.02-callbacks.md](research/08.02-callbacks.md).

1. **Intro**: what the surface is and which Studio code drives it (permalink).
2. **Summary table**: `Symbol | Signature`, optionally `Since` and notes. It is
   the source of truth for the full C++ signature.
3. **Common contract** subsection: shared structs, return convention, call
   ordering, deep links to neighbouring chapters.
4. **One `####` subsection per ABI symbol.** The heading is the bare export
   name (`#### 8.5.2. \`bambu_network_get_my_token\``). Inside, in this order:
   - **Parameters.** A `Name | Type | Meaning` table, one row per parameter in
     header order, including `void* agent`. Mark out-parameters in Meaning. A
     symbol without parameters gets one row `| — | — | No parameters. |`. The
     return type is not a row.
   - **Purpose.** One or two sentences.
   - **Studio.** Call sites, what Studio passes and what it does with the
     result, with `#L…` permalinks.
   - **Plugin behaviour.** What any compatible plugin must store, emit or
     guarantee. Contract language, not this repository's code.
   - **Return.** Type and success or error convention; link
     [08.16-errors.md](research/08.16-errors.md) where relevant.

Keep thematic (lifecycle) order; do not sort alphabetically. A step that
belongs to another chapter gets a deep link, not a second copy.

### Hygiene

- When restructuring, fix wrong call order, wrong function names and obsolete
  claims you come across.
- When a measurement contradicts an earlier claim, correct the old text in the
  same change.
- When subsection numbers move, update the cross-links in the same change, then
  run `python3 tools/check_md_links.py`.
- Research markdown, code samples and comments are English only.

## Supporting a new Studio ABI

Summary of the ABI upgrade playbook.

**What an ABI version is.** Studio compares only the first 8 characters of the
plugin version (`MM.mm.pp`), so one series shares one contract. Each series is
a directory `tools/abi_snapshot/vMM.mm.pp/` with `bambu_networking.hpp`,
`NetworkAgent.hpp`, `symbols.txt` and `SOURCE_TAG`.

- Creating that directory adds the series to CI. Commit a snapshot only
  together with the code that ports it.
- We ship one header for all series. New fields go behind
  `#if ABI_VERSION >= 0xMMmmpp`.
- Struct layout decides everything. Studio passes `PrintParams` and similar
  structs **by value**, so mirror every field verbatim and in upstream order,
  even one nothing reads yet.

**How a change shows up.** `abi-compat.yml` runs `tools/check_abi_compat.sh`
nightly against the newest BambuStudio tag. It compares the two upstream
headers and the resolved symbol list with the snapshot, and
`tests/probe_plugin.cpp` with the snapshot.

**Blind spot.** `symbols.txt` records what Studio resolves, not what the stock
plugin exports. A Studio patch release inside the same series can start calling
a symbol that stock already exports and we do not. Diff the stock exports
against `symbols.txt` from time to time.

**Procedure.**

1. `tools/check_abi_compat.sh --refresh --tag=vMM.mm.pp.NN`, then diff the new
   snapshot against the previous series: struct fields (position matters),
   `func_*` typedefs (a changed signature on an existing symbol is the
   dangerous case), new symbols.
2. Port the header behind `ABI_VERSION` gates.
3. Implement or stub the new symbols in the matching `src/abi_*.cpp` and add
   them to `kBambuNetworkSymbols[]` in `tests/probe_plugin.cpp` under the same
   gate. A documented stub that returns a sane error is a valid first step and
   is better than a missing export.
4. Build and run `ctest` for the new series **and** for older ones. A wrong
   gate usually compiles at the newest ABI and breaks an older one.
5. Run `tools/check_abi_compat.sh`, then again with
   `--abi=MM.mm.pp --so=build/libbambu_networking.so`, and
   `python3 tools/check_md_links.py`.

**Finding out what a new surface does.** Cheapest first:

1. Studio source at the matching tag: call site, arguments, use of the result.
2. The stock plugin on the wire through `tools/plugin_runner.sh`. Capture LAN
   MQTT, HTTPS (MITM proxy) and cloud MQTT at the same time; a field can show
   up on any of them.
3. Sentinel values: put an implausible, greppable value into a parameter and
   search every capture. Always use **two sentinel sets and a control run**:
   one alphabetic, one all digits, one with the fields unset. A field that
   becomes a JSON number turns an alphabetic sentinel into `0`. Compare
   captures by key set against the control run.

**Known traps with the stock plugin.**

- `-4030` or `rc=-4` on a `print:*` publish: no device certificate, the plugin
  refuses to sign before sending anything. See `--cert-lan-only` in the runner
  README.
- `403` from `POST /my/task`: the cloud accepts only
  `X-BBL-Client-Name: BambuStudio`; pass `--client-name BambuStudio`.
- `mqtt message verify failed`: usually a reused `sequence_id`, because every
  runner process restarts its counter.
- Cloud login is needed even for LAN runs, because signing material comes from
  the cloud session (`--user-info`).
- The stock plugin aborts under `strace` or `gdb`. Use tcpdump, MITM or MQTT.
- A segfault while the stock plugin unloads is common and does not invalidate a
  capture that already completed.

**When not to implement.** If Studio declares a surface but never calls it,
there is no ground truth and nothing to test against. Mirror the structs and
error codes, say in `research/` that Studio does not use them, note the risk in
`STATUS.md`, and stop. Implement once a Studio version calls the symbol or the
call can be captured. The Print Queue of `02.08.02` is the current example.

## Build and test

```sh
./configure --enable-tests --with-version=02.09.02.99   # tests are off by default;
                                                        # without --with-version the
                                                        # installed slicer is detected
make                                        # build into ./build
make test                                   # ctest

# One ABI series with tests, without touching ./build
cmake -S . -B /tmp/abi-02.09.02 -DOBN_VERSION=02.09.02.99 -DOBN_BUILD_TESTS=ON
cmake --build /tmp/abi-02.09.02 -j"$(nproc)"
(cd /tmp/abi-02.09.02 && ctest --output-on-failure)

python3 tools/check_md_links.py             # after any documentation edit
```

Platform details and all `configure` options are in [BUILDING.md](BUILDING.md).

## Tools

Everything in `tools/` is for development and reverse engineering; nothing
there ships to users. Several tools publish to a real printer or log
credentials, see [Working rules](#working-rules).

**ABI and documentation maintenance**

| Tool | Purpose |
| --- | --- |
| `check_abi_compat.sh` | Compares upstream BambuStudio ABI headers and resolved symbols with `abi_snapshot/`, and our probe symbol list with the snapshot. `--refresh --tag=…` writes a new snapshot; `--abi=… --so=…` also checks the exports of a built library. Needs network access. |
| `abi_snapshot/vMM.mm.pp/` | Data, not a tool: the upstream ABI of each supported series, written by `check_abi_compat.sh --refresh`. Each directory is one CI matrix entry. |
| `check_md_links.py` | Validates internal Markdown links and `#anchors` in the repository's `.md` files. |
| `pin_studio_citations.py` | One-shot helper that rewrote bare `src/slic3r/…` citations in `research/` into permalinks at the pinned SHAs. Already applied; do not run it again on pinned documents. |

**Driving a plugin without the slicer**

| Tool | Purpose |
| --- | --- |
| `plugin_runner.sh`, `plugin_runner/` | Loads a `libbambu_networking.so` for a given ABI (downloads the stock one from Bambu's CDN into `~/.cache/obn-plugin-runner/`, or takes `--plugin-path`), and calls its ABI directly: print actions, raw MQTT publish, cloud HTTP probes, camera URL, `ft_*` jobs. The main way to observe stock behaviour and to compare it with ours. Reference: [plugin_runner/README.md](tools/plugin_runner/README.md). |
| `probe_remote_naming.sh` | Uses the runner to find out how a plugin names the remote file in `start_send_gcode_to_sdcard` and `start_local_print`, then lists the printer's FTPS root. |
| `ft_upload_test.c` | Minimal C program that loads a networking plugin and runs one `ft_*` job (an upload by default) against a printer. |
| `tutk_probe/` | Opens a `bambu:///` camera URL through a `libBambuSource.so` and counts the video samples. Pairs with `plugin_runner --action camera_url --camera-url-out FILE`. |

**Watching and talking to the printer**

| Tool | Purpose |
| --- | --- |
| `mqtt_logger.py` | Prints everything on `device/<serial>/report` and `/request` of the printer's LAN MQTT. Environment: `BAMBU_IP`, `BAMBU_DEV_ID`, `BAMBU_ACCESS_CODE`. Needs `paho-mqtt`. |
| `ssdp_sniffer/` | Binds UDP 2021 and prints the printer announcements as our SSDP parser sees them. Built with `OBN_BUILD_TESTS=ON`; not a ctest test. |
| `bambu6000_client.py` | Shared client library for the TLS `:6000` file-browser protocol. Used by the two tools below. |
| `bambu6000_repl.py` | Interactive REPL for `:6000`: CTRL JSON commands, ability query, upload, download, raw bytes. |
| `bambu6000_ftp_proxy.py` | Plain FTP server on `127.0.0.1:2122` that maps the printer's `:6000` storage (external and internal) to a virtual tree. |
| `bambu_ftp_proxy.py` | Plain FTP server on `127.0.0.1:2121` bridged to the printer's implicit FTPS on `:990`, so ordinary FTP clients work despite its quirks. |
| `upload_experiments.py`, `repl_upload_sweep.py` | Batch and repeated `FILE_UPLOAD` experiments over `:6000`. |

**Instrumenting the slicer (Frida)**

| Tool | Purpose |
| --- | --- |
| `frida_ft_attach.sh`, `frida_ft_upload.js` | Logs the `ft_*` ABI calls of `libbambu_networking.so` in a running Studio and, where the SSL hooks resolve, the plaintext `:6000` traffic. |
| `frida_tutk_attach.sh`, `tutk_ssl_log.js` | Logs the stock `libBambuSource.so` (Device → Files): `Bambu_SendMessage` / `Bambu_ReadSample` and the TUTK SSL layer. |
| `frida_localtunnel_log.js` | Logs the plaintext `:6000` traffic of the stock BambuSource through its `LocalTunnel_*` exports, on Windows or Linux. The log contains the access code. |
| `run_studio_wire.sh` | Starts Bambu Studio for a `:6000` capture with our plugin, whose dynamic OpenSSL makes Frida hooks and `SSLKEYLOGFILE` work. |

**Signing credentials**

| Tool | Purpose |
| --- | --- |
| `extract_key_from_dump.py` | Recovers the app private key, certificate chain and CRL from a memory dump of the user's own Bambu Studio process. Background: [research/10.07-bearssl-crypto-island.md](research/10.07-bearssl-crypto-island.md). |
| `fetch_slicer_credentials.py` | Fetches the app certificate, CRL and key from the cloud certificate endpoint, given the bootstrap secrets the user supplies. `--self-test` runs offline known-answer tests. Background: [research/10.02-secrets.md](research/10.02-secrets.md). |

## Working rules

- **Language.** Code, comments and documentation in the repository are English.
  The chat language follows the user's own settings.
- **Scope of edits.** When the task is a `research/` document, do not edit
  `STATUS.md` or plugin code unless the user asks.
- **Commits.** Do not create git commits unless the user asks.
- **Secrets.** The repository contains no Bambu key material: users supply
  `slicer_cert.pem` and `slicer_key.pem` themselves. Never put private keys,
  certificates, access codes, cloud tokens or vendor secret values into
  sources, tests, fixtures, documentation or commit messages. `research/`
  describes where such secrets live and what shape they have, not their
  values. `.gitignore` excludes `*.pem`, `*.key`, `*cert_id.txt` and `*.log`;
  do not work around it.
- **Hardware.** The runner and the `:6000` tools act on a real printer. Use
  only a printer the user named. Prefer a dry run: `--action sdcard_print`
  with a `dst_file` that does not exist publishes the full `project_file` and
  uploads nothing. On a secured X2D (`01.03.00.00`) that leaves the printer in
  `FAILED` with `print_error` `0x05004002`; clear it with a signed
  `clean_print_error`. Pass `--auto-stop` to anything that can start a print and
  confirm in the MQTT log that `gcode_state` ended idle.
