#pragma once

#include <map>
#include <string>

// Forward-declaration matching <openssl/evp.h>; avoids pulling OpenSSL headers
// into every translation unit that includes this header.
typedef struct evp_pkey_st EVP_PKEY;

namespace obn::signing {

// Printer secured-mode state, derived from push_status print.fun bit 29.
//   Secured — Developer Mode off: firmware reads *_enc and rejects a message
//             that also carries the cleartext field (research/§10.3).
//   On      — Developer Mode on: firmware reads the cleartext field and
//             ignores *_enc.
//   Unknown — no fun frame seen yet. The mode cannot be told apart, so the
//             cleartext is KEPT next to *_enc: a Developer Mode printer needs
//             it, and a secured printer reports fun before its first print, so
//             it leaves Unknown before this matters.
enum class DevMode { Secured, On, Unknown };

// Returns a signed envelope JSON for {"print":{...}} or {"liveview":{"command":"prepare",...}} payloads.
// All other message types pass through unchanged.
//
// When `device_pub` is non-null, device-cert field encryption is applied to
// the payload object *before* signing (so the signature covers the encrypted
// form that goes on the wire): `url_enc` / `param_enc` / `ttcode_enc` are added
// for the field the command carries (url for project_file, param for gcode_line,
// ttcode for prepare).
// `mode` selects what happens to the cleartext field afterwards:
//   Secured — the cleartext is DROPPED (secured firmware reads only *_enc and
//     rejects a message carrying both — research/§10.3);
//   On / Unknown — the cleartext is KEPT (Developer Mode ignores *_enc and
//     reads the cleartext; Unknown keeps it to cover either mode).
// Callers derive `mode` per printer from push_status print.fun bit 29.
// Transforms are idempotent (skipped when the `_enc` field already exists)
// and no-ops when `device_pub` is null or encryption fails, in which case the
// cleartext field is kept (pure-LAN ftp:// path without a device key).
std::string maybe_sign(const std::string& payload_json,
                       EVP_PKEY* device_pub = nullptr,
                       DevMode mode = DevMode::Secured);

// True when maybe_sign() would actually sign `payload_json` — i.e. it carries a
// top-level "print", "upgrade" or signable "liveview" object and a slicer key is
// configured.
// Callers use this to gate a signed publish on the printer having installed the
// app cert this session (a secured printer rejects a signature made before install
// with 84033545 "need reset device pub key").
bool would_sign(const std::string& payload_json);

// Blockwise RSA-PKCS#1 v1.5 encryption of `plaintext` under `pub`, returned as
// base64. The plaintext is split into <=245-byte chunks (the RSA-2048 PKCS#1
// v1.5 ceiling = keylen - 11), each chunk encrypts to one key-sized block, and
// the blocks are concatenated before base64. A short value yields a single
// 256-byte block; longer values (e.g. multi-line G-code) span several. Returns
// "" on failure, writing a reason to `err` when non-null. This is the
// `EncryptField` primitive shared by `url_enc` / `param_enc`.
std::string rsa_pkcs1v15_encrypt_b64(EVP_PKEY* pub, const std::string& plaintext,
                                     std::string* err = nullptr);

// Signs raw bytes with the slicer key.
// Returns the base64-encoded RSA-PKCS#1 v1.5 + SHA-256 signature.
std::string sign_bytes(const std::string& data);

// Computes the x-bbl-device-security-sign header value for cloud REST
// requests: a raw RSA PKCS#1 v1.5 signature (no hash) over the current Unix
// time in milliseconds, base64-encoded. Matches the proprietary plugin, which
// signs a fresh timestamp (not the request body) for replay protection.
// Returns "" when no slicer key is configured (the caller should omit the
// header rather than fail — it is only enforced on signed writes).
std::string device_security_sign();

// Adds the proof-of-possession pair to `headers`: x-bbl-app-certification-id
// (app_certification_id(), `issuer:serial.lower()` — NOT the MQTT cert_id
// form, which the cloud rejects with 403) and x-bbl-device-security-sign.
// Leaves `headers` untouched and returns false when the slicer key or cert is
// missing, so callers never send blank values.
bool add_pop_headers(std::map<std::string, std::string>& headers);

// Standard base64 encoding (RFC 4648, with padding).
std::string base64_encode(const unsigned char* data, std::size_t len);

// Returns the cert_id string used in the MQTT envelope header.
// Derived from the leaf of slicer_cert.pem:
//   lowercase_hex(serial) + issuer_RFC2253  (no separator).
// Returns empty string when the cert is absent or unparseable.
const std::string& slicer_cert_id();

// Returns the value for the HTTP `x-bbl-app-certification-id` header used on
// secured-printer REST writes (e.g. POST /my/task). DIFFERENT serialization
// from slicer_cert_id(): `issuer_RFC2253 + ":" + serial.lower()`, from the
// same leaf. Returns "" when the cert is absent or unparseable.
const std::string& app_certification_id();

// PEM chain of the slicer (app) certificate matching slicer_key.pem, read
// from config_dir/slicer_cert.pem (or obn.conf slicer_cert_pem). Source of
// MQTT/HTTP cert_id and of security.app_cert_install. "" when absent.
std::string slicer_cert_pem();

// PEM CRL entry accompanying the app certificate, read from
// config_dir/slicer_crl.pem. "" when the file is absent.
std::string slicer_crl_pem();

// True when slicer_cert.pem + slicer_crl.pem are present and parse as X.509
// (config paths or config_dir defaults). Expiry / CRL nextUpdate / revocation
// WARN once then still return true — firmware accepts expired official CRLs
// (see research/10.02-secrets.md). Gates fire-and-forget app_cert_install
// (no private key needed). Hot path: callers should skip this after a
// successful install for the device (Studio polls ~1 Hz).
bool slicer_app_cert_usable();

// True when a PEM blob carries the full 3-cert app chain firmware needs to
// build a path to its BBL CA root (leaf -> intermediate -> application_root);
// fewer blocks install as SUCCESS but every signed command then fails with
// err 84033547 (research/08.04-lan.md). Empty blob -> false.
bool app_cert_chain_complete(const std::string& pem);

// True when a slicer private key (slicer_key.pem or obn.conf slicer_key_pem)
// is loaded, i.e. maybe_sign() can actually produce a signature. Cheap: the
// key is parsed once and cached.
bool slicer_signing_key_present();

} // namespace obn::signing
