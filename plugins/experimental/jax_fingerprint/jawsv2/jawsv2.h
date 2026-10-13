/** @file
 *
 * JAWS v2 fingerprint encoding for TLS ClientHello messages.
 *
 * Implements the JAWS v2 specification: a compact fingerprint format that
 * encodes cipher suites, extensions, elliptic curves, and EC point formats
 * as frequency-optimized bitfields.  GREASE (RFC 8701) values are excluded
 * from the bitfield and count but their presence can optionally be tracked
 * via a per-section 'g' suffix.
 *
 * @section license License
 *
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>

namespace jawsv2
{

// clang-format off

// =========================================================================
// Anchor arrays (frozen, spec section 3)
// =========================================================================

/** @brief JAWS v2 TLS version anchor array (5 values, IANA registered).
 *
 * Position 0 is the unknown placeholder, used for unregistered codepoints
 * such as the @c 0x7E02 probing value.  Positions 1-4 are the four TLS
 * versions defined by RFC 8446 section 4.2.1 and predecessors.  GREASE versions
 * (RFC 8701 section 2) are filtered before anchor lookup; their presence in the
 * union of @c legacy_version and @c supported_versions triggers the
 * per-section @c 'g' suffix only.
 */
inline constexpr std::array<uint16_t, 5> VERSION_ANCHORS_V2 = {
  0x0000, // [0] Placeholder for unknown / unregistered values
  0x0301, // [1] TLS 1.0 (RFC 2246)
  0x0302, // [2] TLS 1.1 (RFC 4346)
  0x0303, // [3] TLS 1.2 (RFC 5246)
  0x0304, // [4] TLS 1.3 (RFC 8446)
};

/** @brief JAWS v2 cipher suite anchor array (130 values, frequency-ordered).
 *
 * Position 0 is the unknown placeholder.  Positions 1-64 are frequency-ordered
 * modern cipher suites.  Position 65 is a force-included IoT indicator
 * (TLS_AES_128_CCM_SHA256).  Positions 66-75 are force-included ARIA-GCM
 * suites diagnostic of the ESP-IDF default mbedTLS build (added in v2.5).
 * Positions 76-129 are the long-tail legacy / unusual suites restored from
 * the JAWS v1 array (Camellia, SEED, RC4, IDEA, 3DES, DH-static and similar)
 * ordered by their observed v19 rank (added in v2.5).
 *
 * Derived from 55.9 billion requests (February 2026), ~99.99% coverage.
 */
inline constexpr std::array<uint16_t, 130> CIPHER_ANCHORS_V2 = {
  0x0000, // [0]   Placeholder for unknown values
  0xC02F, // [1]   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  0xC02B, // [2]   TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  0xC02C, // [3]   TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
  0xC030, // [4]   TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
  0xC013, // [5]   TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
  0xC014, // [6]   TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
  0x1302, // [7]   TLS_AES_256_GCM_SHA384
  0x1301, // [8]   TLS_AES_128_GCM_SHA256
  0xCCA8, // [9]   TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  0xCCA9, // [10]  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
  0x002F, // [11]  TLS_RSA_WITH_AES_128_CBC_SHA
  0x009C, // [12]  TLS_RSA_WITH_AES_128_GCM_SHA256
  0x0035, // [13]  TLS_RSA_WITH_AES_256_CBC_SHA
  0x009D, // [14]  TLS_RSA_WITH_AES_256_GCM_SHA384
  0x1303, // [15]  TLS_CHACHA20_POLY1305_SHA256
  0xC009, // [16]  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
  0xC00A, // [17]  TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
  0xC027, // [18]  TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
  0xC023, // [19]  TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
  0xC028, // [20]  TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
  0xC024, // [21]  TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
  0x003C, // [22]  TLS_RSA_WITH_AES_128_CBC_SHA256
  0x003D, // [23]  TLS_RSA_WITH_AES_256_CBC_SHA256
  0x000A, // [24]  TLS_RSA_WITH_3DES_EDE_CBC_SHA
  0x009E, // [25]  TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
  0x009F, // [26]  TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
  0xC012, // [27]  TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
  0xC008, // [28]  TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
  0xCCAA, // [29]  TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  0x00FF, // [30]  TLS_EMPTY_RENEGOTIATION_INFO_SCSV
  0x0033, // [31]  TLS_DHE_RSA_WITH_AES_128_CBC_SHA
  0x0039, // [32]  TLS_DHE_RSA_WITH_AES_256_CBC_SHA
  0x0067, // [33]  TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
  0x006B, // [34]  TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
  0x0032, // [35]  TLS_DHE_DSS_WITH_AES_128_CBC_SHA
  0x0038, // [36]  TLS_DHE_DSS_WITH_AES_256_CBC_SHA
  0x0040, // [37]  TLS_DHE_DSS_WITH_AES_128_CBC_SHA256
  0x006A, // [38]  TLS_DHE_DSS_WITH_AES_256_CBC_SHA256
  0x00A2, // [39]  TLS_DHE_DSS_WITH_AES_128_GCM_SHA256
  0x00A3, // [40]  TLS_DHE_DSS_WITH_AES_256_GCM_SHA384
  0xC0AD, // [41]  TLS_ECDHE_ECDSA_WITH_AES_256_CCM
  0xC0AC, // [42]  TLS_ECDHE_ECDSA_WITH_AES_128_CCM
  0xC09D, // [43]  TLS_RSA_WITH_AES_256_CCM
  0xC09C, // [44]  TLS_RSA_WITH_AES_128_CCM
  0xC09F, // [45]  TLS_DHE_RSA_WITH_AES_256_CCM
  0xC09E, // [46]  TLS_DHE_RSA_WITH_AES_128_CCM
  0xC0AF, // [47]  TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8
  0xC0AE, // [48]  TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
  0xC0A1, // [49]  TLS_RSA_WITH_AES_256_CCM_8
  0xC0A0, // [50]  TLS_RSA_WITH_AES_128_CCM_8
  0xC0A3, // [51]  TLS_DHE_RSA_WITH_AES_256_CCM_8
  0xC0A2, // [52]  TLS_DHE_RSA_WITH_AES_128_CCM_8
  0xC004, // [53]  TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA
  0xC00E, // [54]  TLS_ECDH_RSA_WITH_AES_128_CBC_SHA
  0xC025, // [55]  TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256
  0xC029, // [56]  TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256
  0xC02D, // [57]  TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
  0xC031, // [58]  TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256
  0xC005, // [59]  TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA
  0xC00F, // [60]  TLS_ECDH_RSA_WITH_AES_256_CBC_SHA
  0xC026, // [61]  TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384
  0xC02A, // [62]  TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384
  0xC02E, // [63]  TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384
  0xC032, // [64]  TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384
  0xC05C, // [65]  TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256
  0xC060, // [66]  TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256
  0xC061, // [67]  TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
  0xC05D, // [68]  TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
  0xC050, // [69]  TLS_RSA_WITH_ARIA_128_GCM_SHA256
  0xC051, // [70]  TLS_RSA_WITH_ARIA_256_GCM_SHA384
  0xC052, // [71]  TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256
  0xC053, // [72]  TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384
  0xC056, // [73]  TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256
  0xC057, // [74]  TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384
  0x0013, // [75]  TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
  0x1304, // [76]  TLS_AES_128_CCM_SHA256 - IoT indicator
  0x0041, // [77]  TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
  0x0016, // [78]  TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
  0x0084, // [79]  TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
  0x0045, // [80]  TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
  0x0088, // [81]  TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
  0x0087, // [82]  TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA
  0x0044, // [83]  TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA
  0x0096, // [84]  TLS_RSA_WITH_SEED_CBC_SHA
  0x009A, // [85]  TLS_DHE_RSA_WITH_SEED_CBC_SHA
  0x0099, // [86]  TLS_DHE_DSS_WITH_SEED_CBC_SHA
  0xC00D, // [87]  TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA
  0xC003, // [88]  TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA
  0x0005, // [89]  TLS_RSA_WITH_RC4_128_SHA
  0xC011, // [90]  TLS_ECDHE_RSA_WITH_RC4_128_SHA
  0xC007, // [91]  TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
  0x0004, // [92]  TLS_RSA_WITH_RC4_128_MD5
  0x0007, // [93]  TLS_RSA_WITH_IDEA_CBC_SHA
  0x0037, // [94]  TLS_DH_RSA_WITH_AES_256_CBC_SHA
  0x0031, // [95]  TLS_DH_RSA_WITH_AES_128_CBC_SHA
  0x0036, // [96]  TLS_DH_DSS_WITH_AES_256_CBC_SHA
  0x0030, // [97]  TLS_DH_DSS_WITH_AES_128_CBC_SHA
  0x00A0, // [98]  TLS_DH_RSA_WITH_AES_128_GCM_SHA256
  0x00A4, // [99]  TLS_DH_DSS_WITH_AES_128_GCM_SHA256
  0x0069, // [100] TLS_DH_RSA_WITH_AES_256_CBC_SHA256
  0x003F, // [101] TLS_DH_RSA_WITH_AES_128_CBC_SHA256
  0x00A1, // [102] TLS_DH_RSA_WITH_AES_256_GCM_SHA384
  0x0068, // [103] TLS_DH_DSS_WITH_AES_256_CBC_SHA256
  0x003E, // [104] TLS_DH_DSS_WITH_AES_128_CBC_SHA256
  0x00A5, // [105] TLS_DH_DSS_WITH_AES_256_GCM_SHA384
  0x0010, // [106] TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA
  0x000D, // [107] TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA
  0x0043, // [108] TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA
  0x0086, // [109] TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA
  0x0085, // [110] TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA
  0x0042, // [111] TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA
  0x0098, // [112] TLS_DH_RSA_WITH_SEED_CBC_SHA
  0x0097, // [113] TLS_DH_DSS_WITH_SEED_CBC_SHA
  0xC00C, // [114] TLS_ECDH_RSA_WITH_RC4_128_SHA
  0xC002, // [115] TLS_ECDH_ECDSA_WITH_RC4_128_SHA
  0x0081, // [116] Reserved / Unassigned (0xFF85 family neighborhood)
  0x00C4, // [117] TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256
  0x00BE, // [118] TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
  0x00C0, // [119] TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256
  0x00BA, // [120] TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256
  0xC073, // [121] TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
  0xC072, // [122] TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256
  0xC077, // [123] TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
  0xC076, // [124] TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
  0x00C3, // [125] TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256
  0x00BD, // [126] TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256
  0x0009, // [127] TLS_RSA_WITH_DES_CBC_SHA
  0x0015, // [128] TLS_DHE_RSA_WITH_DES_CBC_SHA
  0xFF85, // [129] Reserved for Private Use
};

/** @brief JAWS v2 extension anchor array (31 values, frequency-ordered).
 *
 * Position 0 is the unknown placeholder (using 0xFFFF to avoid collision
 * with SNI which is 0x0000).  Positions 1-19 are frequency-ordered.
 * Positions 20-24 are force-included for traffic-type differentiation.
 * Position 25 is max_fragment_length, restored as an IoT/constrained-device
 * indicator (added in v2.5).  Positions 26-30 are forward-looking
 * force-includes (added in v2.5): encrypted_client_hello,
 * quic_transport_parameters, cookie, ech_outer_extensions, and early_data.
 */
inline constexpr std::array<uint16_t, 31> EXTENSION_ANCHORS_V2 = {
  0xFFFF, // [0]  Placeholder for unknown values
  0x000A, // [1]  supported_groups
  0x000D, // [2]  signature_algorithms
  0x0000, // [3]  server_name (SNI)
  0x0017, // [4]  extended_master_secret
  0x000B, // [5]  ec_point_formats
  0x002B, // [6]  supported_versions
  0x0033, // [7]  key_share
  0xFF01, // [8]  renegotiation_info
  0x002D, // [9]  psk_key_exchange_modes
  0x0005, // [10] status_request (OCSP)
  0x0010, // [11] application_layer_protocol_negotiation (ALPN)
  0x0023, // [12] session_ticket
  0x0012, // [13] signed_certificate_timestamp
  0x0015, // [14] padding
  0x001B, // [15] compress_certificate
  0x0029, // [16] pre_shared_key
  0x0031, // [17] post_handshake_auth
  0x0032, // [18] signature_algorithms_cert
  0x0016, // [19] encrypt_then_mac
  0x3374, // [20] next_protocol_negotiation (legacy NPN)
  0x000F, // [21] heartbeat
  0x0011, // [22] status_request_v2
  0x0018, // [23] token_binding
  0x001C, // [24] record_size_limit
  0x0001, // [25] max_fragment_length (RFC 6066) [FORCE]
  0xFE0D, // [26] encrypted_client_hello (ECH) [FORCE]
  0x0039, // [27] quic_transport_parameters (RFC 9001) [FORCE]
  0x002C, // [28] cookie (RFC 8446 HRR) [FORCE]
  0xFD00, // [29] ech_outer_extensions (ECH companion) [FORCE]
  0x002A, // [30] early_data (RFC 8446 0-RTT) [FORCE]
};

/** @brief JAWS v2 elliptic curves / supported groups anchor array
 *   (49 values, frequency-ordered).
 *
 * Position 0 is the unknown placeholder.  Positions 1-22 are frequency-ordered
 * curves.  Positions 23-30 are force-included for legacy fingerprinting,
 * post-quantum tracking, and bot/scraper detection.  Positions 31-41 are
 * restored long-tail legacy curves (added in v2.5).  Positions 42-48 are
 * named-IANA force-includes (added in v2.7) for client-family resolution:
 * the standalone post-quantum MLKEM trio, the TLS 1.3 brainpool trio, and
 * curveSM2.
 *
 * Positions 4 (secp521r1) and 5 (X25519MLKEM768) are intentionally retained
 * at their original v2.4 bit positions; see spec v2.7-draft changelog
 * "Decisions deferred to v3" item 1: swapping them to match observed
 * frequency would invalidate every existing TLS 1.3 fingerprint that has
 * one but not the other in its curve list.
 */
inline constexpr std::array<uint16_t, 49> CURVE_ANCHORS_V2 = {
  0x0000, // [0]  Placeholder for unknown values
  0x0017, // [1]  secp256r1 / P-256
  0x0018, // [2]  secp384r1 / P-384
  0x001D, // [3]  x25519
  0x0019, // [4]  secp521r1 / P-521
  0x11EC, // [5]  X25519MLKEM768 (post-quantum hybrid)
  0x001E, // [6]  x448
  0x0100, // [7]  ffdhe2048
  0x0101, // [8]  ffdhe3072
  0x0102, // [9]  ffdhe4096
  0x0103, // [10] ffdhe6144
  0x0104, // [11] ffdhe8192
  0x6399, // [12] X25519Kyber768Draft00 (obsolete)
  0x0016, // [13] secp256k1 (Bitcoin curve)
  0x0009, // [14] sect283k1
  0x000B, // [15] sect409k1
  0x000A, // [16] sect283r1
  0x000C, // [17] sect409r1
  0x000D, // [18] sect571k1
  0x000E, // [19] sect571r1
  0x001A, // [20] brainpoolP256r1
  0x001B, // [21] brainpoolP384r1
  0x001C, // [22] brainpoolP512r1
  0x0015, // [23] secp224r1
  0x0013, // [24] secp192r1
  0x0001, // [25] sect163k1
  0x0003, // [26] sect163r2
  0xFE32, // [27] SIKEp503 experiment (bot indicator)
  0x11EB, // [28] SecP256r1MLKEM768 (emerging post-quantum)
  0x11ED, // [29] SecP384r1MLKEM1024 (emerging post-quantum)
  0x4138, // [30] CECPQ2 experiment (bot indicator)
  0x0014, // [31] secp224k1
  0x0012, // [32] secp192k1
  0x0006, // [33] sect233k1
  0x0007, // [34] sect233r1
  0x0002, // [35] sect163r1
  0x0004, // [36] sect193r1
  0x0005, // [37] sect193r2
  0x0008, // [38] sect239k1
  0x000F, // [39] secp160k1
  0x0010, // [40] secp160r1
  0x0011, // [41] secp160r2
  0x0202, // [42] MLKEM1024 - standalone post-quantum [FORCE]
  0x0201, // [43] MLKEM768 - standalone post-quantum [FORCE]
  0x0200, // [44] MLKEM512 - standalone post-quantum [FORCE]
  0x001F, // [45] brainpoolP256r1tls13 (RFC 8734) [FORCE]
  0x0020, // [46] brainpoolP384r1tls13 (RFC 8734) [FORCE]
  0x0021, // [47] brainpoolP512r1tls13 (RFC 8734) [FORCE]
  0x0029, // [48] curveSM2 (RFC 8998) - Chinese national curve [FORCE]
};

/** @brief JAWS v2 EC point format anchor array (4 values).
 *
 * Position 0 is the unknown/empty placeholder.  Positions 1-3 are the
 * defined EC point formats.  Point formats are 8-bit values and cannot
 * be GREASE.
 */
inline constexpr std::array<uint8_t, 4> POINT_FORMAT_ANCHORS_V2 = {
  0xFF, // [0] Placeholder for unknown/empty values
  0x00, // [1] uncompressed
  0x01, // [2] ansiX962_compressed_prime
  0x02, // [3] ansiX962_compressed_char2
};

// clang-format on

// =========================================================================
// Public API
// =========================================================================

/**
 * @brief Check whether a 16-bit value is a GREASE value per RFC 8701.
 *
 * The 16 GREASE values are @c 0x?A?A where both @c ? are the same hex
 * digit, such as @c 0x1A1A.
 *
 * @param[in] value The 16-bit value to check.
 * @return True if @p value is a GREASE value, false otherwise.
 */
inline constexpr bool
is_grease(uint16_t value)
{
  return (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0xFF);
}

/**
 * @brief Encode a JAWS v2 fingerprint from parsed ClientHello data.
 *
 * Produces a string of the form:
 *   @c "j2:{version_part}|{cipher_part}|{ext_part}|{curve_part}|{pf_part}"
 *
 * The version section encodes a deduplicated, GREASE-stripped union of
 * @p legacy_version and the @p supported_versions list against
 * @ref VERSION_ANCHORS_V2; this is the v2.6-draft change that prevents
 * unregistered codepoints (for example @c 0x7E02) from shadowing the
 * client's real TLS 1.3 advertisement the way @c get_effective_tls_version
 * did.  Each remaining section encodes its values as a count and a hex
 * bitfield.  When @p track_grease is true and GREASE values were present
 * in any 16-bit section (versions, ciphers, extensions, curves), the
 * section count is suffixed with @c 'g'.
 *
 * @param[in] legacy_version The ClientHello @c legacy_version field.
 * @param[in] supported_versions Pointer to the @c supported_versions list
 *   exactly as parsed from extension @c 0x002B (wire order, GREASE
 *   preserved); may be @c nullptr when the extension is absent.
 * @param[in] supported_versions_count Number of entries in
 *   @p supported_versions.  Pass 0 when the @c supported_versions
 *   extension is absent so the version section falls back to
 *   @c {legacy_version}.
 * @param[in] ciphers Pointer to cipher suite values from the ClientHello.
 * @param[in] cipher_count Number of cipher suite values.
 * @param[in] extensions Pointer to extension type values from the ClientHello.
 * @param[in] extension_count Number of extension type values.
 * @param[in] curves Pointer to elliptic curve / supported group values.
 * @param[in] curve_count Number of curve values.
 * @param[in] point_formats Pointer to EC point format values (nullptr if
 *   extension absent).
 * @param[in] point_format_count Number of point format values (0 if absent).
 * @param[in] track_grease If true, emit the @c 'g' suffix on sections
 *   where GREASE values were present.
 * @return The JAWS v2 fingerprint string.
 */
std::string fingerprint(uint16_t legacy_version, uint16_t const *supported_versions, size_t supported_versions_count,
                        uint16_t const *ciphers, size_t cipher_count, uint16_t const *extensions, size_t extension_count,
                        uint16_t const *curves, size_t curve_count, uint8_t const *point_formats, size_t point_format_count,
                        bool track_grease);

} // namespace jawsv2
