/** @file
 *
 * Plain-data ClientHello summary type, free of ATS API dependencies.
 *
 * Splitting the @ref ja3::ClientHelloSummary struct into a header that does
 * not include @c ts/ts.h lets unit tests construct synthetic summaries and
 * exercise builders such as @ref ja3::build_raw without dragging in the
 * full ATS plugin headers.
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

#include <cstdint>
#include <string>
#include <vector>

namespace ja3
{

/**
 * @brief Parsed TLS ClientHello data shared by JA3-derived methods.
 *
 * This summary preserves the raw ClientHello ordering so JA3, JA3 raw,
 * JAWS v1, and JAWS v2 can each encode the handshake without reparsing
 * the ATS @c TSClientHello object independently.
 */
struct ClientHelloSummary {
  /** Legacy version from the ClientHello header. */
  std::uint16_t legacy_version = 0;
  /** Effective version derived from supported_versions or legacy_version.
   *
   * Retained for log-field consumers that want a single integer for "what
   * was negotiated".  The JAWS v2 @c version_part bitfield and the
   * @c ja3_raw_v2 leading field both prefer @ref supported_versions
   * directly because @ref effective_tls_version drops every value other
   * than the highest non-GREASE entry. */
  std::uint16_t effective_tls_version = 0;
  /** Cipher suites exactly as sent in the ClientHello. */
  std::vector<std::uint16_t> ciphers;
  /** Extension types as reported by the TLS library, in wire order.
   *
   * On OpenSSL this omits GREASE and every extension type OpenSSL does not
   * recognize.  The v1-compatible methods (JA3, JA3_RAW, JA3_RAW_GREASE,
   * JAWS) use this list so their output stays identical to ja3_fingerprint
   * and to previously logged data. */
  std::vector<std::uint16_t> extensions;
  /** Every extension type exactly as sent in the ClientHello, in wire order.
   *
   * Includes GREASE and extension types the TLS library does not recognize.
   * The v2 methods (JA3_V2, JA3_RAW_V2, JA3_RAW_GREASE_V2, JAWSV2) and JA4
   * use this list. */
  std::vector<std::uint16_t> raw_extensions;
  /** Supported groups / curves from the supported_groups extension. */
  std::vector<std::uint16_t> curves;
  /** EC point formats from the ec_point_formats extension. */
  std::vector<std::uint8_t> point_formats;
  /** Versions from the supported_versions extension, wire order preserved.
   *
   * Empty when the extension was absent (e.g. legacy TLS 1.2-only client).
   * GREASE values are preserved in the list so wire-faithful consumers can
   * render them; @ref supported_versions_have_grease tracks their presence
   * for callers that need a cheap presence check. */
  std::vector<std::uint16_t> supported_versions;
  /** SignatureScheme values from the signature_algorithms extension.
   *
   * Wire order, duplicates, and GREASE values are preserved.  Empty when
   * the extension was absent. */
  std::vector<std::uint16_t> signature_algorithms;
  /** Protocol IDs from the application_layer_protocol_negotiation extension.
   *
   * Wire order, duplicates, and GREASE IDs are preserved.  Empty when the
   * extension was absent. */
  std::vector<std::string> alpn_protocols;
  /** True when the cipher suite list contained one or more GREASE values. */
  bool ciphers_have_grease = false;
  /** True when @ref extensions contained one or more GREASE values. */
  bool extensions_have_grease = false;
  /** True when @ref raw_extensions contained one or more GREASE values. */
  bool raw_extensions_have_grease = false;
  /** True when the supported_groups list contained one or more GREASE values. */
  bool curves_have_grease = false;
  /** True when the supported_versions list contained one or more GREASE values. */
  bool supported_versions_have_grease = false;
  /** True when the signature_algorithms list contained one or more GREASE values. */
  bool signature_algorithms_have_grease = false;
};

} // namespace ja3
