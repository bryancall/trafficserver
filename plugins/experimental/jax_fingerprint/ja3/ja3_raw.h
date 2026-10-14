/** @file
 *
 * Shared JA3 raw string builder for the jax_fingerprint plugin.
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

#include "common/client_hello_summary_data.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ja3
{

/**
 * @brief Build the raw JA3 string from a parsed ClientHello summary.
 *
 * Constructs the comma-separated JA3 raw string containing TLS version,
 * cipher suites, extensions, elliptic curves, and EC point formats. The
 * TLS version is supplied by the caller so that canonical JA3-style methods
 * can pass @c summary.legacy_version while single-version variants can pass
 * @c summary.effective_tls_version (derived from the @c supported_versions
 * extension per RFC 8446).  Use @ref build_raw_v2 for the list-form raw v2
 * leading field.
 *
 * The extension list is likewise supplied by the caller: the v1-compatible
 * methods pass @c summary.extensions, the list as reported by the TLS
 * library, so their output stays identical to ja3_fingerprint, while JA3_V2
 * passes @c summary.raw_extensions.
 *
 * @param[in] tls_version TLS version to emit as the first JA3 field.
 * @param[in] extensions Extension types to emit as the third JA3 field.
 * @param[in] summary Parsed ClientHello data shared by JA3-derived methods.
 * @param[in] preserve_grease When false, GREASE values (RFC 8701) are
 *   stripped from ciphers, extensions, and curves (standard JA3 behavior).
 *   When true, GREASE values are preserved in the output.
 * @return The raw JA3 string.
 */
std::string build_raw(std::uint16_t tls_version, std::vector<std::uint16_t> const &extensions, ClientHelloSummary const &summary,
                      bool preserve_grease);

/**
 * @brief Build the v2-flavored raw JA3 string from a parsed ClientHello summary.
 *
 * Identical to @ref build_raw except for the leading TLS version field and
 * trailing sixth and seventh fields.  The leading field is rendered as a `-`-separated
 * list:
 *   @c legacy_version[-sv_entry]*
 * with the @c supported_versions extension entries (extension @c 0x002B)
 * appended in wire order.  The list form is the v2.6-draft recomputability
 * change: a downstream consumer holding only the @c ja3_raw_v2 string can
 * partition the list, dedupe, filter GREASE, and re-derive the JAWS v2
 * @c version_part bitfield exactly as the producer emitted it.  The single-
 * integer leading field used by canonical JA3 cannot carry that information
 * and was the root cause of the @c j2:32258 production bug (YTSATS-4918).
 *
 * The extension field holds @c summary.raw_extensions, every extension type
 * on the wire, including GREASE and types the TLS library does not
 * recognize.
 *
 * The sixth field holds the @c signature_algorithms extension values
 * (extension @c 0x000D) in wire order with duplicates preserved, so that
 * JA4's c section can be recomputed from the raw string.  The seventh field
 * holds the @c application_layer_protocol_negotiation protocol IDs
 * (extension @c 0x0010) in wire order with duplicates preserved, each
 * rendered as the lowercase hex of its bytes.  Each field is empty when its
 * extension is absent, so the string always has seven fields:
 *   @c versions,ciphers,extensions,curves,point_formats,signature_algorithms,alpn
 *
 * @param[in] summary Parsed ClientHello data shared by JA3-derived methods.
 * @param[in] preserve_grease When false, GREASE values (RFC 8701) are
 *   stripped from the version list and from ciphers, extensions, curves,
 *   signature algorithms, and ALPN protocol IDs.  @c legacy_version is never GREASE per RFC 8446 section 4.1.2 and is
 *   always emitted.  When true, GREASE values are preserved everywhere.
 * @return The v2-flavored raw JA3 string.
 */
std::string build_raw_v2(ClientHelloSummary const &summary, bool preserve_grease);

/**
 * @brief Compute the canonical JA3 MD5 fingerprint of a raw JA3 string.
 *
 * Returns the lowercase hexadecimal representation of the full MD5 digest
 * of @p raw, matching the standard JA3 fingerprint format.
 *
 * @param[in] raw The raw JA3 string (as produced by @ref build_raw).
 * @return The MD5-based JA3 fingerprint as a lowercase hex string.
 */
std::string md5_hash_raw(std::string_view raw);

} // namespace ja3
