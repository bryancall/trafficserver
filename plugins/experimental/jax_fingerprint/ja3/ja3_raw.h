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

namespace ja3
{

/**
 * @brief Build the raw JA3 string from a parsed ClientHello summary.
 *
 * Constructs the comma-separated JA3 raw string containing TLS version,
 * cipher suites, extensions, elliptic curves, and EC point formats. The
 * TLS version is supplied by the caller so that v1-style methods can pass
 * @c summary.legacy_version while v2-style methods pass
 * @c summary.effective_tls_version (derived from the @c supported_versions
 * extension per RFC 8446).
 *
 * @param[in] tls_version TLS version to emit as the first JA3 field.
 * @param[in] summary Parsed ClientHello data shared by JA3-derived methods.
 * @param[in] preserve_grease When false, GREASE values (RFC 8701) are
 *   stripped from ciphers, extensions, and curves (standard JA3 behavior).
 *   When true, GREASE values are preserved in the output.
 * @return The raw JA3 string.
 */
std::string build_raw(std::uint16_t tls_version, ClientHelloSummary const &summary, bool preserve_grease);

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
