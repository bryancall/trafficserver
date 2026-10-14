/** @file
 *
 * Shared JA3 raw string builder implementation.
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

#include "ja3_raw.h"
#include "utils.h"
#include "common/client_hello_parsing.h"

#include <openssl/md5.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace
{

// Render a list of u16 values as JA3's "-"-separated decimal field, with
// optional GREASE filtering.  The body is identical for every JA3 field
// (ciphers, extensions, curves, and the v2 signature algorithms); inlining it
// here keeps build_raw and build_raw_v2 from re-implementing the same loop for
// each field.
void
append_dash_list(std::string &out, std::vector<std::uint16_t> const &values, bool preserve_grease)
{
  if (values.empty()) {
    return;
  }
  bool first = true;
  for (auto value : values) {
    if (!preserve_grease && ja3::is_grease(value)) {
      continue;
    }
    if (!first) {
      out.push_back('-');
    }
    first = false;
    out.append(std::to_string(value));
  }
}

// Render ALPN protocol IDs as "-"-separated lowercase hex of their bytes.  The
// IDs are arbitrary bytes and commonly contain "-", ",", or "/", so they cannot
// be emitted as text without breaking the field structure.
void
append_alpn_list(std::string &out, std::vector<std::string> const &protocols, bool preserve_grease)
{
  constexpr char hex_digits[] = "0123456789abcdef";

  bool first = true;
  for (auto const &protocol : protocols) {
    if (!preserve_grease && ja3::is_grease_alpn(protocol)) {
      continue;
    }
    if (!first) {
      out.push_back('-');
    }
    first = false;
    for (unsigned char const byte : protocol) {
      out.push_back(hex_digits[byte >> 4]);
      out.push_back(hex_digits[byte & 0x0F]);
    }
  }
}

void
append_ja3_body(std::string &raw, std::vector<std::uint16_t> const &extensions, ja3::ClientHelloSummary const &summary,
                bool preserve_grease)
{
  append_dash_list(raw, summary.ciphers, preserve_grease);
  raw.push_back(',');
  append_dash_list(raw, extensions, preserve_grease);
  raw.push_back(',');
  append_dash_list(raw, summary.curves, preserve_grease);
  raw.push_back(',');

  if (!summary.point_formats.empty()) {
    raw.append(ja3::encode_byte_buffer(summary.point_formats.data(), static_cast<int>(summary.point_formats.size())));
  }
}

} // anonymous namespace

std::string
ja3::build_raw(std::uint16_t tls_version, std::vector<std::uint16_t> const &extensions, ClientHelloSummary const &summary,
               bool preserve_grease)
{
  std::string raw;
  raw.reserve(256);
  raw.append(std::to_string(tls_version));
  raw.push_back(',');
  append_ja3_body(raw, extensions, summary, preserve_grease);
  return raw;
}

std::string
ja3::build_raw_v2(ClientHelloSummary const &summary, bool preserve_grease)
{
  std::string raw;
  raw.reserve(256);

  // legacy_version always leads the list and is never GREASE per RFC 8446
  // section 4.1.2; emit it unconditionally so a downstream consumer can recover it
  // even when supported_versions is absent or all-GREASE.
  raw.append(std::to_string(summary.legacy_version));
  for (auto version : summary.supported_versions) {
    if (!preserve_grease && ja3::is_grease(version)) {
      continue;
    }
    raw.push_back('-');
    raw.append(std::to_string(version));
  }
  raw.push_back(',');
  append_ja3_body(raw, summary.raw_extensions, summary, preserve_grease);

  // The signature algorithms and ALPN protocol IDs trail the JA3 body so that
  // fields 1-5 keep their positions.  Each comma is emitted even when its
  // extension is absent so that consumers can always split the string into
  // seven fields.
  raw.push_back(',');
  append_dash_list(raw, summary.signature_algorithms, preserve_grease);
  raw.push_back(',');
  append_alpn_list(raw, summary.alpn_protocols, preserve_grease);
  return raw;
}

std::string
ja3::md5_hash_raw(std::string_view raw)
{
  constexpr int hex_buffer_length = 2 * MD5_DIGEST_LENGTH + 1;

  unsigned char digest[MD5_DIGEST_LENGTH];
  MD5(reinterpret_cast<unsigned char const *>(raw.data()), raw.size(), digest);

  char hex[hex_buffer_length];
  for (std::size_t i = 0; i < MD5_DIGEST_LENGTH; ++i) {
    std::snprintf(&hex[i * 2], sizeof(hex) - (i * 2), "%02x", static_cast<unsigned int>(digest[i]));
  }
  return {hex};
}
