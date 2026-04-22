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

std::string
ja3::build_raw(std::uint16_t tls_version, ClientHelloSummary const &summary, bool preserve_grease)
{
  std::string raw;
  raw.reserve(256);
  raw.append(std::to_string(tls_version));
  raw.push_back(',');

  if (!summary.ciphers.empty()) {
    std::string encoded;
    bool        first = true;
    for (auto value : summary.ciphers) {
      if (!preserve_grease && ja3::is_grease(value)) {
        continue;
      }
      if (!first) {
        encoded.push_back('-');
      }
      first = false;
      encoded.append(std::to_string(value));
    }
    raw.append(encoded);
  }
  raw.push_back(',');

  if (!summary.extensions.empty()) {
    std::string encoded;
    bool        first = true;
    for (auto value : summary.extensions) {
      if (!preserve_grease && ja3::is_grease(value)) {
        continue;
      }
      if (!first) {
        encoded.push_back('-');
      }
      first = false;
      encoded.append(std::to_string(value));
    }
    raw.append(encoded);
  }
  raw.push_back(',');

  if (!summary.curves.empty()) {
    std::string encoded;
    bool        first = true;
    for (auto value : summary.curves) {
      if (!preserve_grease && ja3::is_grease(value)) {
        continue;
      }
      if (!first) {
        encoded.push_back('-');
      }
      first = false;
      encoded.append(std::to_string(value));
    }
    raw.append(encoded);
  }
  raw.push_back(',');

  if (!summary.point_formats.empty()) {
    raw.append(ja3::encode_byte_buffer(summary.point_formats.data(), static_cast<int>(summary.point_formats.size())));
  }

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
