/** @file
 *
 * TS-free TLS ClientHello parsing helpers shared by JA fingerprint methods.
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

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace ja3
{

/**
 * @brief Check whether a 16-bit TLS value is a GREASE value.
 *
 * @param[in] value The 16-bit TLS value to inspect.
 * @return True when @p value is one of the 16 RFC 8701 GREASE values.
 */
constexpr bool
is_grease(std::uint16_t value)
{
  return (value & 0x0F0F) == 0x0A0A && (value >> 8) == (value & 0xFF);
}

/**
 * @brief Check whether an ALPN protocol ID is a GREASE value.
 *
 * @param[in] protocol The ALPN protocol ID bytes.
 * @return True when @p protocol is two bytes long and those bytes form one
 *   of the 16 RFC 8701 GREASE values.
 */
constexpr bool
is_grease_alpn(std::string_view protocol)
{
  return protocol.size() == 2 && is_grease((static_cast<std::uint16_t>(static_cast<unsigned char>(protocol[0])) << 8) |
                                           static_cast<unsigned char>(protocol[1]));
}

/**
 * @brief Parse the effective TLS version from a supported_versions extension.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[in] legacy_version Version from the ClientHello legacy_version field.
 * @return The highest non-GREASE version, or @p legacy_version on malformed
 *   input or when no non-GREASE version is present.
 */
inline std::uint16_t
get_effective_tls_version(unsigned char const *buf, std::size_t buflen, std::uint16_t legacy_version)
{
  if (buf == nullptr || buflen < 1) {
    return legacy_version;
  }

  std::size_t versions_len = buf[0];
  if (versions_len == 0 || buflen < versions_len + 1 || (versions_len % 2) != 0) {
    return legacy_version;
  }

  std::uint16_t max_version = 0;
  for (std::size_t i = 1; i + 1 < versions_len + 1; i += 2) {
    std::uint16_t const version = (static_cast<std::uint16_t>(buf[i]) << 8) | buf[i + 1];
    if (!ja3::is_grease(version) && version > max_version) {
      max_version = version;
    }
  }

  return max_version == 0 ? legacy_version : max_version;
}

/**
 * @brief Parse supported_versions values from an extension body.
 *
 * Wire format per RFC 8446 section 4.2.1: a one-byte length prefix followed by
 * a list of two-byte TLS version codepoints.  GREASE values are preserved
 * in @p versions so callers that need wire-faithful output (for example
 * @c ja3_raw_v2's leading field) can render them.  Callers that need a
 * deduplicated, GREASE-stripped union with @c legacy_version (for example
 * the JAWS v2 anchored version section) filter on @p saw_grease and the
 * GREASE predicate themselves.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[out] versions Destination vector for parsed TLS version values.
 * @param[out] saw_grease Set to true when one or more parsed values are GREASE.
 * @return None.
 */
inline void
parse_supported_versions(unsigned char const *buf, std::size_t buflen, std::vector<std::uint16_t> &versions, bool &saw_grease)
{
  if (buf == nullptr || buflen < 1) {
    return;
  }

  std::size_t versions_len = buf[0];
  if (buflen < versions_len + 1) {
    versions_len = buflen - 1;
  }
  if ((versions_len % 2) != 0) {
    --versions_len;
  }

  versions.reserve(versions.size() + (versions_len / 2));
  for (std::size_t i = 0; i + 1 < versions_len; i += 2) {
    std::uint16_t const version  = (static_cast<std::uint16_t>(buf[1 + i]) << 8) | buf[1 + i + 1];
    saw_grease                  |= ja3::is_grease(version);
    versions.push_back(version);
  }
}

/**
 * @brief Parse supported_groups values from an extension body.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[out] curves Destination vector for parsed group values.
 * @param[out] saw_grease Set to true when one or more parsed values are GREASE.
 * @return None.
 */
inline void
parse_supported_groups(unsigned char const *buf, std::size_t buflen, std::vector<std::uint16_t> &curves, bool &saw_grease)
{
  if (buf == nullptr || buflen < 2) {
    return;
  }

  std::size_t groups_len = (static_cast<std::size_t>(buf[0]) << 8) | buf[1];
  if (buflen < groups_len + 2) {
    groups_len = buflen - 2;
  }
  if ((groups_len % 2) != 0) {
    --groups_len;
  }

  curves.reserve(curves.size() + (groups_len / 2));
  for (std::size_t i = 0; i + 1 < groups_len; i += 2) {
    std::uint16_t const group  = (static_cast<std::uint16_t>(buf[2 + i]) << 8) | buf[2 + i + 1];
    saw_grease                |= ja3::is_grease(group);
    curves.push_back(group);
  }
}

/**
 * @brief Parse signature_algorithms values from an extension body.
 *
 * Wire format per RFC 8446 section 4.2.3: a two-byte length prefix followed
 * by a list of two-byte SignatureScheme codepoints.  Wire order and
 * duplicates are preserved because JA4 hashes the list as it appears, and
 * GREASE values are preserved so wire-faithful consumers can render them.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[out] signature_algorithms Destination vector for parsed SignatureScheme values.
 * @param[out] saw_grease Set to true when one or more parsed values are GREASE.
 * @return None.
 */
inline void
parse_signature_algorithms(unsigned char const *buf, std::size_t buflen, std::vector<std::uint16_t> &signature_algorithms,
                           bool &saw_grease)
{
  if (buf == nullptr || buflen < 2) {
    return;
  }

  std::size_t algorithms_len = (static_cast<std::size_t>(buf[0]) << 8) | buf[1];
  if (buflen < algorithms_len + 2) {
    algorithms_len = buflen - 2;
  }
  if ((algorithms_len % 2) != 0) {
    --algorithms_len;
  }

  signature_algorithms.reserve(signature_algorithms.size() + (algorithms_len / 2));
  for (std::size_t i = 0; i + 1 < algorithms_len; i += 2) {
    std::uint16_t const algorithm  = (static_cast<std::uint16_t>(buf[2 + i]) << 8) | buf[2 + i + 1];
    saw_grease                    |= ja3::is_grease(algorithm);
    signature_algorithms.push_back(algorithm);
  }
}

/**
 * @brief Parse protocol IDs from an application_layer_protocol_negotiation extension body.
 *
 * Wire format per RFC 7301 section 3.1: a two-byte length prefix followed by
 * a ProtocolNameList of one-byte-length-prefixed protocol IDs.  Wire order,
 * duplicates, and GREASE IDs are preserved.  Parsing stops at the first
 * zero-length or truncated ID, keeping the IDs parsed before it.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[out] protocols Destination vector for the parsed protocol IDs, which
 *   view into @p buf.
 * @return None.
 */
inline void
parse_alpn(unsigned char const *buf, std::size_t buflen, std::vector<std::string_view> &protocols)
{
  if (buf == nullptr || buflen < 2) {
    return;
  }

  std::size_t list_len = (static_cast<std::size_t>(buf[0]) << 8) | buf[1];
  if (buflen < list_len + 2) {
    list_len = buflen - 2;
  }

  std::size_t const end = list_len + 2;
  for (std::size_t i = 2; i < end;) {
    std::size_t const protocol_len = buf[i];
    if (protocol_len == 0 || protocol_len > end - i - 1) {
      break;
    }
    protocols.emplace_back(reinterpret_cast<char const *>(&buf[i + 1]), protocol_len);
    i += protocol_len + 1;
  }
}

/**
 * @brief Parse ec_point_formats values from an extension body.
 *
 * @param[in] buf Pointer to the extension body bytes.
 * @param[in] buflen Number of bytes available in @p buf.
 * @param[out] point_formats Destination vector for parsed point format values.
 * @return None.
 */
inline void
parse_ec_point_formats(unsigned char const *buf, std::size_t buflen, std::vector<std::uint8_t> &point_formats)
{
  if (buf == nullptr || buflen < 1) {
    return;
  }

  std::size_t point_format_len = buf[0];
  if (buflen < point_format_len + 1) {
    point_format_len = buflen - 1;
  }

  point_formats.reserve(point_formats.size() + point_format_len);
  for (std::size_t i = 0; i < point_format_len; ++i) {
    point_formats.push_back(buf[1 + i]);
  }
}

} // namespace ja3
