/** @file
 *
 * Implementation of the JAWS v2 fingerprint encoding algorithm.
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

#include "jawsv2.h"
#include <hex.h>

#include <algorithm>
#include <bitset>
#include <cstddef>
#include <string>
#include <unordered_set>

namespace
{

// Per spec section 3.1: position 0 is reserved for "unknown". Positions
// 1-N map to known values. If a value is not found, return 0.
template <typename T, std::size_t N>
std::size_t
find_anchor_position(std::array<T, N> const &anchors, T value)
{
  for (std::size_t i = 1; i < N; ++i) {
    if (anchors[i] == value) {
      return i;
    }
  }
  return 0;
}

// Encode a section of 16-bit values (ciphers, extensions, or curves).
// GREASE values are filtered from the count and bitfield but their
// presence is tracked when track_grease is true.
template <std::size_t N>
std::string
encode_section_16(uint16_t const *values, size_t count, std::array<uint16_t, N> const &anchors, bool track_grease)
{
  std::bitset<N> bitfield;
  int            non_grease_count = 0;
  bool           saw_grease       = false;

  for (size_t i = 0; i < count; ++i) {
    if (jawsv2::is_grease(values[i])) {
      saw_grease = true;
      continue;
    }
    ++non_grease_count;
    bitfield.set(find_anchor_position(anchors, values[i]));
  }

  std::string result = std::to_string(non_grease_count);
  if (saw_grease && track_grease) {
    result.push_back('g');
  }
  result.push_back('-');
  result.append(JAWS::hex::hexify_bitset(bitfield));
  return result;
}

// Encode the JAWS v2 anchored version section per spec section 2.3.  The version
// section uniquely uses set semantics: the legacy_version <-> supported_versions
// overlap on 0x0303 is structural, not signal, so deduping it before counting
// avoids inflating the count without information gain.
std::string
encode_version_section(uint16_t legacy_version, uint16_t const *supported_versions, std::size_t supported_versions_count,
                       bool track_grease)
{
  std::bitset<jawsv2::VERSION_ANCHORS_V2.size()> bitfield;
  std::unordered_set<uint16_t>                   seen;
  bool                                           saw_grease = false;

  auto const add_version = [&](uint16_t version) {
    if (jawsv2::is_grease(version)) {
      saw_grease = true;
      return;
    }
    if (seen.insert(version).second) {
      bitfield.set(find_anchor_position(jawsv2::VERSION_ANCHORS_V2, version));
    }
  };

  add_version(legacy_version);
  for (std::size_t i = 0; i < supported_versions_count; ++i) {
    add_version(supported_versions[i]);
  }

  std::string result = std::to_string(seen.size());
  if (saw_grease && track_grease) {
    result.push_back('g');
  }
  result.push_back('-');
  result.append(JAWS::hex::hexify_bitset(bitfield));
  return result;
}

// Encode the EC point formats section (8-bit values, no GREASE possible).
std::string
encode_point_format_section(uint8_t const *values, size_t count)
{
  constexpr auto &anchors = jawsv2::POINT_FORMAT_ANCHORS_V2;
  std::bitset<4>  bitfield;
  int             fmt_count = 0;

  if (count == 0) {
    bitfield.set(0);
  } else {
    for (size_t i = 0; i < count; ++i) {
      ++fmt_count;
      bitfield.set(find_anchor_position(anchors, values[i]));
    }
  }

  std::string result = std::to_string(fmt_count);
  result.push_back('-');
  result.append(JAWS::hex::hexify_bitset(bitfield));
  return result;
}

} // anonymous namespace

std::string
jawsv2::fingerprint(uint16_t legacy_version, uint16_t const *supported_versions, size_t supported_versions_count,
                    uint16_t const *ciphers, size_t cipher_count, uint16_t const *extensions, size_t extension_count,
                    uint16_t const *curves, size_t curve_count, uint8_t const *point_formats, size_t point_format_count,
                    bool track_grease)
{
  std::string result;
  result.reserve(96);
  result.append("j2:");
  result.append(encode_version_section(legacy_version, supported_versions, supported_versions_count, track_grease));
  result.push_back('|');
  result.append(encode_section_16(ciphers, cipher_count, CIPHER_ANCHORS_V2, track_grease));
  result.push_back('|');
  result.append(encode_section_16(extensions, extension_count, EXTENSION_ANCHORS_V2, track_grease));
  result.push_back('|');
  result.append(encode_section_16(curves, curve_count, CURVE_ANCHORS_V2, track_grease));
  result.push_back('|');
  result.append(encode_point_format_section(point_formats, point_format_count));
  return result;
}
