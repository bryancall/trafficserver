/** @file
 *
 * JAWS v1 anchor arrays for permutation-invariant TLS fingerprinting.
 *
 * The anchor arrays define a static ordering of cipher suites, extensions,
 * and elliptic curves.  Each array begins with a dummy placeholder at
 * index 0, which represents values not found elsewhere in the array.
 * The ordering was determined by frequencies of values at the time of
 * specification.
 *
 * Values may be appended to the arrays, but the order and position of
 * values already present cannot be changed without breaking compatibility
 * with existing data.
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

#include <algorithm>
#include <array>
#include <cstddef>
#include <string_view>

namespace anchor_order
{

using namespace std::literals;

/** @brief JAWS v1 cipher suite anchor array (130 values, frequency-ordered). */
// clang-format off
inline constexpr std::array<std::string_view, 130> cipher_suites{
  "_"sv,
  "49172"sv,
  "49171"sv,
  "49196"sv,
  "49195"sv,
  "53"sv,
  "47"sv,
  "49200"sv,
  "49199"sv,
  "157"sv,
  "156"sv,
  "49162"sv,
  "49161"sv,
  "49191"sv,
  "49188"sv,
  "49187"sv,
  "52393"sv,
  "52392"sv,
  "49192"sv,
  "61"sv,
  "60"sv,
  "4866"sv,
  "4865"sv,
  "159"sv,
  "158"sv,
  "4867"sv,
  "10"sv,
  "56"sv,
  "50"sv,
  "255"sv,
  "57"sv,
  "51"sv,
  "64"sv,
  "106"sv,
  "107"sv,
  "103"sv,
  "52394"sv,
  "163"sv,
  "162"sv,
  "19"sv,
  "49202"sv,
  "49201"sv,
  "49198"sv,
  "49197"sv,
  "49194"sv,
  "49193"sv,
  "49190"sv,
  "49189"sv,
  "49167"sv,
  "49166"sv,
  "49157"sv,
  "49156"sv,
  "49170"sv,
  "5"sv,
  "49160"sv,
  "49327"sv,
  "49326"sv,
  "49325"sv,
  "49324"sv,
  "49315"sv,
  "49314"sv,
  "49313"sv,
  "49312"sv,
  "49311"sv,
  "49310"sv,
  "49309"sv,
  "49308"sv,
  "4"sv,
  "22"sv,
  "49169"sv,
  "69"sv,
  "65"sv,
  "49165"sv,
  "49159"sv,
  "49155"sv,
  "136"sv,
  "132"sv,
  "68"sv,
  "154"sv,
  "153"sv,
  "150"sv,
  "135"sv,
  "67"sv,
  "66"sv,
  "63"sv,
  "62"sv,
  "55"sv,
  "54"sv,
  "49249"sv,
  "49248"sv,
  "49245"sv,
  "49244"sv,
  "49239"sv,
  "49238"sv,
  "49235"sv,
  "49234"sv,
  "49233"sv,
  "49232"sv,
  "49"sv,
  "48"sv,
  "165"sv,
  "164"sv,
  "161"sv,
  "160"sv,
  "152"sv,
  "151"sv,
  "134"sv,
  "133"sv,
  "105"sv,
  "104"sv,
  "7"sv,
  "196"sv,
  "192"sv,
  "190"sv,
  "186"sv,
  "16"sv,
  "13"sv,
  "9"sv,
  "65413"sv,
  "49271"sv,
  "49270"sv,
  "49267"sv,
  "49266"sv,
  "49164"sv,
  "49154"sv,
  "4868"sv,
  "21"sv,
  "195"sv,
  "189"sv,
  "129"sv,
};
// clang-format on

/** @brief JAWS v1 extension anchor array (46 values, frequency-ordered). */
// clang-format off
inline constexpr std::array<std::string_view, 46> extensions{
  "_"sv,
  "23"sv,
  "24"sv,
  "25"sv,
  "22"sv,
  "9"sv,
  "14"sv,
  "13"sv,
  "12"sv,
  "11"sv,
  "10"sv,
  "21"sv,
  "19"sv,
  "20"sv,
  "18"sv,
  "1"sv,
  "16"sv,
  "17"sv,
  "15"sv,
  "8"sv,
  "7"sv,
  "6"sv,
  "5"sv,
  "4"sv,
  "3"sv,
  "2"sv,
  "29"sv,
  "30"sv,
  "26"sv,
  "28"sv,
  "27"sv,
  "257"sv,
  "256"sv,
  "260"sv,
  "259"sv,
  "258"sv,
  "16696"sv,
  "249"sv,
  "0"sv,
  "35"sv,
  "65281"sv,
  "50"sv,
  "43"sv,
  "51"sv,
  "45"sv,
  "41"sv,
};
// clang-format on

/** @brief JAWS v1 elliptic curve anchor array (37 values, frequency-ordered). */
// clang-format off
inline constexpr std::array<std::string_view, 37> elliptic_curves{
  "_"sv,
  "23"sv,
  "24"sv,
  "25"sv,
  "29"sv,
  "22"sv,
  "30"sv,
  "9"sv,
  "14"sv,
  "13"sv,
  "12"sv,
  "11"sv,
  "10"sv,
  "257"sv,
  "256"sv,
  "28"sv,
  "27"sv,
  "26"sv,
  "21"sv,
  "19"sv,
  "16"sv,
  "8"sv,
  "7"sv,
  "6"sv,
  "5"sv,
  "4"sv,
  "3"sv,
  "20"sv,
  "2"sv,
  "18"sv,
  "17"sv,
  "15"sv,
  "1"sv,
  "260"sv,
  "259"sv,
  "258"sv,
  "16696"sv,
};
// clang-format on

/**
 * @brief Find the anchor index of a value in an anchor array.
 *
 * Searches positions 1 through N-1 (skipping the dummy placeholder at
 * index 0).
 *
 * @param[in] anchor_arr The anchor array to search.
 * @param[in] sv The string_view value to look up.
 * @return The 1-based index of the value, or 0 if not found.
 */
template <typename T>
std::ptrdiff_t
find_anchor_index(T const &anchor_arr, std::string_view sv)
{
  if (auto const it{std::find(anchor_arr.begin() + 1, anchor_arr.end(), sv)}; it != anchor_arr.end()) {
    return std::distance(anchor_arr.begin(), it);
  } else {
    return std::ptrdiff_t{0};
  }
}

} // namespace anchor_order
