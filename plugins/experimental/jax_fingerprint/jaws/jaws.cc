/** @file
 *
 * Implementation of the JAWS v1 algorithm for undoing permutations.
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

#include <hex.h>
#include "jaws.h"
#include "jaws_anchors.h"

#include <bitset>
#include <cstddef>
#include <string>
#include <utility>

#include "token_stream.h"

using namespace anchor_order;

namespace
{
constexpr char JA3_part_item_delimiter{'-'};
constexpr char JA3_part_delimiter{','};
constexpr char JAWS_part_delimiter{'|'};
constexpr char JAWS_part_size_delimiter{'-'};
} // anonymous namespace

template <std::size_t N>
std::bitset<N>
reduce_JA3_part_to_bitfield(std::array<std::string_view, N> const &anchor_arr, std::string_view JA3_part)
{
  std::bitset<N> result;
  TokenStream    tokens{JA3_part, JA3_part_item_delimiter};
  while (!tokens.empty()) {
    result.set(find_anchor_index(anchor_arr, tokens.consume()));
  }
  return result;
}

template <std::size_t N>
static std::string
encode_score(std::array<std::string_view, N> const &anchor_arr, std::string_view JA3_part)
{
  auto const  bits{reduce_JA3_part_to_bitfield(anchor_arr, JA3_part)};
  std::string result{std::to_string(bits.count())};
  result.push_back(JAWS_part_size_delimiter);
  result.append(JAWS::hex::hexify_bitset(bits));
  return result;
}

struct JAWSParts {
  std::string ciphers_score;
  std::string extensions_score;
  std::string elliptic_curves_score;
};

static JAWSParts   get_JAWS_parts(std::string_view JA3_string);
static std::string get_ciphers_score(std::string_view ciphers_string);
static std::string get_extensions_score(std::string_view extensions_string);
static std::string get_elliptic_curves_score(std::string_view elliptic_curves_string);
static std::string join_JAWS_parts(JAWSParts const &parts, char delimiter);

std::string
JAWS::score(std::string_view JA3_string)
{
  return join_JAWS_parts(get_JAWS_parts(JA3_string), JAWS_part_delimiter);
}

static JAWSParts
get_JAWS_parts(std::string_view JA3_string)
{
  TokenStream tokens{JA3_string, JA3_part_delimiter};
  tokens.skip();
  return JAWSParts{std::move(get_ciphers_score(tokens.consume())), std::move(get_extensions_score(tokens.consume())),
                   std::move(get_elliptic_curves_score(tokens.consume()))};
}

static std::string
get_ciphers_score(std::string_view ciphers_string)
{
  return encode_score(cipher_suites, ciphers_string);
}

static std::string
get_extensions_score(std::string_view extensions_string)
{
  return encode_score(extensions, extensions_string);
}

static std::string
get_elliptic_curves_score(std::string_view elliptic_curves_string)
{
  return encode_score(elliptic_curves, elliptic_curves_string);
}

static std::string
join_JAWS_parts(JAWSParts const &parts, char delimiter)
{
  std::string result;
  result.append(parts.ciphers_score);
  result.push_back(delimiter);
  result.append(parts.extensions_score);
  result.push_back(delimiter);
  result.append(parts.elliptic_curves_score);
  return result;
}
