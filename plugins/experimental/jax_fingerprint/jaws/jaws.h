/** @file
 *
 * JAWS v1 algorithm for undoing TLS ClientHello permutations.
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

#include <string>
#include <string_view>

namespace JAWS
{

/**
 * @brief Compute a JAWS v1 score from a raw (unhashed) JA3 string.
 *
 * The JAWS algorithm by William Salusky undoes permutations of the cipher,
 * extension, and elliptic curve lists sent in a TLS ClientHello.  A drawback
 * of JA3 is that permuting the order of these lists produces a different
 * hash; JAWS generates the same score for all permutations.
 *
 * Each section (ciphers, extensions, elliptic curves) is mapped to a
 * bitfield via a statically-ordered anchor array, then hex-encoded.
 * The score format is:
 *   @c "<ciphers_score>|<extensions_score>|<elliptic_curves_score>"
 *
 * Each sub-score has the format @c "<count>-<hex>".
 *
 * Example:
 *   @c "1-2|1-400|1-1000000000" == JAWS::score("771,49172,10,16696,")
 *
 * @param[in] ja3_string A raw (unhashed) JA3 string.  The expected format
 *   is comma-delimited fields: TLS version, ciphers, extensions, curves,
 *   point formats.  Individual items within a field are hyphen-delimited.
 * @return The JAWS v1 score string for the provided input.
 */
std::string score(std::string_view ja3_string);

} // namespace JAWS
