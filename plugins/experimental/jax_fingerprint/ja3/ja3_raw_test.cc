/** @file
 *
 * Unit tests for ja3::build_raw and ja3::md5_hash_raw.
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
#include "common/client_hello_summary_data.h"

#include <catch2/catch_test_macros.hpp>

#include <string>

namespace
{

ja3::ClientHelloSummary
make_summary()
{
  ja3::ClientHelloSummary summary;
  // Mimic a TLS 1.3 client: legacy_version is pinned to 0x0303 (771) per
  // RFC 8446, while supported_versions advertises 0x0304 (772).
  summary.legacy_version        = 771;
  summary.effective_tls_version = 772;
  summary.ciphers               = {0x1301, 0x1302};
  summary.extensions            = {0x0000, 0x002B};
  summary.curves                = {0x001D, 0x0017};
  summary.point_formats         = {0x00};
  return summary;
}

} // namespace

TEST_CASE("ja3::build_raw uses the caller-supplied TLS version")
{
  auto const summary = make_summary();

  SECTION("Passing legacy_version emits the legacy TLS version (v1 behavior)")
  {
    auto raw = ja3::build_raw(summary.legacy_version, summary, false);
    CHECK(raw == "771,4865-4866,0-43,29-23,0");
  }

  SECTION("Passing effective_tls_version emits the negotiated TLS version (v2 behavior)")
  {
    auto raw = ja3::build_raw(summary.effective_tls_version, summary, false);
    CHECK(raw == "772,4865-4866,0-43,29-23,0");
  }

  SECTION("Bodies are identical except for the version field")
  {
    auto v1 = ja3::build_raw(summary.legacy_version, summary, false);
    auto v2 = ja3::build_raw(summary.effective_tls_version, summary, false);
    CHECK(v1.substr(3) == v2.substr(3));
  }
}

TEST_CASE("ja3::build_raw GREASE handling is independent of the TLS version source")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version        = 771;
  summary.effective_tls_version = 772;
  // 0x0A0A is a GREASE value per RFC 8701; the others are real.
  summary.ciphers    = {0x0A0A, 0x1301};
  summary.extensions = {0x0A0A, 0x002B};
  summary.curves     = {0x0A0A, 0x001D};

  SECTION("preserve_grease=false strips GREASE in v2 output")
  {
    auto raw = ja3::build_raw(summary.effective_tls_version, summary, false);
    CHECK(raw == "772,4865,43,29,");
  }

  SECTION("preserve_grease=true preserves GREASE in v2 output")
  {
    auto raw = ja3::build_raw(summary.effective_tls_version, summary, true);
    CHECK(raw == "772,2570-4865,2570-43,2570-29,");
  }
}

TEST_CASE("ja3::md5_hash_raw produces a 32-character lowercase hex digest")
{
  auto const hash = ja3::md5_hash_raw("771,4865,0,29,0");
  CHECK(hash.size() == 32);
  for (char c : hash) {
    bool const is_lower_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    CHECK(is_lower_hex);
  }
}

TEST_CASE("ja3::md5_hash_raw differs when only the version differs")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version        = 771;
  summary.effective_tls_version = 772;
  summary.ciphers               = {0x1301};
  summary.extensions            = {0x0000};
  summary.curves                = {0x001D};
  summary.point_formats         = {0x00};

  auto v1_raw = ja3::build_raw(summary.legacy_version, summary, false);
  auto v2_raw = ja3::build_raw(summary.effective_tls_version, summary, false);

  CHECK(ja3::md5_hash_raw(v1_raw) != ja3::md5_hash_raw(v2_raw));
}
