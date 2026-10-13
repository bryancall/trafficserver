/** @file
 *
 * Unit tests for the JAWS v2 fingerprint encoding algorithm.
 *
 * Test vectors are from the JAWS v2 specification, Appendix A
 * (v2.7-draft, April 2026).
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
#include "common/client_hello_parsing.h"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <vector>

namespace
{

std::string
fp(uint16_t legacy_version, std::vector<uint16_t> const &supported_versions, std::vector<uint16_t> const &ciphers,
   std::vector<uint16_t> const &extensions, std::vector<uint16_t> const &curves, std::vector<uint8_t> const &pf, bool track_grease)
{
  return jawsv2::fingerprint(legacy_version, supported_versions.data(), supported_versions.size(), ciphers.data(), ciphers.size(),
                             extensions.data(), extensions.size(), curves.data(), curves.size(), pf.data(), pf.size(),
                             track_grease);
}

} // anonymous namespace

TEST_CASE("JAWS v2 GREASE detection")
{
  SECTION("Standard GREASE values are detected.")
  {
    CHECK(jawsv2::is_grease(0x0A0A));
    CHECK(jawsv2::is_grease(0x1A1A));
    CHECK(jawsv2::is_grease(0x2A2A));
    CHECK(jawsv2::is_grease(0x4A4A));
    CHECK(jawsv2::is_grease(0xFAFA));
  }

  SECTION("Non-GREASE values are not flagged.")
  {
    CHECK_FALSE(jawsv2::is_grease(0x0000));
    CHECK_FALSE(jawsv2::is_grease(0x1301));
    CHECK_FALSE(jawsv2::is_grease(0xC02F));
    CHECK_FALSE(jawsv2::is_grease(0xFFFF));
    CHECK_FALSE(jawsv2::is_grease(0x0A0B));
  }

  SECTION("Values matching the 0x?A?A mask with differing high nibbles are not flagged.")
  {
    CHECK_FALSE(jawsv2::is_grease(0x1A2A));
    CHECK_FALSE(jawsv2::is_grease(0x0AFA));
    CHECK_FALSE(ja3::is_grease(0x1A2A));
    CHECK_FALSE(ja3::is_grease(0x0AFA));
    CHECK(ja3::is_grease(0x1A1A));
  }
}

TEST_CASE("JAWS v2 test vector A.1: Chrome 146 TLS 1.3 (GREASE stripped upstream)")
{
  uint16_t              legacy_version     = 0x0303;
  std::vector<uint16_t> supported_versions = {0x0304, 0x0303};
  std::vector<uint16_t> ciphers            = {0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9,
                                              0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035};
  std::vector<uint16_t> extensions         = {0x0017, 0x0010, 0x0033, 0x002B, 0x000A, 0x0000, 0xFF01,
                                              0x0005, 0x002D, 0x0012, 0x001B, 0x0023, 0x000D, 0x000B};
  std::vector<uint16_t> curves             = {0x11EC, 0x001D, 0x0017, 0x0018};
  std::vector<uint8_t>  pf                 = {0x00};

  CHECK("j2:2-18|15-fffe|14-bffe|4-2e|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
  CHECK("j2:2-18|15-fffe|14-bffe|4-2e|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, true));
}

TEST_CASE("JAWS v2 test vector A.2: Chrome 146 with GREASE preserved")
{
  uint16_t              legacy_version     = 0x0303;
  std::vector<uint16_t> supported_versions = {0xDADA, 0x0304, 0x0303};
  std::vector<uint16_t> ciphers            = {0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
                                              0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035};
  std::vector<uint16_t> extensions         = {0x0A0A, 0x0017, 0x0010, 0x0033, 0x002B, 0x000A, 0x0000, 0xFF01,
                                              0x0005, 0x002D, 0x0012, 0x001B, 0x0023, 0x000D, 0x000B};
  std::vector<uint16_t> curves             = {0x4A4A, 0x11EC, 0x001D, 0x0017, 0x0018};
  std::vector<uint8_t>  pf                 = {0x00};

  SECTION("With GREASE tracking enabled, the g suffix appears on every 16-bit section.")
  {
    CHECK("j2:2g-18|15g-fffe|14g-bffe|4g-2e|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, true));
  }

  SECTION("With GREASE tracking disabled, the g suffix is suppressed.")
  {
    CHECK("j2:2-18|15-fffe|14-bffe|4-2e|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
  }
}

TEST_CASE("JAWS v2 test vector A.3: Legacy TLS 1.2 client (no supported_versions)")
{
  uint16_t              legacy_version = 0x0303;
  std::vector<uint16_t> supported_versions; // Pre-RFC-8446 client; extension absent.
  std::vector<uint16_t> ciphers    = {0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009C, 0x009D, 0x002F, 0x0035};
  std::vector<uint16_t> extensions = {0x0000, 0x000A, 0x000B, 0x000D, 0x0017, 0xFF01};
  std::vector<uint16_t> curves     = {0x0017, 0x0018, 0x0019};
  std::vector<uint8_t>  pf         = {0x00, 0x01, 0x02};

  CHECK("j2:1-8|8-781e|6-13e|3-16|3-e" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
}

TEST_CASE("JAWS v2 test vector A.4: Windows WinHTTP (no ec_point_formats, no GREASE)")
{
  uint16_t              legacy_version     = 0x0303;
  std::vector<uint16_t> supported_versions = {0x0304, 0x0303};
  std::vector<uint16_t> ciphers            = {0x1302, 0x1301, 0xC02C, 0xC02B, 0xC030, 0xC02F};
  std::vector<uint16_t> extensions         = {0x0000, 0x000A, 0x000D, 0x002B, 0x0033, 0x002D};
  std::vector<uint16_t> curves             = {0x001D, 0x0017, 0x0018};
  std::vector<uint8_t>  pf;

  CHECK("j2:2-18|6-19e|6-2ce|3-e|0-1" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
}

TEST_CASE("JAWS v2 test vector A.5: Minimal bot fingerprint (no supported_versions)")
{
  uint16_t              legacy_version = 0x0303;
  std::vector<uint16_t> supported_versions;
  std::vector<uint16_t> ciphers    = {0x002F, 0x0035, 0x000A};
  std::vector<uint16_t> extensions = {0x0000, 0x000A, 0x000B, 0x000D};
  std::vector<uint16_t> curves     = {0x0017, 0x0018};
  std::vector<uint8_t>  pf         = {0x00};

  CHECK("j2:1-8|3-1002800|4-2e|2-6|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
}

TEST_CASE("JAWS v2 test vector A.6: Partial GREASE (ciphers only)")
{
  uint16_t              legacy_version     = 0x0303;
  std::vector<uint16_t> supported_versions = {0x0304, 0x0303};
  std::vector<uint16_t> ciphers            = {0x2A2A, 0x1302, 0x1301, 0xC02C, 0xC02B, 0xC030, 0xC02F};
  std::vector<uint16_t> extensions         = {0x0000, 0x000A, 0x000B, 0x000D, 0x002B, 0x0033, 0x002D};
  std::vector<uint16_t> curves             = {0x001D, 0x0017, 0x0018};
  std::vector<uint8_t>  pf;

  CHECK("j2:2-18|6g-19e|7-2ee|3-e|0-1" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, true));
}

TEST_CASE("JAWS v2 test vector A.7: Probing client with unregistered version codepoint")
{
  // This vector models the production j2:32258 bug (YTSATS-4918): the v2.5
  // producer's get_effective_tls_version() returned the numeric maximum
  // non-GREASE entry of supported_versions, so the unregistered codepoint
  // 0x7E02 (32258 decimal) shadowed the real TLS 1.3 advertisement.  With
  // the v2.6-draft union-bitfield encoding both values are visible.
  //
  // The v2.7-draft spec's A.7 "Encoding Details" prose ("Ciphers: all 16 in
  // anchor positions 1-16 -> 16-1fffe", "Extensions: 12 in anchor positions
  // 1-11 -> 12-7fe") is incorrect: 0x000A (TLS_RSA_WITH_3DES_EDE_CBC_SHA) is
  // at cipher position 24, not within 1-16, and the 12 extensions hit
  // positions {1-6, 8-13} (bit 7 / key_share is unset).  The bitfields
  // asserted here (0x100FFFE for ciphers, 0x3F7E for extensions) are what
  // the v2.7-draft encoder actually produces against the v2.7-draft anchor
  // arrays.  This is a documentation bug in the spec, not a behavior change
  // in the plugin.
  uint16_t              legacy_version     = 0x0303;
  std::vector<uint16_t> supported_versions = {0x7E02, 0x0304};
  std::vector<uint16_t> ciphers            = {0x1303, 0x1301, 0x1302, 0xCCA9, 0xCCA8, 0xC02B, 0xC02F, 0xC02C,
                                              0xC030, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A};
  std::vector<uint16_t> extensions         = {0xFF01, 0x0000, 0x0017, 0x0023, 0x000D, 0x0005,
                                              0x0012, 0x0010, 0x000B, 0x002D, 0x002B, 0x000A};
  std::vector<uint16_t> curves             = {0x001D, 0x0017, 0x0018};
  std::vector<uint8_t>  pf                 = {0x00};

  CHECK("j2:3-19|16-100fffe|12-3f7e|3-e|1-2" == fp(legacy_version, supported_versions, ciphers, extensions, curves, pf, false));
}

TEST_CASE("JAWS v2 version section edge cases")
{
  std::vector<uint16_t> empty16;
  std::vector<uint8_t>  empty8;

  SECTION("supported_versions absent falls back to legacy_version only.")
  {
    CHECK("j2:1-8|0-0|0-0|0-0|0-1" == fp(0x0303, empty16, empty16, empty16, empty16, empty8, false));
  }

  SECTION("legacy_version and supported_versions overlap on 0x0303 dedupes to count 1.")
  {
    std::vector<uint16_t> sv = {0x0303};
    CHECK("j2:1-8|0-0|0-0|0-0|0-1" == fp(0x0303, sv, empty16, empty16, empty16, empty8, false));
  }

  SECTION("Probing client offering all four IANA-registered TLS versions.")
  {
    std::vector<uint16_t> sv = {0x0301, 0x0302, 0x0303, 0x0304};
    CHECK("j2:4-1e|0-0|0-0|0-0|0-1" == fp(0x0303, sv, empty16, empty16, empty16, empty8, false));
  }

  SECTION("Unregistered codepoint sets bit 0 alongside the real version.")
  {
    std::vector<uint16_t> sv = {0x7E02, 0x0304};
    CHECK("j2:3-19|0-0|0-0|0-0|0-1" == fp(0x0303, sv, empty16, empty16, empty16, empty8, false));
  }

  SECTION("supported_versions GREASE fires the version-section g suffix when tracking.")
  {
    std::vector<uint16_t> sv = {0xDADA, 0x0304, 0x0303};
    CHECK("j2:2g-18|0-0|0-0|0-0|0-1" == fp(0x0303, sv, empty16, empty16, empty16, empty8, true));
  }

  SECTION("supported_versions GREASE is suppressed when tracking is off.")
  {
    std::vector<uint16_t> sv = {0xDADA, 0x0304, 0x0303};
    CHECK("j2:2-18|0-0|0-0|0-0|0-1" == fp(0x0303, sv, empty16, empty16, empty16, empty8, false));
  }
}

TEST_CASE("JAWS v2 edge cases")
{
  uint16_t              legacy_version = 0x0303;
  std::vector<uint16_t> supported_versions; // Treat as legacy TLS 1.2 client.

  SECTION("Empty ciphers, extensions, curves, and point formats.")
  {
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  empty8;
    CHECK("j2:1-8|0-0|0-0|0-0|0-1" == fp(legacy_version, supported_versions, empty16, empty16, empty16, empty8, false));
  }

  SECTION("All-GREASE cipher section produces count 0 with g suffix when tracking.")
  {
    std::vector<uint16_t> grease_only = {0x0A0A, 0x1A1A, 0x2A2A};
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  pf = {0x00};
    CHECK("j2:1-8|0g-0|0-0|0-0|1-2" == fp(legacy_version, supported_versions, grease_only, empty16, empty16, pf, true));
  }

  SECTION("All-GREASE cipher section without tracking suppresses g suffix.")
  {
    std::vector<uint16_t> grease_only = {0x0A0A, 0x1A1A};
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  pf = {0x00};
    CHECK("j2:1-8|0-0|0-0|0-0|1-2" == fp(legacy_version, supported_versions, grease_only, empty16, empty16, pf, false));
  }

  SECTION("Unknown cipher sets bit 0.")
  {
    std::vector<uint16_t> ciphers = {0xBEEF};
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  pf = {0x00};
    CHECK("j2:1-8|1-1|0-0|0-0|1-2" == fp(legacy_version, supported_versions, ciphers, empty16, empty16, pf, false));
  }

  SECTION("Multiple unknown values set bit 0 once but count all of them.")
  {
    std::vector<uint16_t> ciphers = {0xBEEF, 0xDEAD, 0xCAFE};
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  pf = {0x00};
    CHECK("j2:1-8|3-1|0-0|0-0|1-2" == fp(legacy_version, supported_versions, ciphers, empty16, empty16, pf, false));
  }

  SECTION("Point format 'g' suffix never appears (8-bit values cannot be GREASE).")
  {
    std::vector<uint16_t> empty16;
    std::vector<uint8_t>  pf     = {0x00, 0x01, 0x02};
    std::string           result = fp(legacy_version, supported_versions, empty16, empty16, empty16, pf, true);
    CHECK(result.substr(result.rfind('|') + 1) == "3-e");
  }
}
