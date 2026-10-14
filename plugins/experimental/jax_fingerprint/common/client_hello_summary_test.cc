/** @file
 *
 * Unit tests for shared JA ClientHello parsing helpers.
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

#include "common/client_hello_parsing.h"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string_view>
#include <vector>

TEST_CASE("supported_versions parsing")
{
  SECTION("Uses the highest non-GREASE version")
  {
    unsigned char const buf[]{0x06, 0x03, 0x03, 0x2A, 0x2A, 0x03, 0x04};
    CHECK(772 == ja3::get_effective_tls_version(buf, sizeof(buf), 771));
  }

  SECTION("Falls back to the legacy version on an empty vector")
  {
    unsigned char const buf[]{0x00};
    CHECK(771 == ja3::get_effective_tls_version(buf, sizeof(buf), 771));
  }

  SECTION("Falls back to the legacy version on a truncated vector")
  {
    unsigned char const buf[]{0x04, 0x03, 0x04};
    CHECK(771 == ja3::get_effective_tls_version(buf, sizeof(buf), 771));
  }

  SECTION("Falls back to the legacy version when all versions are GREASE")
  {
    unsigned char const buf[]{0x04, 0x0A, 0x0A, 0x2A, 0x2A};
    CHECK(771 == ja3::get_effective_tls_version(buf, sizeof(buf), 771));
  }
}

TEST_CASE("supported_versions list parsing")
{
  SECTION("Preserves wire order including duplicates and reports no GREASE")
  {
    unsigned char const        buf[]{0x04, 0x03, 0x04, 0x03, 0x03};
    std::vector<std::uint16_t> versions;
    bool                       saw_grease = false;

    ja3::parse_supported_versions(buf, sizeof(buf), versions, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0304, 0x0303} == versions);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Tracks GREASE while preserving it in the parsed list")
  {
    unsigned char const        buf[]{0x06, 0xDA, 0xDA, 0x03, 0x04, 0x03, 0x03};
    std::vector<std::uint16_t> versions;
    bool                       saw_grease = false;

    ja3::parse_supported_versions(buf, sizeof(buf), versions, saw_grease);

    CHECK(std::vector<std::uint16_t>{0xDADA, 0x0304, 0x0303} == versions);
    CHECK(saw_grease);
  }

  SECTION("Clamps a declared length exceeding the buffer to available bytes")
  {
    unsigned char const        buf[]{0x06, 0x03, 0x04, 0x03, 0x03};
    std::vector<std::uint16_t> versions;
    bool                       saw_grease = false;

    ja3::parse_supported_versions(buf, sizeof(buf), versions, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0304, 0x0303} == versions);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Drops a trailing odd byte instead of misaligning the parse")
  {
    unsigned char const        buf[]{0x03, 0x03, 0x04, 0x03};
    std::vector<std::uint16_t> versions;
    bool                       saw_grease = false;

    ja3::parse_supported_versions(buf, sizeof(buf), versions, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0304} == versions);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Empty body is tolerated and produces no versions")
  {
    unsigned char const        buf[]{0x00};
    std::vector<std::uint16_t> versions;
    bool                       saw_grease = false;

    ja3::parse_supported_versions(buf, sizeof(buf), versions, saw_grease);

    CHECK(versions.empty());
    CHECK_FALSE(saw_grease);
  }
}

TEST_CASE("supported_groups parsing")
{
  SECTION("Honors the declared vector length")
  {
    unsigned char const        buf[]{0x00, 0x04, 0x00, 0x1D, 0x11, 0xEC, 0xBE, 0xEF};
    std::vector<std::uint16_t> curves;
    bool                       saw_grease = false;

    ja3::parse_supported_groups(buf, sizeof(buf), curves, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x001D, 0x11EC} == curves);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Clamps a truncated vector to the available bytes")
  {
    unsigned char const        buf[]{0x00, 0x06, 0x00, 0x1D, 0x11, 0xEC};
    std::vector<std::uint16_t> curves;
    bool                       saw_grease = false;

    ja3::parse_supported_groups(buf, sizeof(buf), curves, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x001D, 0x11EC} == curves);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Tracks GREASE values while preserving them in the parsed list")
  {
    unsigned char const        buf[]{0x00, 0x04, 0x2A, 0x2A, 0x00, 0x17};
    std::vector<std::uint16_t> curves;
    bool                       saw_grease = false;

    ja3::parse_supported_groups(buf, sizeof(buf), curves, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x2A2A, 0x0017} == curves);
    CHECK(saw_grease);
  }
}

TEST_CASE("signature_algorithms parsing")
{
  SECTION("Preserves wire order and duplicates")
  {
    unsigned char const        buf[]{0x00, 0x06, 0x04, 0x03, 0x08, 0x05, 0x08, 0x05};
    std::vector<std::uint16_t> algorithms;
    bool                       saw_grease = false;

    ja3::parse_signature_algorithms(buf, sizeof(buf), algorithms, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0403, 0x0805, 0x0805} == algorithms);
    CHECK_FALSE(saw_grease);
  }

  SECTION("Tracks GREASE values while preserving them in the parsed list")
  {
    unsigned char const        buf[]{0x00, 0x04, 0x1A, 0x1A, 0x04, 0x03};
    std::vector<std::uint16_t> algorithms;
    bool                       saw_grease = false;

    ja3::parse_signature_algorithms(buf, sizeof(buf), algorithms, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x1A1A, 0x0403} == algorithms);
    CHECK(saw_grease);
  }

  SECTION("Honors the declared vector length")
  {
    unsigned char const        buf[]{0x00, 0x02, 0x04, 0x03, 0xBE, 0xEF};
    std::vector<std::uint16_t> algorithms;
    bool                       saw_grease = false;

    ja3::parse_signature_algorithms(buf, sizeof(buf), algorithms, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0403} == algorithms);
  }

  SECTION("Clamps a truncated vector and drops a trailing odd byte")
  {
    unsigned char const        buf[]{0x00, 0x08, 0x04, 0x03, 0x08};
    std::vector<std::uint16_t> algorithms;
    bool                       saw_grease = false;

    ja3::parse_signature_algorithms(buf, sizeof(buf), algorithms, saw_grease);

    CHECK(std::vector<std::uint16_t>{0x0403} == algorithms);
  }

  SECTION("A body too short for the length prefix produces no values")
  {
    unsigned char const        buf[]{0x00};
    std::vector<std::uint16_t> algorithms;
    bool                       saw_grease = false;

    ja3::parse_signature_algorithms(buf, sizeof(buf), algorithms, saw_grease);

    CHECK(algorithms.empty());
  }
}

TEST_CASE("ALPN parsing")
{
  SECTION("Preserves wire order and duplicates")
  {
    unsigned char const           buf[]{0x00, 0x0F, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1', 0x02, 'h', '2'};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    CHECK(std::vector<std::string_view>{"h2", "http/1.1", "h2"} == protocols);
  }

  SECTION("Preserves GREASE protocol IDs")
  {
    unsigned char const           buf[]{0x00, 0x06, 0x02, 0x3A, 0x3A, 0x02, 'h', '2'};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    REQUIRE(protocols.size() == 2);
    CHECK(ja3::is_grease_alpn(protocols[0]));
    CHECK(protocols[1] == "h2");
  }

  SECTION("Honors the declared list length")
  {
    unsigned char const           buf[]{0x00, 0x03, 0x02, 'h', '2', 0x02, 'h', '3'};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    CHECK(std::vector<std::string_view>{"h2"} == protocols);
  }

  SECTION("Stops at a protocol ID that overruns the list")
  {
    unsigned char const           buf[]{0x00, 0x07, 0x02, 'h', '2', 0x05, 'h', '3', '-'};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    CHECK(std::vector<std::string_view>{"h2"} == protocols);
  }

  SECTION("Stops at a zero-length protocol ID")
  {
    unsigned char const           buf[]{0x00, 0x06, 0x02, 'h', '2', 0x00, 0x01, 'x'};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    CHECK(std::vector<std::string_view>{"h2"} == protocols);
  }

  SECTION("A body too short for the length prefix produces no values")
  {
    unsigned char const           buf[]{0x00};
    std::vector<std::string_view> protocols;

    ja3::parse_alpn(buf, sizeof(buf), protocols);

    CHECK(protocols.empty());
  }
}

TEST_CASE("ALPN GREASE detection")
{
  CHECK(ja3::is_grease_alpn(std::string_view{"\x0A\x0A", 2}));
  CHECK(ja3::is_grease_alpn(std::string_view{"\xFA\xFA", 2}));
  CHECK_FALSE(ja3::is_grease_alpn(std::string_view{"\x0A\x1A", 2}));
  CHECK_FALSE(ja3::is_grease_alpn("h2"));
  CHECK_FALSE(ja3::is_grease_alpn(std::string_view{"\x0A\x0A\x0A", 3}));
  CHECK_FALSE(ja3::is_grease_alpn(""));
}

TEST_CASE("ec_point_formats parsing")
{
  SECTION("Honors the declared vector length")
  {
    unsigned char const       buf[]{0x01, 0x00, 0x01};
    std::vector<std::uint8_t> point_formats;

    ja3::parse_ec_point_formats(buf, sizeof(buf), point_formats);

    CHECK(std::vector<std::uint8_t>{0x00} == point_formats);
  }

  SECTION("Clamps a truncated vector to the available bytes")
  {
    unsigned char const       buf[]{0x03, 0x00, 0x01};
    std::vector<std::uint8_t> point_formats;

    ja3::parse_ec_point_formats(buf, sizeof(buf), point_formats);

    CHECK(std::vector<std::uint8_t>{0x00, 0x01} == point_formats);
  }
}
