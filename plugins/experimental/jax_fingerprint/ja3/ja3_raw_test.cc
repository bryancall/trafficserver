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
    auto raw = ja3::build_raw(summary.legacy_version, summary.extensions, summary, false);
    CHECK(raw == "771,4865-4866,0-43,29-23,0");
  }

  SECTION("Passing effective_tls_version emits the negotiated TLS version (v2 behavior)")
  {
    auto raw = ja3::build_raw(summary.effective_tls_version, summary.extensions, summary, false);
    CHECK(raw == "772,4865-4866,0-43,29-23,0");
  }

  SECTION("Bodies are identical except for the version field")
  {
    auto v1 = ja3::build_raw(summary.legacy_version, summary.extensions, summary, false);
    auto v2 = ja3::build_raw(summary.effective_tls_version, summary.extensions, summary, false);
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
    auto raw = ja3::build_raw(summary.effective_tls_version, summary.extensions, summary, false);
    CHECK(raw == "772,4865,43,29,");
  }

  SECTION("preserve_grease=true preserves GREASE in v2 output")
  {
    auto raw = ja3::build_raw(summary.effective_tls_version, summary.extensions, summary, true);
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

TEST_CASE("ja3::build_raw_v2 leading field is a list of legacy + supported_versions")
{
  SECTION("TLS 1.3 client emits legacy-supported-supported wire order")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version     = 0x0303;
    summary.supported_versions = {0x0304, 0x0303};
    summary.ciphers            = {0x1301, 0x1302};
    summary.raw_extensions     = {0x0000, 0x002B};
    summary.curves             = {0x001D, 0x0017};
    summary.point_formats      = {0x00};

    auto raw = ja3::build_raw_v2(summary, false);
    CHECK(raw == "771-772-771,4865-4866,0-43,29-23,0,,");
  }

  SECTION("Legacy TLS 1.2 client (no supported_versions) emits legacy_version alone")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version = 0x0303;
    summary.ciphers        = {0x002F};
    summary.raw_extensions = {0x0000};
    summary.curves         = {0x0017};
    summary.point_formats  = {0x00};

    auto raw = ja3::build_raw_v2(summary, false);
    CHECK(raw == "771,47,0,23,0,,");
  }

  SECTION("Probing client with unregistered codepoint preserves both values")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version     = 0x0303;
    summary.supported_versions = {0x7E02, 0x0304};
    summary.ciphers            = {0x002F};
    summary.raw_extensions     = {0x002B};
    summary.curves             = {0x0017};
    summary.point_formats      = {0x00};

    // 0x7E02 is the production probing codepoint that motivated v2.6-draft;
    // the list-form leading field keeps it visible alongside 0x0304.
    auto raw = ja3::build_raw_v2(summary, false);
    CHECK(raw == "771-32258-772,47,43,23,0,,");
  }

  SECTION("preserve_grease=false strips GREASE from the version list but keeps legacy_version")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version     = 0x0303;
    summary.supported_versions = {0xDADA, 0x0304, 0x0303};
    summary.ciphers            = {0x0A0A, 0x1301};
    summary.raw_extensions     = {0x0A0A, 0x002B};
    summary.curves             = {0x0A0A, 0x001D};
    summary.point_formats      = {0x00};

    auto raw = ja3::build_raw_v2(summary, false);
    CHECK(raw == "771-772-771,4865,43,29,0,,");
  }

  SECTION("preserve_grease=true preserves GREASE everywhere including the version list")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version     = 0x0303;
    summary.supported_versions = {0xDADA, 0x0304, 0x0303};
    summary.ciphers            = {0x0A0A, 0x1301};
    summary.raw_extensions     = {0x0A0A, 0x002B};
    summary.curves             = {0x0A0A, 0x001D};
    summary.point_formats      = {0x00};

    auto raw = ja3::build_raw_v2(summary, true);
    CHECK(raw == "771-56026-772-771,2570-4865,2570-43,2570-29,0,,");
  }

  SECTION("All-GREASE supported_versions reduces to legacy_version in the leading field")
  {
    ja3::ClientHelloSummary summary;
    summary.legacy_version     = 0x0303;
    summary.supported_versions = {0xDADA, 0xEAEA};
    summary.ciphers            = {0x002F};
    summary.raw_extensions     = {0x002B};
    summary.curves             = {0x0017};
    summary.point_formats      = {0x00};

    auto raw = ja3::build_raw_v2(summary, false);
    CHECK(raw == "771,47,43,23,0,,");
  }
}

TEST_CASE("ja3::build_raw_v2 leaves the legacy ja3::build_raw unchanged")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version     = 0x0303;
  summary.supported_versions = {0x0304, 0x0303};
  summary.ciphers            = {0x1301};
  summary.extensions         = {0x002B};
  summary.curves             = {0x001D};
  summary.point_formats      = {0x00};

  // The canonical JA3 contract emits legacy_version as a single integer for
  // every TLS 1.3 client.  Confirm v2 work didn't accidentally alter the
  // legacy builder, which would break X-JA3-Sig interoperability with every
  // public JA3 dataset.
  CHECK(ja3::build_raw(summary.legacy_version, summary.extensions, summary, false) == "771,4865,43,29,0");
}

TEST_CASE("ja3::build_raw_v2 appends the signature algorithms as a sixth field")
{
  // Values from a production Safari TLS 1.3 ClientHello (YTSATS-5002).
  ja3::ClientHelloSummary summary;
  summary.legacy_version     = 0x0303;
  summary.supported_versions = {0x2A2A, 0x0304, 0x0303};
  summary.ciphers            = {0x4A4A, 4866,  4867,  4865, 49196, 49195, 52393, 49200, 49199, 52392, 49162,
                                49161,  49172, 49171, 157,  156,   53,    47,    49160, 49170, 10};
  summary.raw_extensions     = {0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27};
  summary.curves             = {0x5A5A, 4588, 29, 23, 24, 25};
  summary.point_formats      = {0x00};
  // 2053 (rsa_pss_rsae_sha384) is repeated on the wire and JA4 hashes it as it appears.
  summary.signature_algorithms = {1027, 2052, 1025, 1283, 2053, 2053, 1281, 2054, 1537, 513};

  SECTION("TLS 1.3 client with GREASE stripped")
  {
    CHECK(ja3::build_raw_v2(summary, false) ==
          "771-772-771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,"
          "0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0,1027-2052-1025-1283-2053-2053-1281-2054-1537-513,");
  }

  SECTION("TLS 1.3 client with GREASE preserved")
  {
    CHECK(ja3::build_raw_v2(summary, true) ==
          "771-10794-772-771,19018-4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-"
          "49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,23130-4588-29-23-24-25,0,1027-2052-1025-1283-2053-2053-1281-2054-1537-"
          "513,");
  }
}

TEST_CASE("ja3::build_raw_v2 signature algorithms field handling")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version     = 0x0303;
  summary.supported_versions = {0x0304};
  summary.ciphers            = {0x1301};
  summary.raw_extensions     = {0x000D, 0x002B};
  summary.curves             = {0x001D};
  summary.point_formats      = {0x00};

  SECTION("Duplicates are preserved in wire order")
  {
    summary.signature_algorithms = {0x0804, 0x0403, 0x0804};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-43,29,0,2052-1027-2052,");
  }

  SECTION("A GREASE signature scheme is kept in place when preserving GREASE")
  {
    summary.signature_algorithms = {0x0403, 0x1A1A, 0x0804};
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,13-43,29,0,1027-6682-2052,");
  }

  SECTION("A GREASE signature scheme is dropped when stripping GREASE")
  {
    summary.signature_algorithms = {0x0403, 0x1A1A, 0x0804};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-43,29,0,1027-2052,");
  }

  SECTION("An all-GREASE list leaves an empty sixth field when stripping GREASE")
  {
    summary.signature_algorithms = {0x1A1A};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-43,29,0,,");
  }

  SECTION("No signature_algorithms extension leaves an empty sixth field")
  {
    summary.raw_extensions = {0x002B};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,43,29,0,,");
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,43,29,0,,");
  }

  SECTION("The v1 builder never emits the signature algorithms")
  {
    summary.signature_algorithms = {0x0403, 0x0804};
    CHECK(ja3::build_raw(summary.legacy_version, summary.raw_extensions, summary, false) == "771,4865,13-43,29,0");
    CHECK(ja3::build_raw(summary.legacy_version, summary.raw_extensions, summary, true) == "771,4865,13-43,29,0");
  }
}

TEST_CASE("ja3::build_raw_v2 appends the ALPN protocol IDs as a seventh field")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version       = 0x0303;
  summary.supported_versions   = {0x2A2A, 0x0304, 0x0303};
  summary.ciphers              = {0x4A4A, 4866,  4867,  4865, 49196, 49195, 52393, 49200, 49199, 52392, 49162,
                                  49161,  49172, 49171, 157,  156,   53,    47,    49160, 49170, 10};
  summary.raw_extensions       = {0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27};
  summary.curves               = {0x5A5A, 4588, 29, 23, 24, 25};
  summary.point_formats        = {0x00};
  summary.signature_algorithms = {1027, 2052, 1025, 1283, 2053, 2053, 1281, 2054, 1537, 513};
  summary.alpn_protocols       = {"h2", "http/1.1"};

  SECTION("TLS 1.3 client with GREASE stripped")
  {
    CHECK(ja3::build_raw_v2(summary, false) ==
          "771-772-771,4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-49170-10,"
          "0-23-65281-10-11-16-5-13-18-51-45-43-27,4588-29-23-24-25,0,1027-2052-1025-1283-2053-2053-1281-2054-1537-513,"
          "6832-687474702f312e31");
  }

  SECTION("TLS 1.3 client with GREASE preserved")
  {
    CHECK(ja3::build_raw_v2(summary, true) ==
          "771-10794-772-771,19018-4866-4867-4865-49196-49195-52393-49200-49199-52392-49162-49161-49172-49171-157-156-53-47-49160-"
          "49170-10,0-23-65281-10-11-16-5-13-18-51-45-43-27,23130-4588-29-23-24-25,0,1027-2052-1025-1283-2053-2053-1281-2054-1537-"
          "513,6832-687474702f312e31");
  }
}

TEST_CASE("ja3::build_raw_v2 ALPN field handling")
{
  ja3::ClientHelloSummary summary;
  summary.legacy_version       = 0x0303;
  summary.supported_versions   = {0x0304};
  summary.ciphers              = {0x1301};
  summary.raw_extensions       = {0x000D, 0x0010, 0x002B};
  summary.curves               = {0x001D};
  summary.point_formats        = {0x00};
  summary.signature_algorithms = {0x0403};

  SECTION("A single protocol ID")
  {
    summary.alpn_protocols = {"h2"};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,6832");
  }

  SECTION("Protocol IDs containing field separators are hex encoded")
  {
    summary.alpn_protocols = {"h3-29", "acme-tls/1"};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,68332d3239-61636d652d746c732f31");
  }

  SECTION("Non-printable bytes are hex encoded in lowercase")
  {
    summary.alpn_protocols = {
      std::string{"\x00\xAB\xff", 3}
    };
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,00abff");
  }

  SECTION("Duplicates are preserved in wire order")
  {
    summary.alpn_protocols = {"http/1.1", "h2", "http/1.1"};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,687474702f312e31-6832-687474702f312e31");
  }

  SECTION("A GREASE protocol ID is kept in place when preserving GREASE")
  {
    summary.alpn_protocols = {"h2", "\x3A\x3A", "http/1.1"};
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,13-16-43,29,0,1027,6832-3a3a-687474702f312e31");
  }

  SECTION("A GREASE protocol ID is dropped when stripping GREASE")
  {
    summary.alpn_protocols = {"h2", "\x3A\x3A", "http/1.1"};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,6832-687474702f312e31");
  }

  SECTION("An all-GREASE list leaves an empty seventh field when stripping GREASE")
  {
    summary.alpn_protocols = {"\xFA\xFA"};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-16-43,29,0,1027,");
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,13-16-43,29,0,1027,fafa");
  }

  SECTION("No ALPN extension leaves an empty seventh field")
  {
    summary.raw_extensions = {0x000D, 0x002B};
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,13-43,29,0,1027,");
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,13-43,29,0,1027,");
  }

  SECTION("The v1 builder never emits the ALPN protocol IDs")
  {
    summary.alpn_protocols = {"h2", "http/1.1"};
    CHECK(ja3::build_raw(summary.legacy_version, summary.raw_extensions, summary, false) == "771,4865,13-16-43,29,0");
    CHECK(ja3::build_raw(summary.legacy_version, summary.raw_extensions, summary, true) == "771,4865,13-16-43,29,0");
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

  auto v1_raw = ja3::build_raw(summary.legacy_version, summary.extensions, summary, false);
  auto v2_raw = ja3::build_raw(summary.effective_tls_version, summary.extensions, summary, false);

  CHECK(ja3::md5_hash_raw(v1_raw) != ja3::md5_hash_raw(v2_raw));
}

TEST_CASE("ja3 raw builders choose between the reported and raw extension lists")
{
  // OpenSSL reports only the extensions it recognizes, so the raw list adds
  // the GREASE extensions and ALPS (17513) a Chrome ClientHello carries.
  ja3::ClientHelloSummary summary;
  summary.legacy_version     = 0x0303;
  summary.supported_versions = {0x0304};
  summary.ciphers            = {0x1301};
  summary.extensions         = {0x0000, 0x002B};
  summary.raw_extensions     = {0x2A2A, 0x0000, 0x002B, 0x4469, 0x9A9A};
  summary.curves             = {0x001D};
  summary.point_formats      = {0x00};

  SECTION("The v1 builder is unaffected by the raw list")
  {
    CHECK(ja3::build_raw(summary.legacy_version, summary.extensions, summary, false) == "771,4865,0-43,29,0");
    CHECK(ja3::build_raw(summary.legacy_version, summary.extensions, summary, true) == "771,4865,0-43,29,0");
  }

  SECTION("The v2 builder emits the raw list")
  {
    CHECK(ja3::build_raw_v2(summary, false) == "771-772,4865,0-43-17513,29,0,,");
    CHECK(ja3::build_raw_v2(summary, true) == "771-772,4865,10794-0-43-17513-39578,29,0,,");
  }
}
