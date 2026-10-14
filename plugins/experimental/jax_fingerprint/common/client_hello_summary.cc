/** @file
 *
 * Shared TLS ClientHello summary for JA fingerprint methods.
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

#include "common/client_hello_summary.h"

#include <plugin.h>

#include <openssl/ssl.h>

#include <cstddef>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace
{

using ClientHelloSummaryCache = std::unordered_map<TSVConn, std::unique_ptr<ja3::ClientHelloSummary>>;

constexpr unsigned int EXT_SUPPORTED_GROUPS{0x000A};
constexpr unsigned int EXT_EC_POINT_FORMATS{0x000B};
constexpr unsigned int EXT_SIGNATURE_ALGORITHMS{0x000D};
constexpr unsigned int EXT_ALPN{0x0010};
constexpr unsigned int EXT_SUPPORTED_VERSIONS{0x002B};

std::mutex              summary_cache_mutex;
ClientHelloSummaryCache summary_cache;

constexpr std::uint16_t
make_word(unsigned char high, unsigned char low)
{
  return (static_cast<std::uint16_t>(high) << 8) | low;
}

void
add_ciphers(ja3::ClientHelloSummary &summary, TSClientHello ch)
{
  auto const *buf    = ch.get_cipher_suites();
  auto const  buflen = ch.get_cipher_suites_len();

  summary.ciphers.reserve(buflen / 2);
  for (std::size_t i = 0; i + 1 < buflen; i += 2) {
    std::uint16_t const cipher   = make_word(buf[i], buf[i + 1]);
    summary.ciphers_have_grease |= ja3::is_grease(cipher);
    summary.ciphers.push_back(cipher);
  }
}

void
add_extension(std::vector<std::uint16_t> &extensions, bool &have_grease, int ext_type)
{
  auto const extension  = static_cast<std::uint16_t>(ext_type);
  have_grease          |= ja3::is_grease(extension);
  extensions.push_back(extension);
}

void
add_extensions(ja3::ClientHelloSummary &summary, TSVConn vconn, TSClientHello ch)
{
  for (auto ext_type : ch.get_extension_types()) {
    add_extension(summary.raw_extensions, summary.raw_extensions_have_grease, ext_type);
  }

#ifdef OPENSSL_IS_BORINGSSL
  (void)vconn;
  summary.extensions             = summary.raw_extensions;
  summary.extensions_have_grease = summary.raw_extensions_have_grease;
#else
  // TSClientHello lists every extension on the wire. The v1-compatible
  // methods instead keep OpenSSL's own list, which omits GREASE and the
  // extensions OpenSSL does not recognize, so that their output stays
  // identical to ja3_fingerprint and to previously logged data.
  auto  *ssl = reinterpret_cast<SSL *>(TSVConnSslConnectionGet(vconn));
  int   *ids = nullptr;
  size_t len = 0;

  if (ssl != nullptr && SSL_client_hello_get1_extensions_present(ssl, &ids, &len) == 1) {
    for (size_t i = 0; i < len; ++i) {
      add_extension(summary.extensions, summary.extensions_have_grease, ids[i]);
    }
    OPENSSL_free(ids);
  }
#endif
}

} // end anonymous namespace

ja3::ClientHelloSummary
ja3::build_client_hello_summary(TSVConn vconn, TSClientHello ch)
{
  ClientHelloSummary summary;
  summary.legacy_version        = ch.get_version();
  summary.effective_tls_version = summary.legacy_version;

  add_ciphers(summary, ch);
  add_extensions(summary, vconn, ch);

  unsigned char const *buf{};
  std::size_t          buflen{};

  if (TS_SUCCESS == TSClientHelloExtensionGet(ch, EXT_SUPPORTED_VERSIONS, &buf, &buflen)) {
    summary.effective_tls_version = get_effective_tls_version(buf, buflen, summary.legacy_version);
    parse_supported_versions(buf, buflen, summary.supported_versions, summary.supported_versions_have_grease);
  }

  if (TS_SUCCESS == TSClientHelloExtensionGet(ch, EXT_SUPPORTED_GROUPS, &buf, &buflen)) {
    parse_supported_groups(buf, buflen, summary.curves, summary.curves_have_grease);
  }

  if (TS_SUCCESS == TSClientHelloExtensionGet(ch, EXT_EC_POINT_FORMATS, &buf, &buflen)) {
    parse_ec_point_formats(buf, buflen, summary.point_formats);
  }

  if (TS_SUCCESS == TSClientHelloExtensionGet(ch, EXT_SIGNATURE_ALGORITHMS, &buf, &buflen)) {
    parse_signature_algorithms(buf, buflen, summary.signature_algorithms, summary.signature_algorithms_have_grease);
  }

  if (TS_SUCCESS == TSClientHelloExtensionGet(ch, EXT_ALPN, &buf, &buflen)) {
    std::vector<std::string_view> protocols;

    parse_alpn(buf, buflen, protocols);
    summary.alpn_protocols.assign(protocols.begin(), protocols.end());
  }

  return summary;
}

ja3::ClientHelloSummary const *
ja3::get_or_create_client_hello_summary(TSVConn vconn)
{
  {
    std::lock_guard<std::mutex> lock(summary_cache_mutex);
    if (auto const it = summary_cache.find(vconn); it != summary_cache.end()) {
      return it->second.get();
    }
  }

  TSClientHello ch = TSVConnClientHelloGet(vconn);
  if (!ch) {
    Dbg(dbg_ctl, "Could not get TSClientHello object.");
    return nullptr;
  }

  auto  summary = std::make_unique<ClientHelloSummary>(build_client_hello_summary(vconn, ch));
  auto *result  = summary.get();

  std::lock_guard<std::mutex> lock(summary_cache_mutex);
  if (auto const [it, inserted] = summary_cache.emplace(vconn, std::move(summary)); inserted) {
    return result;
  } else {
    return it->second.get();
  }
}

void
ja3::clear_cached_client_hello_summary(TSVConn vconn)
{
  std::lock_guard<std::mutex> lock(summary_cache_mutex);
  summary_cache.erase(vconn);
}
