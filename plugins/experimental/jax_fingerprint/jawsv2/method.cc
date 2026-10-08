/** @file
 *
 * JAWS v2 method implementation for the jax_fingerprint plugin.
 *
 * Extracts cipher suites, extensions, elliptic curves, and EC point formats
 * directly from the TLS ClientHello buffers and produces a JAWS v2 fingerprint.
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

#include "ts/ts.h"

#include <plugin.h>
#include <context.h>
#include "common/client_hello_summary.h"
#include "config.h"
#include "method.h"
#include "jawsv2.h"

#include <string>

namespace
{

std::string
get_fingerprint(ja3::ClientHelloSummary const &summary, bool track_grease)
{
  return jawsv2::fingerprint(summary.legacy_version, summary.supported_versions.data(), summary.supported_versions.size(),
                             summary.ciphers.data(), summary.ciphers.size(), summary.raw_extensions.data(),
                             summary.raw_extensions.size(), summary.curves.data(), summary.curves.size(),
                             summary.point_formats.data(), summary.point_formats.size(), track_grease);
}

} // anonymous namespace

namespace jawsv2
{

void
on_client_hello(JAxContext *ctx, TSVConn vconn, PluginConfig const &config)
{
  if (auto const *summary = ja3::get_or_create_client_hello_summary(vconn); summary != nullptr) {
    std::string fp = get_fingerprint(*summary, config.jaws_grease_tracking);
    Dbg(dbg_ctl, "JAWSV2: %s", fp.c_str());
    ctx->set_fingerprint(fp);
  }
}

struct Method method = {
  "JAWSV2",
  Method::Type::CONNECTION_BASED,
  on_client_hello,
  nullptr,
};

} // namespace jawsv2
