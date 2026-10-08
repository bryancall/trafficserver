/** @file
 *
 * JAWS v1 method implementation for the jax_fingerprint plugin.
 *
 * Builds a raw JA3 string from the TLS ClientHello and computes the
 * JAWS v1 permutation-invariant score.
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
#include "method.h"
#include "jaws.h"
#include "ja3/ja3_raw.h"

namespace
{

static std::string
get_fingerprint(ja3::ClientHelloSummary const &summary)
{
  std::string ja3_raw = ja3::build_raw(summary.legacy_version, summary.extensions, summary, false);
  Dbg(dbg_ctl, "JAWS raw JA3: %s", ja3_raw.c_str());
  return JAWS::score(ja3_raw);
}

} // end anonymous namespace

namespace jaws
{

void
on_client_hello(JAxContext *ctx, TSVConn vconn, PluginConfig const &)
{
  if (auto const *summary = ja3::get_or_create_client_hello_summary(vconn); summary != nullptr) {
    ctx->set_fingerprint(get_fingerprint(*summary));
  }
}

struct Method method = {
  "JAWS",
  Method::Type::CONNECTION_BASED,
  on_client_hello,
  nullptr,
};

} // namespace jaws
