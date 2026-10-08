/** @file
 *
 * JA3_V2 method implementation for the jax_fingerprint plugin.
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
#include "ja3/ja3_raw.h"

namespace ja3_v2
{

void
on_client_hello(JAxContext *ctx, TSVConn vconn, PluginConfig const &)
{
  if (auto const *summary = ja3::get_or_create_client_hello_summary(vconn); summary != nullptr) {
    std::string raw = ja3::build_raw(summary->effective_tls_version, summary->raw_extensions, *summary, false);
    Dbg(dbg_ctl, "Hashing %s", raw.c_str());
    ctx->set_fingerprint(ja3::md5_hash_raw(raw));
  }
}

struct Method method = {
  "JA3_V2",
  Method::Type::CONNECTION_BASED,
  on_client_hello,
  nullptr,
};

} // namespace ja3_v2
