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

#pragma once

#include "common/client_hello_parsing.h"
#include "common/client_hello_summary_data.h"
#include "ts/ts.h"

namespace ja3
{

/**
 * @brief Build a parsed ClientHello summary from ATS TLS handshake data.
 *
 * @param[in] vconn The ATS virtual connection owning the ClientHello.
 * @param[in] ch The ATS ClientHello object to summarize.
 * @return The parsed ClientHello summary.
 */
ClientHelloSummary build_client_hello_summary(TSVConn vconn, TSClientHello ch);

/**
 * @brief Get or create a cached ClientHello summary for a vconn.
 *
 * The returned pointer remains valid until the cache entry is cleared.
 *
 * @param[in] vconn The ATS virtual connection owning the ClientHello.
 * @return Cached summary pointer, or nullptr if the ClientHello is unavailable.
 */
ClientHelloSummary const *get_or_create_client_hello_summary(TSVConn vconn);

/**
 * @brief Remove any cached ClientHello summary for a vconn.
 *
 * @param[in] vconn The ATS virtual connection whose cached summary should be
 *   removed.
 * @return None.
 */
void clear_cached_client_hello_summary(TSVConn vconn);

} // namespace ja3
