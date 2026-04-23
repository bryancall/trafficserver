/** @file
 *
 * JA3_RAW_GREASE_V2 method for the jax_fingerprint plugin.
 *
 * Emits the raw JA3 string with GREASE values preserved, but uses the
 * negotiated TLS version (from the supported_versions extension, RFC
 * 8446) instead of the ClientHello legacy_version field. TLS 1.3 clients
 * therefore appear as 772 instead of 771.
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

#include <method.h>

namespace ja3_raw_grease_v2
{

extern struct Method method;

}
