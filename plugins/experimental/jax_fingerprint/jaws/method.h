/** @file
 *
 * JAWS v1 fingerprinting method for the jax_fingerprint plugin.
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

/**
 * @brief Namespace for the JAWS v1 fingerprinting method.
 *
 * This method is CONNECTION_BASED: it fires on the TLS ClientHello via the
 * @c on_client_hello callback.  It builds a raw JA3 string from the
 * ClientHello and computes the JAWS v1 permutation-invariant score.
 */
namespace jaws
{

/** @brief The JAWS v1 method descriptor, selected via @c --method @c JAWS. */
extern struct Method method;

} // namespace jaws
