/** @file
 *
 *  A brief file description
 *
 *  @par License
 *
 *  Licensed to the Apache Software Foundation (ASF) under one
 *  or more contributor license agreements.  See the NOTICE file
 *  distributed with this work for additional information
 *  regarding copyright ownership.  The ASF licenses this file
 *  to you under the Apache License, Version 2.0 (the
 *  "License"); you may not use this file except in compliance
 *  with the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

#pragma once

#include "iocore/net/quic/QUICTypes.h"
#include "iocore/net/quic/QUICConnection.h"
#include "iocore/net/quic/QUICStream.h"

class QUICApplication;

/**
 * @brief Abstract QUIC Application Class
 * @details Every quic application must inherits this class
 */
class QUICApplication : public Continuation
{
public:
  QUICApplication(QUICConnection *qc);
  virtual ~QUICApplication();

  virtual void on_stream_open(QUICStream &stream)  = 0;
  virtual void on_stream_close(QUICStream &stream) = 0;

  /** Whether the application still needs the connection although the connection has closed.
   *
   *  The OpenSSL QUIC connection defers its free while this is true, because an HTTP/3 transaction can outlive its
   *  client while its HttpSM still works for it: waiting on the origin for a response, sending the origin a request
   *  body, trying the origin again, or filling the cache. The HttpSM uses the client connection until it is done. The
   *  quiche connection does not check this.
   */
  virtual bool
  is_in_use() const
  {
    return false;
  }

  /** How many transactions an HttpSM still holds, for a log line about a closed connection kept for them.
   *
   *  @param[out] first_stream_id Set to the stream of the first held transaction, if there is one.
   */
  virtual size_t
  held_transactions(QUICStreamId & /* first_stream_id ATS_UNUSED */) const
  {
    return 0;
  }

protected:
  QUICConnection *_qc = nullptr;

private:
};
