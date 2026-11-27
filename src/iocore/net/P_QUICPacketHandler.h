/** @file

  A brief file description

  @par License

  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 */

#pragma once

#include "P_NetAccept.h"
#include "P_QUICClosedConCollector.h"
#include "iocore/net/UDPConnection.h"
#include "tscore/ink_config.h"

#if TS_HAS_OPENSSL_QUIC
#include <openssl/ssl.h>

#include <functional>
#include <string_view>
#include <unordered_map>
#include <vector>
#elif TS_HAS_QUICHE
#include <quiche.h>
#endif

class QUICNetVConnection;
class QUICConnectionTable;

class QUICPacketHandler
{
public:
  QUICPacketHandler();
  virtual ~QUICPacketHandler();

  void send_packet(UDPConnection *udp_con, IpEndpoint &addr, Ptr<IOBufferBlock> udp_payload, uint16_t segment_size = 0,
                   struct timespec *send_at_hint = nullptr);
  void close_connection(QUICNetVConnection *conn);

  /// Takes @a conn, which is being freed, out of the connections the handler wakes. close_connection() still queues it
  /// for the handler's closed-connection collector afterwards.
  virtual void
  forget_connection(QUICNetVConnection * /* conn ATS_UNUSED */)
  {
  }

protected:
  Event                                  *_collector_event      = nullptr;
  std::unique_ptr<QUICClosedConCollector> _closed_con_collector = nullptr;

  virtual Continuation *_get_continuation() = 0;

  virtual void _recv_packet(int event, UDPPacket *udpPacket) = 0;
};

class QUICPacketHandlerIn : public NetAccept, public QUICPacketHandler
{
public:
#if TS_HAS_OPENSSL_QUIC
  QUICPacketHandlerIn(NetProcessor::AcceptOptions const &opt);
#elif TS_HAS_QUICHE
  QUICPacketHandlerIn(NetProcessor::AcceptOptions const &opt, QUICConnectionTable &ctable, quiche_config &config);
#endif
  ~QUICPacketHandlerIn();

  // NetAccept
  NetProcessor *getNetProcessor() const override;
  NetAccept    *clone() const override;
  int           acceptEvent(int event, void *e) override;
  void          init_accept(EThread *t) override;

#if TS_HAS_OPENSSL_QUIC
  void forget_connection(QUICNetVConnection *conn) override;

  /** Accepts on net threads 0..k-1, up to the first whose listener fails, each with its own copy of this acceptor, UDP
   * socket and OpenSSL listener.
   *
   * On Linux and FreeBSD the sockets share the port, and the kernel spreads incoming datagrams over them by a hash of
   * the addresses and ports. Elsewhere, or when the first socket cannot share the port, one listener serves the port.
   */
  void init_accept_per_thread_listeners();
#endif

protected:
  // QUICPacketHandler
  Continuation *_get_continuation() override;

private:
  /// How _start_listener() went; port_not_shared means the socket could not share the port with other net threads.
  enum class Listen { started, port_not_shared, failed };

#if TS_HAS_OPENSSL_QUIC
  struct PeerHash {
    size_t
    operator()(IpEndpoint const &peer) const
    {
      // ats_ip_port_hash() runs a cryptographic hash over an IPv6 address, which is more than a lookup for every
      // datagram can afford.
      if (peer.isIp6()) {
        std::string_view const addr{reinterpret_cast<char const *>(&peer.sin6.sin6_addr), sizeof(peer.sin6.sin6_addr)};
        return std::hash<std::string_view>{}(addr) ^ peer.sin6.sin6_port;
      }
      return std::hash<uint64_t>{}((static_cast<uint64_t>(peer.sin.sin_addr.s_addr) << 16) | peer.sin.sin_port);
    }
  };
  struct PeerEqual {
    bool
    operator()(IpEndpoint const &lhs, IpEndpoint const &rhs) const
    {
      return ats_ip_addr_port_eq(&lhs.sa, &rhs.sa);
    }
  };

  SSL   *_listener = nullptr;
  Event *_event    = nullptr;

  /** The connections this listener accepted and has not freed, by the peer address of the datagram that opened each.
   *
   * OpenSSL sends to that address for the life of a connection, and tells the client not to migrate. It still takes a
   * datagram for the connection from another address, as after a NAT rebinding, and that address matches no entry
   * here, so the listener's sweep is then the only thing that wakes the connection.
   *
   * Only this listener's thread touches the map. Its connections are accepted, run and freed on that thread, since
   * they share the listener's OpenSSL reactor.
   */
  std::unordered_multimap<IpEndpoint, QUICNetVConnection *, PeerHash, PeerEqual> _connections;
  /// The peers whose connections the current _wake_connections() pass checks, taken from the capture BIO's list.
  std::vector<IpEndpoint> _peers_to_check;
  /// When _wake_connections() next checks every connection rather than only those it read datagrams for.
  ink_hrtime _next_sweep = 0;
  /// When the listener last reported its ticks under the openssl_quic debug tag, about every sweep interval, and what
  /// it counted since: ticks of OpenSSL, ticks that read no datagram, passes that checked every connection, passes
  /// that stopped at the datagram cap, failed SSL_get_event_timeout() calls, failed polls of the socket and failed
  /// connection polls. Away from a burst of datagrams, a listener checks every connection about once a report, on its
  /// sweep, and nothing fails.
  ink_hrtime _last_tick_report                  = 0;
  uint32_t   _ticks_since_report                = 0;
  uint32_t   _empty_ticks_since_report          = 0;
  uint32_t   _full_checks_since_report          = 0;
  uint32_t   _capped_passes_since_report        = 0;
  uint32_t   _timeout_failures_since_report     = 0;
  uint32_t   _socket_poll_failures_since_report = 0;
  uint32_t   _poll_failures_since_report        = 0;

  /// For one kind of failure: how many there were since its last Warning, and when that was logged, or 0 for never.
  struct FailureWarning {
    uint64_t   count     = 0;
    ink_hrtime warned_at = 0;
  };
  FailureWarning _timeout_failure_warning;
  FailureWarning _socket_poll_failure_warning;
  FailureWarning _connection_poll_failure_warning;
#elif TS_HAS_QUICHE
  QUICConnectionTable &_ctable;
  quiche_config       &_quiche_config;
#endif

  void _recv_packet(int event, UDPPacket *udpPacket) override;

#if TS_HAS_OPENSSL_QUIC
  /** Opens the socket unless there is one, and starts the OpenSSL listener on it.
   *
   * @param [in] net_thread Index of the net thread this listener is for when each net thread has one, which makes the
   *        socket share the port; -1 for a port's only listener.
   */
  Listen _start_listener(int net_thread = -1);
  /// Logs that the port has no listener, closes its socket and frees its OpenSSL listener.
  void _stop_unstarted_listener();
  void _schedule_on(EThread *t);
  void _service_listener();
  /// Whether OpenSSL has anything for a tick of the listener to do: a datagram to read or send, or a timer due.
  bool _listener_wants_tick();
  /// Sets up each connection the OpenSSL listener has accepted and files it under its peer address.
  void _accept_connections();
  void _schedule_event();
  /// Schedules each connection that OpenSSL has something for, after the listener has been serviced.
  void _wake_connections();
  /// Counts a failure of one kind, @a what, and logs a Warning with @a detail unless one for that kind went out within
  /// the warning interval.
  void _note_failure(FailureWarning &warning, char const *what, char const *detail);
#endif
};

class QUICPacketHandlerOut : public Continuation, public QUICPacketHandler
{
public:
  QUICPacketHandlerOut(){};
  ~QUICPacketHandlerOut(){};

  void init(QUICNetVConnection *vc);

protected:
  // QUICPacketHandler
  Continuation *_get_continuation() override;

private:
  void _recv_packet(int event, UDPPacket *udp_packet) override;
};
