.. _pim:

***
PIM
***

PIM -- Protocol Independent Multicast

*pimd* supports PIM-SM as well as IGMP v2 and v3. PIM is
VRF-aware and can work within the context of VRFs in order to
do S,G mrouting. Additionally, PIM can be used in the EVPN underlay
network for optimizing forwarding of overlay BUM traffic.

.. note::

   On Linux, kernel version 4.19 or greater is *recommended* for PIM-SM (ASM).
   Kernels from 4.19 onward deliver the ``IGMPMSG_WRVIFWHOLE`` upcall, which
   carries the ingress interface and the full packet.  That path drives
   first-hop router (FHR) activation and PIM register encapsulation of the
   first data packet to the RP.

   On Linux kernels older than 4.19 (for example some RHEL/Rocky 8 systems),
   only ``IGMPMSG_WRONGVIF`` is available.  *pimd* detects this at runtime and
   compensates via the WRONGVIF handler for several cases (join-before-data,
   source and receiver on the same LAN, LHR / SPT switch, and ``(S,G)``
   MFC recovery after *pimd* restart).  This support is best-effort: WRONGVIF
   does not include the packet buffer, so register encapsulation of the
   first data packet still requires ``IGMPMSG_WRVIFWHOLE`` (kernel >= 4.19).
   On kernels that deliver WRVIFWHOLE, compensation is not used after the
   first such upcall.

   To use PIM for EVPN BUM forwarding, kernels 5.0 or greater are required.
   OpenBSD has no multicast support and FreeBSD, and NetBSD only
   have support for SSM.

.. _starting-and-stopping-pimd:

Starting and Stopping pimd
==========================

.. include:: config-include.rst

If starting daemons by hand then please note, *pimd* requires zebra for proper
operation. Additionally *pimd* depends on routing properly setup and working in
the network that it is working on.

::

   # zebra -d
   # pimd -d


Please note that *zebra* must be invoked before *pimd*.

To stop *pimd* please use::

   kill `cat /var/run/frr/pimd.pid`

Certain signals have special meanings to *pimd*.

+---------+---------------------------------------------------------------------+
| Signal  | Meaning                                                             |
+=========+=====================================================================+
| SIGUSR1 | Rotate the *pimd* logfile                                           |
+---------+---------------------------------------------------------------------+
| SIGINT  | *pimd* sweeps all installed PIM mroutes then terminates gracefully. |
| SIGTERM |                                                                     |
+---------+---------------------------------------------------------------------+

*pimd* invocation options. Common options that can be specified
(:ref:`common-invocation-options`).

PIM Routers
-----------

.. clicmd:: router pim [vrf NAME]

   Configure the global PIM protocol. To configure the PIM instance for a
   VRF, specify the VRF name. In contrast to other protocols, this does not
   enable PIM operation but merely serves as a container for per-instance
   configuration parameters. Likewise, the ``no`` form does not disable PIM.

.. clicmd:: rp A.B.C.D A.B.C.D/M

   In order to use PIM, it is necessary to configure an RP for join messages
   to be sent to. This command statically configures an RP. All routers in
   the PIM network must agree on these values. The first IP address is the
   RP's address and the second value is the matching prefix of group ranges
   covered. A group range can only have one static RP: configuring another
   RP for the group range of a configured RP is rejected. This command is
   VRF-aware.

.. clicmd:: no autorp discovery

   In order to use PIM, it is necessary to configure an RP for join messages to
   be sent to. FRR supports learning RP information dynamically via the AutoRP
   protocol and performs discovery by default. This command will disable the
   AutoRP discovery protocol. Any RP information previously learned via AutoRP
   is removed immediately from the running configuration.
   All routers in the PIM network must agree on the network RP information, so
   all routers in the network should have AutoRP either enabled or disabled.
   Use ``autorp discovery`` to re-enable AutoRP discovery. This command is
   VRF-aware.


.. clicmd:: autorp announce A.B.C.D [A.B.C.D/M | group-list PREFIX_LIST]

   Configure the router to advertise itself as a candidate PIM-SM RP via AutoRP.
   The supported groups can be defined as a single group range, or multiple
   group ranges can be defined via a prefix list.

.. clicmd:: autorp announce {scope (1-255) | interval (1-65535) | holdtime (0-65535)}

   Configure the AutoRP advertise messages. The scope defines the TTL value in the
   messages to limit the scope, defaults to 31. Interval defines the number of
   seconds elapsed between advertise messages sent, defaults to 60. Hold time defines
   how long the AutoRP mapping agent will consider the information valid, setting to
   0 will disable expiration of the candidate RP information, defaults to 3 * interval.

.. clicmd:: autorp send-rp-discovery [source <address A.B.C.D | interface IFNAME | loopback | any>]

   Enable the AutoRP mapping agent on this router. The mapping agent listens for
   candidate RP announcements, aggregates them, and sends AutoRP discovery
   messages so other routers can learn RP information dynamically. By default the
   source address is the highest loopback address. Use ``interface`` to select the
   highest address on an interface, ``address`` to set an explicit address, or
   ``any`` to use the highest address on any interface. Use ``no autorp
   send-rp-discovery`` to disable the mapping agent. This command is VRF-aware.

.. clicmd:: autorp send-rp-discovery {scope (0-255) | interval (1-65535) | holdtime (0-65535)}

   Configure AutoRP mapping agent discovery messages. The scope defines the TTL
   value in the messages to limit the scope, defaults to 31. Interval defines the
   number of seconds elapsed between discovery messages sent, defaults to 60. Hold
   time defines how long other routers should consider learned RP information
   valid, defaults to 180 seconds.

.. clicmd:: rp keep-alive-timer (1-65535)
   :daemon: pim

   Modify the timeout value for an S,G flow from 1-65535 seconds at RP.
   The normal keepalive period for the KAT(S,G) defaults to 210 seconds.
   However, at the RP, the keepalive period must be at least the
   Register_Suppression_Time, or the RP may time out the (S,G) state
   before the next Null-Register arrives. Thus, the KAT(S,G) is set to
   max(Keepalive_Period, RP_Keepalive_Period) when a Register-Stop is sent.
   If choosing a value below 31 seconds be aware that some hardware platforms
   cannot see data flowing in better than 30 second chunks. This command is
   VRF-aware.

.. clicmd:: bsr candidate-bsr [priority (0-255)] [source [address A.B.C.D] | [interface INTERFACE] | [loopback] | [any]]

   Configure the router to advertise itself as a candidate PIM-SM BSR. The candidate
   with the highest priority becomes the BSR for the domain (high wins). When priority is the
   same for more than one candidate BSR, the candidate with the highest IP address
   becomes the BSR of the domain. The address can be configured explicitly
   via ``address``, or be selecting an interface name using ``interface``.
   If ``any`` is configured the highest address from any interface will be selected.
   By default, the highest loopback address is selected, which can also be
   configured via ``loopback``

.. clicmd:: bsr candidate-rp [interval]

   Configure the router to advertise itself as a candidate PIM-SM RP at the
   specified ``interval`` in seconds.


.. clicmd:: bsr candidate-rp group A.B.C.D/M

   Configure the multicast group prefix that this candidate RP advertises itself for.
   This command can be repeated for all desired groups that need to be added to the
   candidate RP advertisement.

.. clicmd:: bsr candidate-rp [priority (0-255)] [source [address A.B.C.D] | [interface INTERFACE] | [loopback] | [any]]

   Configure the router to advertise itself as a candidate PIM-SM RP. ``interval``
   can be used to configure the interval in seconds to send these advertisements.
   The candidate with the lowest priority becomes the RP for the domain (low wins).
   When priority is the same for more than one candidate RP, the candidate with
   the highest IP address becomes the BSR of the domain. The address can be
   configured explicitly via ``address``, or be selecting an interface name
   using ``interface``. If ``any`` is configured the highest address from any
   interface will be selected.By default, the highest loopback address is
   selected, which can also be configured via ``loopback``.

.. clicmd:: register-accept-list PLIST

   When PIM receives a register packet the source of the packet will be compared
   to the prefix-list specified, PLIST, and if a permit is received normal
   processing continues.  If a deny is returned for the source address of the
   register packet a register stop message is sent to the source.

.. clicmd:: spt-switchover infinity-and-beyond [prefix-list PLIST]
   :daemon: pim

   On the last hop router if it is desired to not switch over to the SPT tree
   configure this command. Optional parameter prefix-list can be use to control
   which groups to switch or not switch. If a group is PERMIT as per the
   PLIST, then the SPT switchover does not happen for it and if it is DENY,
   then the SPT switchover happens. This command is VRF-aware.

.. clicmd:: ecmp

   If PIM has the a choice of ECMP nexthops for a particular RPF, PIM will
   cause S,G flows to be spread out amongst the nexthops. If this command is
   not specified then the first nexthop found will be used. This command is
   VRF-aware.

.. clicmd:: ecmp rebalance

   If PIM is using ECMP and an interface goes down, cause PIM to rebalance all
   S,G flows across the remaining nexthops. If this command is not configured
   PIM only modifies those S,G flows that were using the interface that went
   down. This command is VRF-aware.

.. clicmd:: join-prune-interval (1-65535)
   :daemon: pim

   Modify the join/prune interval that PIM uses to the new value. Time is
   specified in seconds. The default time is 60 seconds. If you enter a
   value smaller than 60 seconds be aware that this can and will affect
   convergence at scale. This command is not VRF-aware, using it in VRF
   context will actually assign to the default VRF instead.

.. clicmd:: keep-alive-timer (1-65535)
   :daemon: pim

   Modify the timeout value for an S,G flow from 1-65535 seconds. If choosing
   a value below 31 seconds be aware that some hardware platforms cannot see data
   flowing in better than 30 second chunks. This command is VRF-aware.

.. clicmd:: packets (1-255)
   :daemon: pim

   When processing packets from a neighbor process the number of packets
   incoming at one time before moving on to the next task. The default value is
   3 packets.  This command is only useful at scale when you can possibly have
   a large number of PIM control packets flowing. This command is not
   VRF-aware, using it in VRF context will actually assign to the default
   VRF instead.

.. clicmd:: register-suppress-time (1-65535)
   :daemon: pim

   Modify the time that a FHR will suppress sending register messages to the
   RP. This command is not VRF-aware, using it in VRF context will actually
   assign to the default VRF instead.

.. clicmd:: send-v6-secondary

   When sending PIM hello packets tell PIM to send any v6 secondary addresses
   on the interface. This information is used to allow PIM to use v6 nexthops
   in it's decision for RPF lookup. This command is VRF-aware.

.. clicmd:: ssm prefix-list WORD
   :daemon: pim

   Specify a range of group addresses via a prefix-list that forces PIM to
   never do SM over. This command is VRF-aware.

.. clicmd:: igmp proxy rpf

   Proxy each (S,G) membership only toward the source. By default every
   membership is proxied on every interface with ``ip igmp proxy``. With
   this command, (S,G) memberships (source-specific memberships in the
   SSM range, and static groups with a source) are proxied only on the
   RPF interface for S, and only if:

   * that interface has ``ip igmp proxy``,
   * it is not the interface the membership arrived on, and
   * its ``ip igmp proxy route-map``, if any, permits the (S,G).

   No other proxy interface gets a join for that (S,G). (*,G)
   memberships are not affected and are still proxied on every proxy
   interface.

   If the RPF interface for S is not a proxy interface (for example S is
   on a directly connected LAN), this router is the first hop and no
   proxy join is sent. If there is no route to S, the membership is kept
   pending and the join is sent as soon as a route appears. S is tracked
   with next-hop tracking: when the RPF interface changes, the join is
   sent on the new interface before it is withdrawn from the old one. On
   a leave, the join is withdrawn only once no other downstream interface
   still wants the (S,G).

   The RPF interface is the one the (S,G) stream is expected on: that of
   the (S,G) upstream once it exists, otherwise a lookup made the same
   way, where a proxy interface needs no PIM neighbor. S must resolve
   through next-hop tracking. If S is reachable only through a default
   route, also configure ``ip nht resolve-via-default``, otherwise the
   join is withdrawn as soon as next-hop tracking reports S unreachable.

   Because the join only moves toward the source, memberships learned on
   a proxy interface (for example from another proxy downstream of it)
   can be proxied onward without echoing back, so chains of proxies work.
   Use this on point-to-point links: an IGMP report reaches every router
   on a shared link, so several upstream routers there could all forward
   the stream.

   The RPF lookup must select the right upstream interface. When a source
   is covered by a route in the multicast RIB and a more specific one in
   the unicast RIB, use ``rpf-lookup-mode longer-prefix`` or
   ``rpf-lookup-mode urib-only`` so the lookup picks the more specific
   one, otherwise joins are sent to the wrong neighbor. The RPF lookup
   only considers interfaces with ``ip pim`` enabled (``ip pim passive``
   is enough), so enable it on the proxy interfaces too.

   Changing this setting rebuilds the proxy joins on all proxy
   interfaces, (*,G) joins included, so every proxied group is left and
   joined again once.

.. clicmd:: join-filter route-map RMAP_NAME

   Specify a route-map name to use for filtering incoming PIM joins.

   The following route-map match statements can be used:

   * match ip multicast-group A.B.C.D

   * match ip multicast-group prefix-list IPV4-PREFIX-LIST

   * match ip multicast-source A.B.C.D

   * match ip multicast-source prefix-list IPV4-PREFIX-LIST

   * match multicast-interface INTERFACE-NAME

.. clicmd:: rpf-lookup-mode MODE [group-list PREFIX_LIST] [source-list PREFIX_LIST]

   MODE sets the method used to perform RPF lookups. Supported modes:

   urib-only
      Performs the lookup on the Unicast RIB. The Multicast RIB is never used.

   mrib-only
      Performs the lookup on the Multicast RIB. The Unicast RIB is never used.

   mrib-then-urib
      Tries to perform the lookup on the Multicast RIB. If any route is found,
      that route is used. Otherwise, the Unicast RIB is tried.

   lower-distance
      Performs a lookup on the Multicast RIB and Unicast RIB each. The result
      with the lower administrative distance is used;  if they're equal, the
      Multicast RIB takes precedence.

   longer-prefix
      Performs a lookup on the Multicast RIB and Unicast RIB each. The result
      with the longer prefix length is used;  if they're equal, the
      Multicast RIB takes precedence.

      The ``mrib-then-urib`` setting is the default behavior if nothing is
      configured. If this is the desired behavior, it should be explicitly
      configured to make the configuration immune against possible changes in
      what the default behavior is.

   If a group and/or source prefix list is provided, then the RPF lookup mode
   will only apply to source, group addresses that match the given prefix list(s).
   Not all RPF lookups have a valid group address when performing a lookup, e.g. RPF
   to an RP only does a lookup to the RP address and has no specific group.
   Lookups that do not have a specific group will only use lookup modes that do not
   specify a group-list.
   A global rpf lookup mode that does not have a group or source list is always installed
   and, as documented above, uses the ``mrib-then-urib`` mode by default.
   This can be changed with an rpf-lookup-mode MODE that does not specify group or source lists.
   There can be any number of rpf lookup modes, as long as the combination of group and source
   list is unique.

.. warning::

   Unreachable routes do not receive special treatment and do not cause
   fallback to a second lookup.

.. clicmd:: shutdown
   :daemon: pim

   Disable the PIM instance while retaining all configuration and remove
   all state.


.. _pim-southbound:

Southbound (vendor data plane) module
=====================================

The southbound module (``pimd_southbound``) replaces the Linux kernel
multicast data plane used by *pimd* with an external (vendor) data plane.
When it is loaded *pimd* no longer uses the kernel multicast routing API:

- Multicast routes (the equivalent of kernel ``MFC`` entries) are sent to
  *zebra*, which installs them in the data plane through FPM (see
  :ref:`zebra-fib-push-interface` and :ref:`pim-southbound-routes`).
- Data plane events, the equivalent of the kernel upcalls and route counters
  (``DATA_START``, ``DATA_STOP``, ``WRONG_IF`` and ``JOIN_SPT``), are received on a TCP (or
  unix) stream connection between *pimd* and the data plane (see
  :ref:`pim-southbound-events`).
- IGMP and PIM packets are exchanged with the data plane through raw sockets
  using a private IP encapsulation that carries the interface index of the
  packet (see :ref:`pim-southbound-encapsulation`). Loopback interfaces are
  the exception: their IGMP stays with the operating system. Static groups
  (:clicmd:`ip igmp join-group A.B.C.D [A.B.C.D]`) are announced by *pimd*
  itself, so only on interfaces with IGMP enabled. Unicast PIM packets to a
  neighbor (an address on the link) are sent with the index of their
  interface. The other unicast PIM packets (registers, register-stops and
  Candidate-RP advertisements) are sent with interface index zero in the
  default VRF, meaning the data plane must route them itself (in other VRFs
  they carry the VRF device index). In every VRF, the ones sent to the router
  itself (e.g. when it is also the elected BSR) don't go through the data
  plane: the operating system delivers them. Neither do the Candidate-RP
  withdrawals, which have no source address: the operating system picks one.
  Packets delivered to *pimd*, unicast
  included, must carry the index of the interface they were received on:
  packets with an unknown interface index (including zero) are dropped, and
  so are PIM packets other than Candidate-RP advertisements received on
  interfaces without PIM enabled.
- mtrace, AutoRP and ssmpingd keep using the operating system sockets: their
  packets don't go through the data plane, which must deliver the ones it
  receives to the operating system (on the interface they arrived on). mtrace
  packets delivered through the encapsulation are dropped, so they are only
  handled once.

The module is built by default on Linux (unless FRR is configured with
:option:`configure --disable-pim-southbound`) and is loaded at *pimd* startup
with the ``-M`` option (see :ref:`loadable-module-support`)::

   -M southbound:<type>:<address>[:<port>]

``<type>`` selects the socket type and whether *pimd* listens for the data
plane connection or connects to it:

+-----------+------------------------------------------------------------+
| Type      | Meaning                                                    |
+===========+============================================================+
| ``ipv4``  | Listen on the IPv4 ``<address>``                           |
+-----------+------------------------------------------------------------+
| ``ipv4c`` | Connect to the IPv4 ``<address>``                          |
+-----------+------------------------------------------------------------+
| ``ipv6``  | Listen on the IPv6 ``<address>``                           |
+-----------+------------------------------------------------------------+
| ``ipv6c`` | Connect to the IPv6 ``<address>``                          |
+-----------+------------------------------------------------------------+
| ``unix``  | Listen on the unix socket path ``<address>``               |
+-----------+------------------------------------------------------------+
| ``unixc`` | Connect to the unix socket path ``<address>``              |
+-----------+------------------------------------------------------------+

IPv6 addresses must be enclosed in brackets (e.g. ``ipv6c:[::1]`` or
``ipv6:[2001:db8::1]:3000``); a scope may be given with ``%<interface>``.
The port does not apply to unix sockets. When the port is omitted the default
TCP port ``2650`` is used. The address is mandatory: if it is missing or
invalid the module fails to load and *pimd* exits. In connect mode *pimd*
keeps retrying until the data plane accepts the connection. In listen mode a
single data plane is served: a new connection replaces the previous one (e.g.
after a data plane restart). A unix socket path is not taken over from another
running instance (*pimd* exits instead): the instance listening on it locks
``<address>.lock`` (the file stays when it exits). TCP keepalives notice a
data plane that went away silently (in about 25 seconds). When the connection is lost
*pimd* forgets which flows are active (as if every one got a DATA_STOP); the
data plane reports them again once it is back.

.. warning::

   The data plane connection is not authenticated: whoever connects to the
   listening socket replaces the data plane and controls the flows *pimd*
   knows about. Only listen on addresses (or unix socket paths) that other
   hosts and unprivileged users can't reach, e.g. ``127.0.0.1`` on a router
   without untrusted local users, or a unix socket in a directory only the
   FRR user can access.

Encapsulated PIM/IGMP packets are only accepted when addressed to the loopback
(where the data plane delivers them), so they can't be injected from other
hosts.

Examples (quote the IPv6 brackets, shells treat them as patterns)::

   # Connect to a data plane listening on 127.0.0.1 port 2650
   pimd -M southbound:ipv4c:127.0.0.1

   # Listen for the data plane connection on ::1 port 3000
   pimd -M 'southbound:ipv6:[::1]:3000'

*zebra* must be started with the ``dplane_fpm_nl`` module (``-M
dplane_fpm_nl``) and configured to send routes to the data plane FPM server
without next hop groups:

.. code-block:: frr

   fpm address 127.0.0.1
   no fpm use-next-hop-groups

The ``dplane_fpm_nl`` module is only built on Linux, so the southbound modules
are only built on Linux (configure fails on other systems). See
:clicmd:`fpm use-next-hop-groups` for the FPM configuration commands.
When *pimd* exits (or crashes) *zebra* withdraws the multicast routes it
installed, like the kernel does when the multicast routing socket is closed.

The data plane must also:

- Number its interfaces like the operating system does (interface indexes)
  and only use indexes below ``4096``: the multicast interface index is the
  interface index, and interfaces with larger indexes can't be multicast
  enabled. The index space is global, so with the network namespace VRF
  backend the indexes must be unique across VRFs. Routes use the index
  ``0x7FFF0000`` for the register interface (``pimreg``), as input or
  output interface.
- Report ``DATA_STOP`` when the traffic of a route installed with the
  ``RESTART_DL_TIMER`` flag stops (see :ref:`pim-southbound-routes`):
  without per-route counters *pimd* only expires the flows it learned from
  the data plane (``DATA_START``, ``WRONG_IF`` or ``JOIN_SPT``) on
  ``DATA_STOP`` (or when the connection is lost), so a missing one keeps the
  flow state (and its joins) alive. On the RP, flows whose keepalive timer
  runs (registers restart it) expire with that timer instead, like with the
  kernel.

The following debug commands show the southbound activity:

- ``debug igmp packets``: IGMP packets exchanged with the data plane
  (including the dropped ones).
- ``debug igmp trace [detail]``: static groups not announced (no IGMP on the
  interface).
- :clicmd:`debug pim packets`: PIM packets exchanged with the data plane
  (including the dropped ones).
- :clicmd:`debug mroute`: events received from the data plane (including the
  ones ignored for their addresses or interface) and the routes sent to
  *zebra*.
- :clicmd:`debug mroute detail`: data plane connection details and malformed
  messages (unknown version or type, truncated events). Invalid message
  lengths, which reset the connection, are always logged.
- :clicmd:`debug zebra dplane [detailed]` (in *zebra*): the ``detailed``
  form logs the multicast routes queued to the data plane.
- :clicmd:`debug zebra fpm` (in *zebra*): the FPM connection state.

A PIMv6 version of this module also exists, see
:ref:`PIMv6 southbound module <pimv6-southbound>`.

.. _pim-southbound-events:

Data plane events
-----------------

Each event is a fixed size message (44 bytes) in network byte order:

+--------+------+--------------------------------------------------------+
| Offset | Size | Field                                                  |
+========+======+========================================================+
| 0      | 1    | Version: ``1``                                         |
+--------+------+--------------------------------------------------------+
| 1      | 1    | Type: ``0`` DATA_START, ``1`` DATA_STOP, ``2``         |
|        |      | WRONG_IF, ``3`` JOIN_SPT (``4`` is reserved)           |
+--------+------+--------------------------------------------------------+
| 2      | 2    | Message length (header included)                       |
+--------+------+--------------------------------------------------------+
| 4      | 4    | Flags (reserved: send zero, ignored)                   |
+--------+------+--------------------------------------------------------+
| 8      | 4    | Input interface index                                  |
+--------+------+--------------------------------------------------------+
| 12     | 16   | Source address (IPv4 in the first 4 bytes)             |
+--------+------+--------------------------------------------------------+
| 28     | 16   | Group address (IPv4 in the first 4 bytes)              |
+--------+------+--------------------------------------------------------+

Messages with another version or an unknown (or reserved) type are skipped
(using their length); shorter events are skipped too. Events must carry a
unicast source (not link-local for IPv6) and a multicast group outside the
link-local multicast scope (``224.0.0.0/24``, or the IPv6 interface-local and
link-local scopes), otherwise they are ignored. A message length smaller than
the header or larger than 8192 bytes can't be resynchronized, so the
connection is reset.

.. _pim-southbound-routes:

Multicast routes
----------------

*zebra* sends the routes to the FPM server as netlink ``RTM_NEWROUTE``
(install) and ``RTM_DELROUTE`` (delete) messages of family
``RTNL_FAMILY_IPMR`` (IPv6: ``RTNL_FAMILY_IP6MR``) with these attributes:

- ``RTA_SRC`` and ``RTA_DST``: the source (any for a SG(\*,G)) and the group.
- ``RTA_IIF``: the input interface index. ``0`` means none (e.g. the RP
  route before traffic arrives, waiting for it on the notification interface)
  and ``0x7FFF0000`` the register interface (the RP forwards the traffic it
  decapsulates from registers). Static mroutes keep their configured input
  interface.
- ``RTA_TABLE``: the VRF table.
- ``RTA_MULTIPATH`` (absent without output interfaces): one ``rtnexthop`` per
  output interface (its ``rtnh_ifindex``), ``0x7FFF0000`` meaning the register interface: (S,G)
  routes with a register destination send the traffic in registers to the RP
  (on the LHR SG(\*,G) it only allows the switch to the shortest path tree).
  Routes with more output interfaces than fit a *zebra* message (4084, IPv6:
  4072) are not installed.
- ``RTA_MRT_EXTRA`` (attribute type ``64``), integer fields in host byte order
  (addresses in network byte order):

  +--------+------+------------------------------------------------------+
  | Offset | Size | Field                                                |
  +========+======+======================================================+
  | 0      | 4    | SPT threshold (unused, always zero)                  |
  +--------+------+------------------------------------------------------+
  | 4      | 4    | Notification interface index (``0`` for none):       |
  |        |      | report the traffic arriving there (``DATA_START``)   |
  |        |      | although it is not the input interface, e.g. on the  |
  |        |      | shortest path tree interface or, when the input      |
  |        |      | interface is ``0``, the expected one                 |
  +--------+------+------------------------------------------------------+
  | 8      | 4    | Flags (see below)                                    |
  +--------+------+------------------------------------------------------+
  | 12     | 16   | Register source address (IPv4 in the first 4 bytes)  |
  +--------+------+------------------------------------------------------+
  | 28     | 16   | Register destination, the RP (IPv4 in the first 4    |
  |        |      | bytes): any when the route doesn't register          |
  +--------+------+------------------------------------------------------+

The flags are:

- ``0x0001`` (``JOIN_SPT_ALLOWED``): LHR SG(\*,G) allowed to switch to the
  shortest path tree (see :clicmd:`(pim) spt-switchover infinity-and-beyond
  [prefix-list PLIST]`): report ``JOIN_SPT`` for the sources it forwards.
- ``0x0002`` (``RESTART_DL_TIMER``): report ``DATA_STOP`` when the traffic
  stops.
- ``0x0008`` (``ADDR_TYPE_V6``): IPv6 route.
- ``0x0020`` (``DUMMY``): no output interface, drop the traffic.
- ``0x0040`` (``DL_TIMER``): remove the route after its traffic stops (used
  with ``DUMMY``, so the drop doesn't stay forever, and on the routes of an RP
  that is also the FHR). Never set when the input interface is ``0``.

.. _pim-southbound-encapsulation:

Packet encapsulation
--------------------

IGMP and PIM packets are carried in an outer IPv4 header (TTL ``1``, ToS
``0xC0``, never fragmented) followed by an 8 byte encapsulation header in
network byte order, then by the original IPv4 packet (header included), which
may be fragmented:

+--------+------+--------------------------------------------------------+
| Offset | Size | Field                                                  |
+========+======+========================================================+
| 0      | 2    | Version: ``0``                                         |
+--------+------+--------------------------------------------------------+
| 2      | 2    | Interface index                                        |
+--------+------+--------------------------------------------------------+
| 4      | 4    | Magic: ``0x676F6C64``                                  |
+--------+------+--------------------------------------------------------+

- Packets sent by *pimd* use the outer IP protocol ``249`` and the outer
  destination ``127.130.1.254``.
- Packets delivered to *pimd* use the outer IP protocol ``251`` for IGMP and
  ``252`` for PIM, and a loopback (``127.0.0.0/8``, except
  ``127.130.1.254``) outer destination. Packets with an invalid outer
  checksum, a fragmented outer header, another version or another magic are
  dropped. Fragments of the original packet are reassembled per interface:
  every fragment must carry the index of the interface the packet was
  received on.

The following commands (only available when the module is loaded) count the
packets delivered to *pimd*:

.. clicmd:: show ip-encap assembly [json]

   Show the outer header and encapsulation header checks: the packets dropped
   for an invalid IP version, header length, packet length (the outer total
   length must cover the encapsulation header and fit in what was read) or
   checksum, for a fragmented outer header and for an invalid encapsulation
   version or magic, and the valid packets.

.. clicmd:: show ip assembly [json]

   Show the reassembly of the original packets carried by the valid
   encapsulated packets: the whole (not fragmented) packets, the packets
   reassembled from fragments and the dropped ones. Fragments are dropped for
   an invalid header (version, header length, packet length or checksum),
   invalid fragmentation fields (e.g. don't fragment set or no payload),
   overlapping or repeated fragments, or when no reassembly slot is free
   (``12`` packets are reassembled at a time). A packet with too many fragments (more than ``113``), bigger
   than ``65535`` bytes or whose fragments don't add up is dropped and
   ignored for 4 to 8 seconds: its slot is released then, and the fragments
   arriving meanwhile are not counted.


.. _pim-global-configuration:

Global Multicast
================

These commands are valid at the top-level of the configuration (or also per
VRF where indicated), instead of under the 'router pim' submode.

.. clicmd:: ip igmp generate-query-once [version (2-3)]

   Generate IGMP query (v2/v3) on user requirement. This will not depend on
   the existing IGMP general query timer. If no version is provided in the cli,
   the default will be the IGMP version enabled on that interface.

.. clicmd:: ip igmp watermark-warn (1-65535)

   Configure watermark warning generation for an IGMP group limit. Generates
   a warning once the configured group limit is reached while adding new
   groups. The ``no`` form of the command disables the warning generation.
   This command is VRF-aware.

.. _pim-multicast-rib:

Multicast RIB Commands
----------------------

The Multicast RIB provides a separate table of unicast destinations which
is used for Multicast Reverse Path Forwarding decisions. It is used with
a multicast source's IP address, hence contains not multicast group
addresses but unicast addresses.

This table is fully separate from the default unicast table. However,
RPF lookup can include the unicast table.

.. clicmd:: ip mroute PREFIX NEXTHOP [DISTANCE]

   Adds a static route entry to the Multicast RIB. This performs exactly as the
   ``ip route`` command, except that it inserts the route in the Multicast RIB
   instead of the Unicast RIB.
   These routes are only used for RPF lookup and will not be used by zebra for
   insertion into the kernel *or* for normal rib processing. As such it is
   possible to create weird states with these commands. Use with caution. Most
   of the time this will not be necessary.

.. clicmd:: show [ip|ipv6] rpf

   Prints the entire Multicast RIB. Note that this is independent of the
   configured RPF lookup mode, the Multicast RIB may be printed yet not
   used at all.

.. clicmd:: show [ip|ipv6] rpf ADDR

   Performs a Multicast RPF lookup using the Multicast RIB only.
   ADDR specifies the multicast source address to look up. Note that this is
   independent of the configured RPF lookup mode.

   ::

      > show ip rpf 192.0.2.1
      Routing entry for 192.0.2.0/24 using Multicast RIB
      Known via "kernel", distance 0, metric 0, best
      * 198.51.100.1, via eth0


   Indicates that a multicast source lookup for 192.0.2.1 against the
   Multicast RIB would use an entry for 192.0.2.0/24 with a gateway of
   198.51.100.1.

.. clicmd:: show ip pim [vrf NAME] nexthop-lookup ADDR [GROUP]

   Performs a nexthop lookup according to the configured RPF lookup mode.
   This performs the lookup for a given source address, and optionally with
   a group address, which may effect the nexthop decision.

   ::

      > show ip pim nexthop-lookup 192.0.2.1
      (192.0.2.1, *) --- Nexthop 198.10.10.1 Interface eth1


   Indicates the a source lookup for 192.0.2.1 according to the configured RPF
   lookup mode would use the gateway address 192.10.10.1 on interface eth1.


.. _pim-interface-configuration:

PIM Interface Configuration
===========================

PIM interface commands allow you to configure an interface as either a
Receiver or an interface that you would like to form PIM neighborships on.
If the interface is in a VRF, enter the interface command with the ``vrf``
keyword at the end.

.. clicmd:: ip pim allow-rp [rp-list PLIST]

   When processing a (\*,G) source list entry for a particular group in a Join
   message, :rfc:`7761` dictates that the source address must be set to the RP
   address. In some network designs, the sending router's idea of the RP for a
   particular group may not match ours. Enabling this knob disables checking
   that the source address in (\*,G) source list entries are equal to our RP
   address for that group. The RP specified in the source list entry is ignored
   and our RP address is used to join that group.

   Optionally, a prefix-list may be specified; only RP addresses permitted by
   this prefix-list will be accepted.

.. index:: ip pim active-active
.. clicmd:: ip pim active-active

   Turn on PIM active-active configuration for a Vxlan interface.  This
   command will not do anything if you do not have the underlying ability
   of a MLAG implementation.

.. clicmd:: ip pim bsm

   Tell PIM that we would like to use this interface to process bootstrap
   messages. This is enabled by default. The 'no' form of this command is
   used to restrict BSM messages on this interface.

.. clicmd:: ip pim unicast-bsm

   Tell PIM that we would like to allow interface to process unicast
   bootstrap messages. This is enabled by default. The 'no' form of this
   command is used to restrict processing of unicast BSM messages on this
   interface.

.. clicmd:: ip pim drpriority (0-4294967295)

   Set the DR Priority for the interface. This command is useful to allow the
   user to influence what node becomes the DR for a LAN segment.

.. clicmd:: ip pim hello (1-65535) (1-65535)

   Set the PIM hello and hold interval for an interface.

.. clicmd:: ip pim join-prune-interval (5-600)

   Modify the join/prune interval that PIM uses on this interface.  Defaults
   to the globally configured value (which in turn defaults to 60 seconds).
   If you enter a value smaller than 60 seconds be aware that this can and
   will affect convergence at scale.

.. clicmd:: ip pim assert-interval (1000-86400000)

   Modify the PIM assert interval in milliseconds on this interface
   (defaults to 18000).

.. clicmd:: ip pim assert-override-interval (1000-86400000)

   Modify the PIM assert override interval in milliseconds on this
   interface (defaults to 3000).

.. clicmd:: ip pim override-interval (0-65535)

   Modify the PIM LAN prune delay override interval in milliseconds on this
   interface (defaults to 2500).

.. clicmd:: ip pim [sm | dm | sm-dm]

   Enable PIM on this interface. PIM will use this interface to form PIM
   neighborships and start exchanging PIM protocol messages with those
   neighbors.
   The available modes of operation are:

   ``sm``
   Sparse mode. All groups are forwarded following PIM-SM protocol.
   This is the default mode if not specified.

   ``dm``
   Dense mode. All groups are forwarded following PIM-DM protocol only.
   If a dm prefix-list is configured, then groups not matching the prefix
   list will not be forwarded.

   ``sm-dm``
   Sparse-dense mode. If a group has a RP discovered/configured, then
   it is forwarded using PIM-SM (even if the RP is currently unreachable),
   otherwise it is forwarded using PIM-DM. If a dm prefix-list is configured,
   then groups not matching the list will still be forwarded using PIM-SM
   even if no RP is available.

   Regardless of the PIM mode, any group matching the SSM range (default 232.0.0.0/8)
   will be forwarded following the PIM-SSM protocol.

   Please note that this command does not enable the reception of IGMP
   reports on the interface. Refer to the ``ip igmp`` command for IGMP
   management.

.. clicmd:: ip pim ssm prefix-list PREFIX_LIST

   Configure the Source-Specific-Multicast group range. Defaults to 232.0.0.0/8.
   Any group within this range will always be treated as SSM.

.. clicmd:: ip pim dm prefix-list PREFIX_LIST

   Limit dense mode multicast to the range configured with prefix-list. By default
   there is no limit. This is primarily used for interfaces in sparse-dense mode to
   limit which groups are forwarded in dense mode when no RP is available for the group.
   If this list is configured and an interface is in dense mode only, it will not forward
   groups that do not match the prefix list.

.. clicmd:: ip pim allowed-neighbors prefix-list PREFIX_LIST

   Only establish sessions with PIM neighbors allowed by the prefix-list.

.. clicmd:: ip pim use-source A.B.C.D

   If you have multiple addresses configured on a particular interface
   and would like PIM to use a specific source address associated with
   that interface.

.. clicmd:: ip pim passive

   Disable sending and receiving PIM control packets on the interface.

.. clicmd:: ip igmp

   Tell PIM to receive IGMP reports and Query on this interface. The default
   version is v3. This command is useful on a LHR.

.. clicmd:: ip igmp require-router-alert

   Only accept IGMP reports with the router-alert IP option.

.. clicmd:: ip igmp join-group A.B.C.D [A.B.C.D]

   Join multicast group or source-group on an interface. This will result in
   an IGMP join happening through a local socket so that IGMP reports will be
   sent on this interface. It may also have the side effect of the kernel
   forwarding multicast traffic to the socket unnecessarily.

.. clicmd:: ip igmp static-group A.B.C.D [A.B.C.D]

   Add a static multicast IGMP membership report on an interface. This will
   behave as if there is a receiver on this interface without receipt of any
   IGMP reports.

.. clicmd:: ip igmp proxy

   Tell PIM to send proxy IGMP reports for joins occurring on all other
   interfaces on this interface. Join-groups on other interfaces will
   also be proxied. The default version is v3.

   Reports sent for those proxy joins are not learned as membership on
   the proxy interface. ``ip igmp join-group``, ``ip igmp static-group``,
   and reports from other hosts still are. Traffic is not forwarded out a
   proxy interface just because the router is proxying the group there.
   RFC 4605 instead forwards downstream senders to the upstream interface
   unconditionally, allows only one proxy interface, and forbids running
   the router portion of IGMP on it. FRR does not follow those three
   rules. The same own-report handling is not implemented for MLD.

   A proxy interface can be the RPF interface toward a source without a
   PIM neighbor on it, since the joins sent there are proxy reports, not
   PIM joins. PIM, or ``ip pim passive``, must still be enabled on the
   interface. This applies only while the interface would send a proxy
   join for the group: a local receiver (IGMP/MLD membership, static
   group or local join) on another interface wants it, and the
   ``ip igmp proxy route-map``, if any, lets it out the interface for
   that receiver. State with no such receiver, for example from a PIM
   join or MSDP alone, needs a PIM neighbor as usual. When the first
   such receiver joins, existing state with no RPF yet can resolve
   through the interface; after the last one leaves, state moves off it.

   See :clicmd:`igmp proxy rpf` to proxy (S,G) joins only toward the
   source.

.. clicmd:: ip igmp proxy route-map ROUTE-MAP

   Apply a route-map to filter which multicast (S,G) entries are forwarded
   via IGMP proxy on this interface. Only groups permitted by the route-map
   will be proxied; all others are silently dropped.

   This is evaluated when the proxy is enabled, when a membership changes
   on another interface, and when this route-map is attached, detached,
   or its contents (including a prefix-list it matches) change. Joins the
   new filter denies are withdrawn, and joins it newly permits are added,
   without disabling the proxy. A route-map or prefix-list change is
   applied about 200 ms after the change.

   The following ``match`` statements are supported:

   * ``match ip multicast-group A.B.C.D``
   * ``match ip multicast-group prefix-list PREFIX-LIST``
   * ``match ip multicast-source A.B.C.D``
   * ``match ip multicast-source prefix-list PREFIX-LIST``
   * ``match multicast-interface INTERFACE-NAME``
   * ``match multicast-source-interface INTERFACE-NAME``

   ``match multicast-source-interface`` matches against the inbound
   interface for the filter decision. In a proxy filter that is the
   interface where the IGMP/MLD report was **received** (the
   upstream/listener-facing interface), which is distinct from the proxy
   output interface. In a regular ``ip/ipv6 igmp/mld route-map`` (or a
   PIM ``join-filter``) it is the interface processing the report or
   join, in which case it behaves the same as ``match multicast-interface``.

   This allows filtering proxy joins per source interface::

      route-map PROXY_FILTER permit 10
       match multicast-source-interface eth0

      interface eth1
       ip igmp proxy
       ip igmp proxy route-map PROXY_FILTER

   With this configuration, only groups reported on ``eth0`` are proxied
   out ``eth1``.

   **Indirect IGMPv2 vs IGMPv3 filtering**

   There is no explicit ``match igmp-version`` condition, but IGMP version
   can be distinguished indirectly through the source address:

   * IGMPv2 joins and IGMPv3 ASM ``(*,G)`` reports both produce entries
     with source ``0.0.0.0`` (wildcard).
   * IGMPv3 SSM ``(S,G)`` reports carry a specific non-zero source address.

   To proxy **only** IGMPv3 SSM joins (deny any-source entries)::

      ip prefix-list ANY_SOURCE seq 5 permit 0.0.0.0/32

      route-map PROXY_SSM_ONLY deny 10
       match ip multicast-source prefix-list ANY_SOURCE
      route-map PROXY_SSM_ONLY permit 20

      interface eth1
       ip igmp proxy
       ip igmp proxy route-map PROXY_SSM_ONLY

   To proxy **only** ASM / IGMPv2-style ``(*,G)`` entries (deny SSM)::

      ip prefix-list ANY_SOURCE seq 5 permit 0.0.0.0/32

      route-map PROXY_ASM_ONLY permit 10
       match ip multicast-source prefix-list ANY_SOURCE

      interface eth1
       ip igmp proxy
       ip igmp proxy route-map PROXY_ASM_ONLY

   Example — proxy only groups in 239.0.0.0/8::

      ip prefix-list PROXY_GROUPS seq 5 permit 239.0.0.0/8 le 32

      route-map PROXY_FILTER permit 10
       match ip multicast-group prefix-list PROXY_GROUPS

      interface eth1
       ip igmp proxy
       ip igmp proxy route-map PROXY_FILTER

.. clicmd:: ip igmp immediate-leave

   Immediately leaves an IGMP group when receiving a IGMPv2 Leave packet.

.. clicmd:: ip igmp query-interval (1-65535)

   Set the IGMP query interval that PIM will use.

.. clicmd:: ip igmp query-max-response-time (1-65535)

   Set the IGMP query response timeout value. If an report is not returned in
   the specified time we will assume the S,G or \*,G has timed out.

.. clicmd:: ip igmp version (2-3)

   Set the IGMP version used on this interface. The default value is 3.

.. clicmd:: ip igmp max-groups (0-4294967295)

   Set the maximum number of IGMP groups that the can be joined on an interface.

.. clicmd:: ip igmp max-sources (0-4294967295)

   Set the maximum number of IGMP sources to learn per group.

.. clicmd:: ip multicast boundary oil WORD

   Set a PIM multicast boundary, based upon the WORD prefix-list. If a PIM join
   or IGMP report is received on this interface and the group is denied by the
   prefix-list, PIM will ignore the join or report.

   .. code-block:: frr

      prefix-list multicast-acl seq 5 permit 232.1.1.1/32
      prefix-list multicast-acl seq 10 deny 232.1.1.0/24
      prefix-list multicast-acl seq 15 permit any
      !
      interface r1-eth0
       ip pim
       ip igmp
       ip multicast boundary oil multicast-acl
      exit

.. clicmd:: ip multicast boundary ACCESS-LIST

   Set a PIM multicast boundary, based upon the ACCESS-LIST. If a PIM join
   or IGMP report is received on this interface and the (S,G) tuple is denied by the
   access-list, PIM will ignore the join or report.

   To filter on both source and group, the extended access-list syntax must be used.

   If both a prefix-list and access-list are configured for multicast boundaries,
   the prefix-list will be evaluated first (and must have a terminating "permit any"
   in order to also evaluate against the access-list).

   .. code-block:: frr

      access-list multicast-acl seq 5 permit ip host 10.0.20.2 host 232.1.1.1
      access-list multicast-acl seq 10 deny ip 10.0.20.0 0.0.0.255 232.1.1.0 0.0.0.255
      access-list multicast-acl seq 15 permit ip any any
      !
      interface r1-eth0
       ip pim
       ip igmp
       ip multicast boundary pim-acl
      exit

.. clicmd:: ip igmp robustness (1-255)

   Set the IGMP robustness value. The default value is 2. 'no' form of
   this command is used to to configure back to the default value.

.. clicmd:: ip igmp last-member-query-count (1-255)

   Set the IGMP last member query count. The default value is the currently
   configured robustness value. 'no' form of this command is used to to
   configure back to the default value.

.. clicmd:: ip igmp last-member-query-interval (1-65535)

   Set the IGMP last member query interval in deciseconds. The default value is
   10 deciseconds. 'no' form of this command is used to to configure back to the
   default value.

.. clicmd:: ip mroute INTERFACE A.B.C.D [A.B.C.D]

   Set a static multicast route for a traffic coming on the current interface to
   be forwarded on the given interface if the traffic matches the group address
   and optionally the source address.

.. clicmd:: ip igmp access-list ACCESSLIST4_NAME

   Apply the indicated access list to filter incoming IGMP joins.

.. clicmd:: ip igmp route-map ROUTE-MAP

   Apply the indicated route map to filter incoming IGMP joins.

   The following match statements can be used:

   * match ip multicast-group A.B.C.D

   * match ip multicast-group prefix-list IPV4-PREFIX-LIST

   * match ip multicast-source A.B.C.D

   * match ip multicast-source prefix-list IPV4-PREFIX-LIST

   * match multicast-interface INTERFACE-NAME

.. seealso::

   :ref:`bfd-pim-peer-config`

.. _msdp-configuration:

Multicast Source Discovery Protocol (MSDP) Configuration
========================================================

MSDP can be setup in different ways:

* MSDP meshed-group: where all peers are connected with each other creating
  a fully meshed network. SAs (source active) messages are not forwarded in
  this mode because the origin is able to send SAs to all members.

  This setup is commonly used with anycast.

* MSDP peering: when there is one or more peers that are not fully meshed. SAs
  may be forwarded depending on the result of filtering and RPF checks.

  This setup is commonly consistent with BGP peerings (for RPF checks).

* MSDP default peer: there is only one peer and all SAs will be forwarded
  there.

.. note::

   MSDP default peer is not implemented.

Commands available for MSDP
---------------------------

.. note::

   MSDP configuration is available under 'router pim'.

.. clicmd:: msdp timers (1-65535) (1-65535) [(1-65535)]

   Configure global MSDP timers.

   First value is the keep-alive interval. This configures the interval in
   seconds between keep-alive messages. The default value is 60 seconds. It
   should be less than the remote hold time.

   Second value is the hold-time. This configures the interval in seconds before
   closing a non responding connection. The default value is 75. This value
   should be greater than the remote keep alive time.

   Third value is the connection retry interval and it is optional. This
   configures the interval between connection attempts. The default value
   is 30 seconds.

.. clicmd:: msdp mesh-group WORD member A.B.C.D

   Create or update a mesh group to include the specified MSDP peer.

.. clicmd:: msdp mesh-group WORD source A.B.C.D

   Create or update a mesh group to set the source address used to connect to
   peers.

.. clicmd:: msdp peer A.B.C.D source A.B.C.D [as AS_NUMBER]

   Create a regular MSDP session with peer using the specified source address.

   Optionally the Autonomous Number (AS) can be provided for eBGP assisted
   loop detection (see RFC 4611 Section 2.1. Peering between PIM Border
   Routers).

   .. note::

      The BGP configuration must be enabled in order for this feature to work:

      ::

         bgp send-extra-data zebra

      This knob causes BGP to send the AS Path information to ``zebra`` so
      MSDP can use that information.

.. clicmd:: msdp peer A.B.C.D sa-filter ACL_NAME <in|out>

   Configure incoming or outgoing SA filtering rule.

   .. note::

      The filtering will only take effect starting from the command
      application.

.. clicmd:: msdp peer A.B.C.D sa-limit <AMOUNT>

   Configure the maximum number of SAs to learn from peer.

.. clicmd:: msdp peer A.B.C.D password WORD

   Use MD5 authentication to connect with the remote peer.

   .. note::

      The authentication will only take effect when starting a new
      connection.

      To apply it immediately call `clear ip msdp peer A.B.C.D`.

.. clicmd:: msdp originator-id A.B.C.D

   Use the specified originator ID instead of the multicast RP group.

.. clicmd:: msdp shutdown

   Shutdown the MSDP sessions in this PIM instance.


.. _show-pim-information:

Show PIM Information
====================

All PIM show commands are VRF-aware and typically allow you to add a
``vrf`` option if information is desired about a specific VRF. If no
VRF is specified then the default VRF is assumed. Finally the special keyword
``all`` allows you to look at all VRFs for the command. Naming a VRF ``all``
will cause great confusion.

.. clicmd:: show ip igmp interface

   Display IGMP interface information. The per-interface view includes
   ``Last Sent``, the age of the last query this router transmitted, or
   ``never``. JSON field: ``lastQuerySent``. See :ref:`igmp-report-query`.

.. clicmd:: show ip igmp [vrf NAME] join [json]

   Display ``ip igmp join-group`` entries. ``show ip igmp join-group`` is the
   same command. The same groups also appear in ``show ip igmp groups``.
   Each row has ``Fwd`` and ``Mroute`` columns. See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ip igmp [vrf NAME] groups [INTERFACE [GROUP]] [detail] [json]

   Display IGMP group membership. Learned groups, ``ip igmp static-group``,
   and ``ip igmp join-group`` are in this table. Each row has ``Fwd`` and
   ``MRT`` columns. Without ``detail``, those columns summarize the group
   on that interface. ``detail`` prints one row per source. A configured
   source stays on that list when a report for the group names a different
   source. The same rows carry ``Query``, ``LastReporter``, and, with
   ``detail``, ``LastReport``.
   ``Flags`` is the IGMP part of mroute ``Origin``. ``M`` is a membership
   report, ``J`` is ``ip igmp join-group``, and ``S`` is
   ``ip igmp static-group``. Letters are combined in that order, for
   example ``JM`` or ``MS``. Without ``detail`` the column is the OR for
   the group. ``detail`` prints it per source, and a ``(*,G)`` join or
   static-group covers every source of that group. JSON key ``flags``.
   A static group does not expire: ``Timer`` is ``stopped``,
   ``LastReporter`` is ``0.0.0.0``, and ``Flags`` is ``S``.
   ``ip igmp join-group`` is listed here as a learned group once this
   router has sent its own membership report. ``LastReporter`` is this
   router's address on the interface, and ``Flags`` is ``JM`` once that
   source is forwarding.
   See :ref:`igmp-fwd-mroute` and :ref:`igmp-report-query`.

.. clicmd:: show ip igmp groups retransmissions

   Display IGMP group retransmission information. This is the same group
   ``Query`` count as ``show ip igmp groups``, plus the retransmit timer.
   See :ref:`igmp-report-query`.

.. clicmd:: show ip igmp [vrf NAME] proxy [json]

   Display IGMP proxy joins. Each row has the same ``Fwd`` and ``Mroute``
   columns as ``show ip igmp join``. See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ip igmp [vrf NAME] sources [INTERFACE [GROUP]] [json]

   Display learned IGMP sources, one row per source, with ``Fwd``,
   ``Mroute``, and ``Query`` columns. See :ref:`igmp-fwd-mroute` and
   :ref:`igmp-report-query`.

.. clicmd:: show ip igmp [vrf NAME] static-group [json]

   Display ``ip igmp static-group`` entries. The same groups are included
   in ``show ip igmp groups``. Each row has ``Fwd`` and ``Mroute``.
   This is configured receiver membership, not a sender. ``Fwd`` stays
   ``N`` because that membership does not set the IGMP forwarding flag.
   ``Mroute Y`` means the interface is an installed mroute output.
   See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ip igmp sources retransmissions

   Display IGMP source retransmission information. This is the same per-source
   ``Query`` count as ``show ip igmp sources``. See :ref:`igmp-report-query`.

.. clicmd:: show ip igmp statistics

   Display IGMP statistics. Received queries, reports, and leaves are
   counters. ``general queries sent`` and ``group queries sent`` count queries
   this router transmitted. The age of the last one is ``Last Sent`` on
   ``show ip igmp interface``. See :ref:`igmp-report-query`.

.. clicmd:: show ip multicast

   Display various information about the interfaces used in this PIM instance.

.. clicmd:: show ip mroute [vrf NAME] [A.B.C.D [A.B.C.D]] [fill] [detail] [json]

   Display mroutes installed in the kernel. One address selects that group.
   Two addresses select a source and then that group. The keyword ``fill``
   fills in assumed data for test and data gathering.
   Output lists the interfaces that forward matching packets. This is the
   same fact as ``Mroute Y`` on the IGMP show commands. ``detail`` adds an
   ``Origin`` column that says why that interface is a receiver. A ``(*,G)``
   row does not name a sender. See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ip mroute [vrf NAME] count [json]

   Display installed mroutes and their packet counters for a VRF. ``LastUsed``
   is seconds since the kernel last forwarded a packet on that entry.
   ``Packets``, ``Bytes``, and ``WrongIf`` count up from the last
   ``clear ip mroute count``. This is how to tell that packets are flowing.
   See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ip mroute vrf all count [json]

   Display information about installed into the kernel S,G mroutes and in
   addition display data about packet flow for the mroutes for all VRFs.

.. clicmd:: show ip mroute [vrf NAME] summary [json]

   Display total number of S,G mroutes and number of S,G mroutes installed
   into the kernel for a specific VRF.

.. clicmd:: show ip mroute vrf all summary [json]

   Display total number of S,G mroutes and number of S,G mroutes
   installed into the kernel for all VRFs.

.. clicmd:: show ip msdp mesh-group

   Display the configured mesh-groups, the local address associated with each
   mesh-group, the peer members included in each mesh-group, and their status.

.. clicmd:: show ip msdp peer

   Display information about the MSDP peers. That includes the peer address,
   the local address used to establish the connection to the peer, the
   connection status, and the number of active sources.

.. clicmd:: show ip pim assert

   Display information about asserts in the PIM system for S,G mroutes.
   This command does not show S,G Channel states that in a NOINFO state.

.. clicmd:: show ip pim assert-internal

   Display internal assert state for S,G mroutes

.. clicmd:: show ip pim assert-metric

   Display metric information about assert state for S,G mroutes

.. clicmd:: show ip pim assert-winner-metric

   Display winner metric for assert state for S,G mroutes

.. clicmd:: show ip pim group-type

   Display SSM group ranges.

.. clicmd:: show ip pim interface

   Display information about interfaces PIM is using.

.. clicmd:: show ip pim mlag [vrf NAME|all] interface [detail|WORD] [json]

   Display MLAG interface information.

.. clicmd:: show ip pim join

   Display information about PIM joins received.  If one address is specified
   then we assume it is the Group we are interested in displaying data on.
   If the second address is specified then it is Source Group.

.. clicmd:: show ip pim local-membership

   Display information about PIM interface local-membership.

.. clicmd:: show ip pim mlag summary [json]

   Display MLAG information state that PIM is keeping track of.

.. clicmd:: show ip pim neighbor

   Display information about PIM neighbors.

.. clicmd:: show ip pim nexthop

   Display information about pim nexthops that are being used.

.. clicmd:: show ip pim nexthop-lookup

   Display information about an S,G pair and how the RPF would be chosen. This
   is especially useful if there are ECMP's available from the RPF lookup.

.. clicmd:: show ip pim [vrf NAME] rp-info [A.B.C.D/M] [json]

   Display information about RP's that are configured on this router.

   You can filter the output by specifying an arbitrary group range.

   .. code-block:: frr

      # show ip pim rp-info
      RP address       group/prefix-list   OIF               I am RP    Source   Group-Type
      192.168.10.123   225.0.0.0/24        eth2              yes        Static   ASM
      192.168.10.123   239.0.0.0/8         eth2              yes        Static   ASM
      192.168.10.123   239.4.0.0/24        eth2              yes        Static   SSM

      # show ip pim rp-info 239.4.0.0/25
      RP address       group/prefix-list   OIF               I am RP    Source   Group-Type
      192.168.10.123   239.0.0.0/8         eth2              yes        Static   ASM
      192.168.10.123   239.4.0.0/24        eth2              yes        Static   SSM

.. clicmd:: show ip pim [vrf NAME] autorp [json]

   Display information about AutoRP. Including state of AutoRP Discovery parsing
   and configured AutoRP candidate RP information.

.. clicmd:: show ip pim rpf

   Display information about currently being used S,G's and their RPF lookup
   information. Additionally display some statistics about what has been
   happening on the router.

.. clicmd:: show ip pim secondary

   Display information about an interface and all the secondary addresses
   associated with it.

.. clicmd:: show ip pim state

   Display information about known S,G's and incoming interface as well as the
   OIL and how they were chosen.

.. clicmd:: show ip pim [vrf NAME] upstream [A.B.C.D [A.B.C.D]] [json]

   Display upstream information about an S,G mroute.  Allow the user to
   specify sub Source and Groups that we are only interested in.

.. clicmd:: show ip pim upstream-join-desired

   Display upstream information for S,G's and if we desire to
   join the multicast tree

.. clicmd:: show ip pim upstream-rpf

   Display upstream information for S,G's and the RPF data associated with them.

.. clicmd:: show ip pim [vrf NAME] mlag upstream [A.B.C.D [A.B.C.D]] [json]

   Display upstream entries that are synced across MLAG switches.
   Allow the user to specify sub Source and Groups address filters.

.. clicmd:: show ip pim mlag summary

   Display PIM MLAG (multi-chassis link aggregation) session status and
   control message statistics.

.. clicmd:: show ip pim bsr [vrf NAME] [json]

   Display current bsr, its uptime and last received bsm age.

.. clicmd:: show ip pim bsr candidate-bsr [vrf NAME] [json]

   Display information about the candidate BSR state on this router.

.. clicmd:: show ip pim bsr candidate-rp [vrf NAME] [json]

   Display information about the candidate RP state on this router.

.. clicmd:: show ip pim bsr candidate-rp-database [vrf NAME] [json]

   Display the current list of candidate RPs received by this router.

.. clicmd:: show ip pim bsr groups [vrf NAME] [json]

   Display the current list of multicast group mapping received by
   this router from candidate RPs.

.. clicmd:: show ip pim bsr rp-info [vrf NAME] [json]

   Display group-to-rp mappings received from E-BSR.

.. clicmd:: show ip pim bsm-database [vrf NAME] [json]

   Display all fragments of stored bootstrap message in user readable format.

.. clicmd:: mtrace A.B.C.D [A.B.C.D]

   Display multicast traceroute towards source, optionally for particular group.

.. clicmd:: show ip multicast count [vrf NAME] [json]

   Display multicast data packets count per interface for a VRF.

.. clicmd:: show ip multicast count vrf all [json]

   Display multicast data packets count per interface for all VRF.


.. seealso::

   :ref:`pim-multicast-rib`

.. _igmp-fwd-mroute:

IGMP forwarding and installed mroutes
-------------------------------------

``show ip igmp sources``, ``show ip igmp groups``, ``show ip igmp join``,
``show ip igmp join-group``, ``show ip igmp proxy``, and
``show ip igmp static-group`` print ``Fwd`` and ``Mroute`` for each row.
JSON uses the booleans ``forwarded`` and ``mroute``.

``Fwd`` is the IGMP forwarding flag for a learned receiver. It becomes ``Y``
only after that membership is installed into PIM. A learned group can still
show ``Fwd N`` when this router is not DR or PIM is not enabled on the
interface. ``ip igmp static-group`` is configured receiver membership and
does not set that flag, so its ``Fwd`` stays ``N``.
``ip igmp join-group`` opens a local socket and usually produces a real report,
so ``Fwd`` follows that learned source.

``Mroute`` is ``Y`` when ``show ip mroute`` would list this interface as an
output of an installed kernel mroute. Source ``*`` is checked against
``(*,G)``. A specific source uses an installed ``(S,G)`` when one exists, and
otherwise the covering ``(*,G)``. ``Mroute Y`` means matching packets that
arrive on that entry's incoming interface are forwarded out this interface. It
does not mean a sender is active.

Without ``detail``, ``show ip igmp groups`` summarizes the interface: ``Fwd``
is ``Y`` if any learned source is forwarding, and ``Mroute`` is ``Y`` if any
installed mroute for the group lists the interface. ``detail`` and
``show ip igmp sources`` are one row per source.

.. list-table:: Fwd and Mroute
   :header-rows: 1
   :widths: 8 12 80

   * - Fwd
     - Mroute
     - Meaning
   * - Y
     - Y
     - IGMP accepted the join, and this interface is an output on the
       installed mroute. This is a normal host join once the path toward the
       RP or the source exists.
   * - Y
     - N
     - IGMP accepted the join, but ``show ip mroute`` does not list this
       interface. The incoming interface is not resolved yet, or the output
       is muted, an assert loser, or omitted because it is the incoming
       interface.
   * - N
     - Y
     - The IGMP forwarding flag is not set, and the interface is still
       an installed mroute output. This is the normal static group, which
       is receiver membership. It is also a PIM or inherited output with
       no local IGMP forwarding flag.
   * - N
     - N
     - IGMP is not forwarding this (S,G), and this interface is not an
       installed mroute output. The join was refused, or a static group never
       made it into the mroute.

Only ``Mroute Y`` forwards packets out that interface when traffic arrives.
``Fwd`` records the IGMP decision and does not by itself forward packets.

To follow one receiver until packets are known to be flowing:

#. Find the receiver.

   - A host report is in ``show ip igmp groups`` and ``show ip igmp sources``.
     ``LastReporter`` is the host that sent the last membership report.
   - ``ip igmp join-group`` is in ``show ip igmp join`` and in
     ``show ip igmp groups``. Once the local socket has reported,
     ``LastReporter`` is this router's address on that interface.
   - ``ip igmp static-group`` is in ``show ip igmp static-group`` and in
     ``show ip igmp groups``. With no host report, ``Timer`` is ``stopped``
     and ``LastReporter`` is ``0.0.0.0``.

   ``Flags`` on the groups row keeps ``J`` or ``S`` after a report makes
   that row a learned group. ``M`` is a membership report, including the report
   a local join sends, so a join-group alone is ``JM``. It is absent while
   that source is not forwarding. A static group is ``S``. ``detail``
   splits the same letters per source.

#. Read ``Fwd``, ``MRT``, and ``Flags`` on that row. Use
   ``groups ... detail`` or ``show ip igmp sources`` when the group
   summary is not specific enough.

#. When ``MRT`` is ``N``, this interface is not an installed output.
   ``show ip pim interface`` shows whether PIM is enabled and whether this
   router is DR. A join is refused when PIM is disabled or this router is not
   DR, which leaves ``Fwd`` at ``N`` and keeps the interface out of the
   mroute. ``show ip mroute GROUP`` shows whether an entry exists. An input of
   ``<iif?>`` means the path toward the RP or the source is unresolved, so the
   kernel mroute is not installed.

#. When ``MRT`` is ``Y``, confirm that interface under Output in
   ``show ip mroute GROUP``. ``show ip mroute GROUP detail`` adds
   ``Origin``, which is why that output is a receiver. ``M`` is a membership
   report, ``J`` is ``ip igmp join-group``, ``S`` is
   ``ip igmp static-group``, and ``P`` is a PIM join. The same ``M``,
   ``J``, and ``S`` letters are the ``Flags`` column on
   ``show ip igmp groups``. ``*`` means the output was inherited from
   ``(*,G)``. ``R`` is the register tunnel (``pimreg``).
   ``D`` is dense mode
   and ``V`` is VxLAN. One interface can show more than one letter, for
   example ``*S`` or ``JM``. A ``(*,G)`` row is the RP tree and does not name
   a sender. A sender appears as ``(S,G)`` once traffic arrives, or
   immediately for an SSM join. The input should be a real interface. Flag
   ``C`` means a local receiver. Flag ``T`` means the SPT bit is set.

#. Confirm packets with ``show ip mroute count``. ``clear ip mroute count``
   zeroes the displayed packet, byte, and wrong-interface counters. After
   traffic, run ``show ip mroute count`` again and read the ``(S,G)`` row once
   that entry exists. The live counters move there from ``(*,G)``. A rising
   ``Packets`` count and a small ``LastUsed`` mean the kernel has forwarded
   packets on that mroute. ``LastUsed`` is seconds since the last forwarded
   packet. A rising ``WrongIf`` count means packets arrived on an interface
   other than Input and were not forwarded by that entry.

.. _igmp-report-query:

IGMP reporters and queries
--------------------------

``LastReporter``, ``Query``, and ``Last Sent`` answer who last asked for a
group, whether this router still owes that group a specific query, and
whether the querier has transmitted one. They are not a packet log.
``debug igmp packets`` prints the messages themselves. A host report is not
answered with another report. The router records the membership and, when it
is the querier, sends queries.

``show ip igmp groups`` prints ``LastReporter`` for each learned group. That
is the source address of the last membership report: an unsolicited join, or
a report sent in answer to a query. ``detail`` also prints ``LastReport``,
the age of that report. JSON keys are ``lastReporter`` and ``lastReport``.
For a learned group, both are omitted until a report has been accepted.
A leave, an empty IGMPv3 change-to-include, or a block does not replace
``LastReporter``.
A change-to-include that lists sources is recorded like any other join.
``ip igmp static-group`` is in this table even though it does not come
from a host. With no report, ``LastReporter`` is ``0.0.0.0`` and the timer
is ``stopped``. ``ip igmp join-group`` is here too. After the local socket
reports, ``LastReporter`` is this router's address on that interface.

``Query`` is how many specific queries are still waiting to be sent. Without
``detail``, ``show ip igmp groups`` counts the group-specific query started
after a leave. ``detail`` and ``show ip igmp sources`` count the
group-and-source-specific query for that source. The JSON key on both the
group and the source is ``queryRetransmit``. ``0`` means nothing is waiting.
``show ip igmp groups retransmissions`` and ``show ip igmp sources
retransmissions`` show the same counters with the retransmit timer.

``show ip igmp interface IFNAME`` prints ``Last Sent`` in the querier block.
That is the age of the last general or group query this router transmitted on
the interface, or ``never``. The JSON key ``lastQuerySent`` is omitted until
a query has been sent. ``show ip igmp statistics`` counts those sends
(``general queries sent`` and ``group queries sent``) without naming the
group. After a leave, ``Query`` greater than ``0`` is the confirmation query
still in flight. ``LastReporter`` remains the host that last reported
membership.


PIM Debug Commands
==================

The debugging subsystem for PIM behaves in accordance with how FRR handles
debugging. You can specify debugging at the enable CLI mode as well as the
configure CLI mode. If you specify debug commands in the configuration cli
mode, the debug commands can be persistent across restarts of the FRR pimd if
the config was written out.

.. clicmd:: debug igmp

   This turns on debugging for IGMP protocol activity.

.. clicmd:: debug mtrace

   This turns on debugging for mtrace protocol activity.

.. clicmd:: debug mroute

   This turns on debugging for PIM interaction with kernel MFC cache.

.. clicmd:: debug mroute detail

   This turns on detailed debugging for PIM interaction with kernel MFC cache.

.. clicmd:: debug pim events

   This turns on debugging for PIM system events. Especially timers.

.. clicmd:: debug pim nht

   This turns on debugging for PIM nexthop tracking. It will display
   information about RPF lookups and information about when a nexthop changes.

.. clicmd:: debug pim nht detail

   This turns on debugging for PIM nexthop in detail. This is not enabled
   by default.

.. clicmd:: debug pim graft

   This turns on debugging for PIM graft message processing. Graft messages are similar to PIM joins
   but are specifically used for PIM dense mode. This is not enabled by default.

.. clicmd:: debug pim state-refresh

   This turns on debugging for PIM state-refresh message processing. State-refresh messages are used
   in PIM dense mode. This is not enabled by default.

.. clicmd:: debug pim packet-dump

   This turns on an extraordinary amount of data. Each pim packet sent and
   received is dumped for debugging purposes. This should be considered a
   developer only command.

.. clicmd:: debug pim packets

   This turns on information about packet generation for sending and about
   packet handling from a received packet.

.. clicmd:: debug pim trace

   This traces PIM code and how it is running.

.. clicmd:: debug pim bsm

   This turns on debugging for BSR message processing.

.. clicmd:: debug pim zebra

   This gathers data about events from zebra that come up through the ZAPI.

.. clicmd:: debug pim autorp

   This turns on debugging for PIM AutoRP protocol events.

PIM Clear Commands
==================
Clear commands reset various variables.

.. clicmd:: clear ip interfaces

   Reset interfaces.

.. clicmd:: clear ip igmp interfaces

   Reset IGMP interfaces.

.. clicmd:: clear ip mroute

   Reset multicast routes.

.. clicmd:: clear ip mroute [vrf NAME] count

   When this command is issued, reset the counts of data shown for
   packet count, byte count and wrong interface to 0 and start count
   up from this spot.

.. clicmd:: clear ip pim interfaces

   Reset PIM interfaces.

.. clicmd:: clear ip pim oil

   Rescan PIM OIL (output interface list).

.. clicmd:: clear ip pim [vrf NAME] bsr-data

   This command will clear the BSM scope data struct. This command also
   removes the next hop tracking for the bsr and resets the upstreams
   for the dynamically learnt RPs.

.. clicmd:: clear ip msdp peer A.B.C.D

   Reset MSDP peer connection.

   Use this command to set/unset MD5 authentication.

.. clicmd:: clear ip msdp [vrf all|vrf VRF_NAME] peer [A.B.C.D] counters

   Reset the MSDP peer(s) statistic counters.


PIM EVPN configuration
======================
To use PIM in the underlay for overlay BUM forwarding associate a multicast
group with the L2 VNI. The actual configuration is based on your distribution.
Here is an ifupdown2 example::

   auto vx-10100
   iface vx-10100
       vxlan-id 10100
       bridge-access 100
       vxlan-local-tunnelip 27.0.0.11
       vxlan-mcastgrp 239.1.1.100

.. note::

   PIM will see the ``vxlan-mcastgrp`` configuration and auto configure state
   to properly forward BUM traffic.

PIM also needs to be configured in the underlay to allow the BUM MDT to be
setup. This is existing PIM configuration:

- Enable PIM on the underlay L3 interface via the "ip pim" command.
- Configure RPs for the BUM multicast group range.
- Ensure the PIM is enabled on the lo of the VTEPs and the RP.


Sample configuration
====================

.. code-block:: frr

   debug igmp
   debug pim
   debug pim zebra

   ! You may want to enable ssmpingd for troubleshooting
   ! See http://www.venaas.no/multicast/ssmping/
   !
   router pim
    ssmpingd 1.1.1.1
    ssmpingd 2.2.2.2

   ! HINTS:
   !  - Enable "ip pim ssm" on the interface directly attached to the
   !    multicast source host (if this is the first-hop router)
   !  - Enable "ip pim ssm" on PIM-routers-facing interfaces
   !  - Enable "ip igmp" on IGMPv3-hosts-facing interfaces
   !  - In order to inject IGMPv3 local membership information in the
   !    PIM protocol state, enable both "ip pim ssm" and "ip igmp" on
   !    the same interface; otherwise PIM won't advertise
   !    IGMPv3-learned membership to other PIM routers

   interface eth0
    ip pim ssm
    ip igmp
