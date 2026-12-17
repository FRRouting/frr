.. _pimv6:

*****
PIMv6
*****

PIMv6 -- Protocol Independent Multicast for IPv6

*pim6d* supports pim-sm as well as MLD v1 and v2. PIMv6 is
VRF-aware and can work within the context of VRFs in order to
do S,G mrouting.

.. _starting-and-stopping-pim6d:

Starting and Stopping pim6d
===========================

.. include:: config-include.rst

If starting daemons by hand then please note, *pim6d* requires zebra for proper
operation. Additionally *pim6d* depends on routing properly setup and working in
the network that it is working on.

::

   # zebra -d
   # pim6d -d


Please note that *zebra* must be invoked before *pim6d*.

To stop *pim6d* please use::

   kill `cat /var/run/frr/pim6d.pid`

Certain signals have special meanings to *pim6d*.

+---------+---------------------------------------------------------------------+
| Signal  | Meaning                                                             |
+=========+=====================================================================+
| SIGUSR1 | Rotate the *pim6d* logfile                                          |
+---------+---------------------------------------------------------------------+
| SIGINT  | *pim6d* sweeps all installed PIM mroutes then terminates gracefully.|
| SIGTERM |                                                                     |
+---------+---------------------------------------------------------------------+

*pim6d* invocation options. Common options that can be specified
(:ref:`common-invocation-options`).

PIMv6 Router
------------

.. clicmd:: router pim6 [vrf NAME]

   Configure the global PIMv6 protocol. To configure the PIMv6 instance for
   a VRF, specify the VRF name. In contrast to other protocols, this does
   not enable PIMv6 operation but merely serves as a container for
   per-instance configuration parameters. Likewise, the ``no`` form does not
   disable PIMv6.

.. clicmd:: rp X:X::X:X Y:Y::Y:Y/M

   In order to use PIMv6, it is necessary to configure an RP for join
   messages to be sent to. This command statically configures an RP. All
   routers in the PIMv6 network must agree on these values. The first IPv6
   address is the RP's address and the second value is the matching prefix
   of group ranges covered. A group range can only have one static RP:
   configuring another RP for the group range of a configured RP is
   rejected. This command is VRF-aware.

.. clicmd:: rp X:X::X:X prefix-list WORD

   This CLI helps in configuring RP address for a range of groups specified
   by the prefix-list.

.. clicmd:: rp keep-alive-timer (1-65535)
   :daemon: pimv6

   Modify the timeout value for an S,G flow from 1-65535 seconds at RP.
   The normal keepalive period for the KAT(S,G) defaults to 210 seconds.
   However, at the RP, the keepalive period must be at least the
   Register_Suppression_Time, or the RP may time out the (S,G) state
   before the next Null-Register arrives. Thus, the KAT(S,G) is set to
   max(Keepalive_Period, RP_Keepalive_Period) when a Register-Stop is sent.
   If choosing a value below 31 seconds be aware that some hardware platforms
   cannot see data flowing in better than 30 second chunks. This command is
   VRF-aware.

.. clicmd:: bsr candidate-bsr [priority (0-255)] [source [address X:X::X:X] | [interface INTERFACE] | [loopback] | [any]]

   Configure the router to advertise itself as a candidate PIM-SM BSR. The candidate
   with the highest priority becomes the BSR for the domain (high wins). When priority is the
   same for more than one candidate BSR, the candidate with the highest IP address
   becomes the BSR of the domain. The address can be configured explicitly
   via ``address``, or be selecting an interface name using ``interface``.
   If ``any`` is configured the highest address from any interface will be selected.
   By default, the highest loopback address is selected, which can also be
   configured via ``loopback``

.. clicmd:: bsr candidate-rp [interval (1-4294967295) ] [priority (0-255)] [source [address X:X::X:X] | [interface INTERFACE] | [loopback] | [any]]

   Configure the router to advertise itself as a candidate PIM-SM RP. ``interval``
   can be used to configure the interval in seconds to send these advertisements.
   The candidate with the lowest priority becomes the RP for the domain (low wins).
   When priority is the same for more than one candidate RP, the candidate with
   the highest IP address becomes the BSR of the domain. The address can be
   configured explicitly via ``address``, or be selecting an interface name
   using ``interface``. If ``any`` is configured the highest address from any
   interface will be selected.By default, the highest loopback address is
   selected, which can also be configured via ``loopback``.

.. clicmd:: embedded-rp

   Learn the RP via embedded RP address in multicast group.

   .. note::

      The embedded RP address range is: FF70::/12 (with exception of FFF0::/12).

      Example: FF75:0130:2001:DB8:FFFF::100

      - First byte is always 0xFF
      - Second byte high nibble is always 7 (signifies RPT bits set)
      - Second byte low nibble is address scope
      - Third byte high nibble is zero (reserved)
      - Third byte low nibble is the RP interface ID (RIID)
      - Fourth byte is the RP prefix length (must be between 1 and 64)
      - Fifth byte + RP prefix length is the RP address prefix
      - Last four bytes are the group ID.

      The RP in the above multicast address sample is:
      2001:DB8:FFFF::1

.. clicmd:: embedded-rp group-list PREFIX_LIST_NAME

   Restrict the embedded RP prefix range using only the permitted groups
   provided by the prefix-list.

   This is useful to restrict what RP addresses can be used.

.. clicmd:: embedded-rp limit (1-4294967295)

   Restrict the maximum amount of embedded RPs to learn at same time.

.. clicmd:: spt-switchover infinity-and-beyond [prefix-list PLIST]
   :daemon: pimv6

   On the last hop router if it is desired to not switch over to the SPT tree
   configure this command. Optional parameter prefix-list can be use to control
   which groups to switch or not switch. If a group is PERMIT as per the
   PLIST, then the SPT switchover does not happen for it and if it is DENY,
   then the SPT switchover happens.
   This command is VRF-aware.

.. clicmd:: join-prune-interval (1-65535)
   :daemon: pimv6

   Modify the join/prune interval that PIM uses to the new value. Time is
   specified in seconds. The default time is 60 seconds. If you enter a
   value smaller than 60 seconds be aware that this can and will affect
   convergence at scale. This command is not VRF-aware, using it in VRF
   context will actually assign to the default VRF instead.

.. clicmd:: ipv6 pim assert-interval (1000-86400000)

   Modify the PIM assert interval in milliseconds on this interface
   (defaults to 18000).

.. clicmd:: ipv6 pim assert-override-interval (1000-86400000)

   Modify the PIM assert override interval in milliseconds on this
   interface (defaults to 3000).

.. clicmd:: ipv6 pim override-interval (0-65535)

   Modify the PIM LAN prune delay override interval in milliseconds on this
   interface (defaults to 2500).

.. clicmd:: keep-alive-timer (1-65535)
   :daemon: pimv6

   Modify the timeout value for an S,G flow from 1-65535 seconds. If choosing
   a value below 31 seconds be aware that some hardware platforms cannot see data
   flowing in better than 30 second chunks. This command is VRF-aware.

.. clicmd:: packets (1-255)
   :daemon: pimv6

   When processing packets from a neighbor process the number of packets
   incoming at one time before moving on to the next task. The default value is
   3 packets.  This command is only useful at scale when you can possibly have
   a large number of pim control packets flowing. This command is not
   VRF-aware, using it in VRF context will actually assign to the default
   VRF instead.

.. clicmd:: register-suppress-time (1-65535)
   :daemon: pimv6

   Modify the time that a FHR will suppress sending register messages to the
   RP. This command is not VRF-aware, using it in VRF context will actually
   assign to the default VRF instead.

.. clicmd:: ssm prefix-list WORD
   :daemon: pimv6

   Specify a range of group addresses via a prefix-list that forces pim to
   never do SM over. This command is VRF-aware.

.. clicmd:: join-filter route-map RMAP_NAME
   :daemon: pimv6

   Specify a route-map name to use for filtering incoming PIM joins.

   The following route-map match statements can be used:

   * match ipv6 multicast-group X:X::X:X

   * match ipv6 multicast-group prefix-list IPV6-PREFIX-LIST

   * match ipv6 multicast-source X:X::X:X

   * match ipv6 multicast-source prefix-list IPV6-PREFIX-LIST

   * match multicast-interface INTERFACE-NAME

.. clicmd:: ssmpingd [X:X::X:X]

   Enable IPv6 ssmpingd configuration. A network level management tool
   to check whether one can receive multicast packets via SSM from host.
   The host target given to ssmping must run the ssmpingd daemon which listens
   for IPv4 and IPv6 unicast requests. When it receives one, it responds to a
   well known SSM multicast group which ssmping just have joined.

.. clicmd:: shutdown
   :daemon: pimv6

   Disable the PIM instance while retaining all configuration and remove
   all state.


.. _pimv6-southbound:

Southbound (vendor data plane) module
=====================================

The *pim6d* southbound module (``pim6d_southbound``) is the PIMv6 counterpart
of the *pimd* southbound module: it replaces the Linux kernel IPv6 multicast
data plane used by *pim6d* with an external (vendor) data plane. Multicast
routes are installed through *zebra* FPM and data plane events arrive on a
stream connection. See :ref:`PIM southbound module <pim-southbound>` for the
complete description, the address types, the data plane requirements, the
event format and the *zebra* FPM requirements, which are the same for both
modules (the connection is not authenticated either).

It is loaded with ``-M southbound:<type>:<address>[:<port>]`` like the IPv4
module (each daemon loads its own).

Differences from the IPv4 module:

- It is built by default (unless FRR is configured with
  :option:`configure --disable-pim6-southbound`).
- The default TCP port is ``2651``.
- MLD packets (queries, reports and dones) and link-local multicast PIM
  packets are exchanged with the data plane through raw sockets using IPv6
  next header ``240`` (MLD) and ``252`` (PIM). The real interface index is
  carried in the IPv6 flow label (*pim6d* turns the automatic flow labels off
  on its sockets, so ``net.ipv6.auto_flowlabels`` must not be ``3``, which
  forces them), while the packet output interface may be a data plane
  virtual interface. The data plane delivers these packets to the
  loopback address ``::1``, so the original destination is rebuilt from the
  packet: the MLD group for queries and MLDv1 reports (``ff02::1`` for
  general queries), ``ff02::2`` for MLDv1 dones, ``ff02::16`` for MLDv2
  reports, and ``ff02::d`` for PIM.
- MLD packets delivered to *pim6d* must start with a block shaped like an
  IPv6 hop-by-hop options header (8 bytes or more, the length taken from its
  second byte as in a real hop-by-hop header) followed by the ICMPv6 message.
  If the original packet carried the MLD Router Alert, the block must have
  next header ``58`` (ICMPv6) and contain the Router Alert option; otherwise
  it should be all zeros (only its length byte is used). Packets sent by *pim6d* use a real hop-by-hop options
  header instead.
- *pim6d* does not verify the ICMPv6 checksum of MLD packets or the PIM
  checksum of link-local multicast PIM packets it receives through the
  encapsulation: the data plane must validate both before delivering the
  packets. The original hop limit is not carried either, so the data plane
  must also drop MLD packets whose hop limit is not ``1`` (RFC 3810), like
  the kernel path does.
- *pim6d* loops its own multicast MLD packets (queries, and the reports and
  dones of its static groups) back to itself, as the kernel does: the data
  plane must not deliver the packets *pim6d* sends back to it.
- Like with IGMP, loopback interfaces keep their MLD with the operating
  system, and static groups (:clicmd:`ipv6 mld join X:X::X:X [Y:Y::Y:Y]`) are
  only announced on interfaces with MLD enabled.
- Unicast PIMv6 packets are sent through the same encapsulation. The ones to
  a neighbor (an address on the link) are sent with their interface; the
  other ones (registers, register-stops and Candidate-RP advertisements) are
  sent without an interface in the default VRF (flow label zero), so the data
  plane must route them (in other VRFs they carry the VRF device index). In
  every VRF, the ones to the router itself (e.g. when it is also the elected
  BSR) are sent through the operating system instead (it delivers them to the
  router itself), and so are the Candidate-RP withdrawals, which have no
  source address: the operating system picks one.
  Unicast
  PIMv6 packets are received from the operating system as plain IPv6 PIM
  packets (their checksum is verified by *pim6d*): the data plane must
  deliver them to the host IPv6 stack, on the interface they arrived on.

Example connecting to a data plane on ``::1`` port ``2651`` (quote the
brackets, shells treat them as patterns)::

   pim6d -M 'southbound:ipv6c:[::1]'

The following debug commands show the southbound activity:

- :clicmd:`debug mld packets`: MLD packets exchanged with the data plane.
- :clicmd:`debug mld trace [detail]`: static groups not announced (no MLD on
  the interface).
- :clicmd:`debug pimv6 packets`: PIMv6 packets exchanged with the data plane.
- :clicmd:`debug mroute6`: events received from the data plane (including the
  ones ignored for their addresses or interface) and the routes sent to
  *zebra*.
- :clicmd:`debug mroute6 detail`: data plane connection details and malformed
  messages.
- :clicmd:`debug zebra dplane [detailed]` (in *zebra*): the ``detailed``
  form logs the multicast routes queued to the data plane.
- :clicmd:`debug zebra fpm` (in *zebra*): the FPM connection state.


.. _pimv6-interface-configuration:

PIMv6 Interface Configuration
=============================

PIMv6 interface commands allow you to configure an interface as either a
Receiver or an interface that you would like to form PIMv6 neighborships on.
If the interface is in a VRF, enter the interface command with the ``vrf``
keyword at the end.

.. clicmd:: ipv6 pim active-active

   Turn on PIM active-active configuration for a VxLAN interface.  This
   command will not do anything if you do not have the underlying ability
   of a MLAG implementation.

.. clicmd:: ipv6 pim drpriority (0-4294967295)

   Set the DR Priority for the interface. This command is useful to allow the
   user to influence what node becomes the DR for a LAN segment.

.. clicmd:: ipv6 pim hello (1-65535) (1-65535)

   Set the PIM hello and hold interval for an interface.

.. clicmd:: ipv6 pim

   Tell PIM that we would like to use this interface to form PIM
   neighborships over. Please note that this command does not enable the
   reception of MLD reports on the interface. Refer to the ``ipv6 mld``
   command for MLD management.

.. clicmd:: ipv6 pim allowed-neighbors prefix-list PREFIX_LIST

   Only establish sessions with PIM neighbors allowed by the prefix-list.

.. clicmd:: ipv6 pim use-source X:X::X:X

   If you have multiple addresses configured on a particular interface
   and would like PIM to use a specific source address associated with
   that interface.

.. clicmd:: ipv6 pim passive

   Disable sending and receiving PIM control packets on the interface.

.. clicmd:: ipv6 pim bsm

   Tell pim that we would like to use this interface to process bootstrap
   messages. This is enabled by default. The 'no' form of this command is
   used to restrict BSM messages on this interface.

.. clicmd:: ipv6 pim unicast-bsm

   Tell pim that we would like to allow interface to process unicast
   bootstrap messages. This is enabled by default. The 'no' form of this
   command is used to restrict processing of unicast BSM messages on this
   interface.

.. clicmd:: ipv6 mld

   Tell pim to receive MLD reports and Query on this interface. The default
   version is v2. This command is useful on a LHR.

.. clicmd:: ipv6 mld require-router-alert

   Only accept MLD reports with the router-alert IPv6 hop option. MLDv1 reports
   without this option are always dropped and not controlled by this command.

.. clicmd:: ipv6 mld join X:X::X:X [Y:Y::Y:Y]

   Join multicast group or source-group on an interface.

.. clicmd:: ipv6 mld proxy

   Tell pim to send proxy MLD reports for joins occurring on all other
   interfaces on this interface.

.. clicmd:: ipv6 mld immediate-leave

   Immediately leaves a MLD group when receiving a MLDv1 Done packet.

.. clicmd:: ipv6 mld query-interval (1-65535)

   Set the MLD query interval that PIM will use.

.. clicmd:: ipv6 mld query-max-response-time (1-65535)

   Set the MLD query response timeout value. If an report is not returned in
   the specified time we will assume the S,G or \*,G has timed out.

.. clicmd:: ipv6 mld version (1-2)

   Set the MLD version used on this interface. The default value is 2.

.. clicmd:: ipv6 mld max-groups (0-4294967295)

   Set the maximum number of MLD groups that the can be joined on an interface.

.. clicmd:: ipv6 mld max-sources (0-4294967295)

   Set the maximum number of MLD sources to learn per group.

.. clicmd:: ipv6 multicast boundary oil WORD

   Set a PIMv6 multicast boundary, based upon the WORD prefix-list. If a PIMv6
   join or MLD report is received on this interface and the Group is denied by
   the prefix-list, PIMv6 will ignore the join or report.

.. clicmd:: ipv6 mld robustness (1-255)

   Set the MLD robustness value. The default value is 2. 'no' form of
   this command is used to configure back to the default value.

.. clicmd:: ipv6 mld last-member-query-count (1-255)

   Set the MLD last member query count. The default value is the currently
   configured robustness value. 'no' form of this command is used to
   configure back to the default value.

.. clicmd:: ipv6 mld last-member-query-interval (1-65535)

   Set the MLD last member query interval in deciseconds. The default value is
   10 deciseconds. 'no' form of this command is used to to configure back to the
   default value.

.. clicmd:: ipv6 mld access-list ACCESSLIST6_NAME

   Apply the indicated access list to filter incoming MLD joins.

.. clicmd:: ipv6 mld route-map ROUTE-MAP

   Apply the indicated route map to filter incoming MLD joins.

   The following match statements can be used:

   * match ipv6 multicast-group X:X::X:X

   * match ipv6 multicast-group prefix-list IPV6-PREFIX-LIST

   * match ipv6 multicast-source X:X::X:X

   * match ipv6 multicast-source prefix-list IPV6-PREFIX-LIST

   * match multicast-interface INTERFACE-NAME

.. clicmd:: ipv6 mroute INTERFACE X:X::X:X [Y:Y::Y:Y]

   Set a static multicast route for a traffic coming on the current interface to
   be forwarded on the given interface if the traffic matches the group address
   and optionally the source address.

.. _show-pimv6-information:

Show PIMv6 Information
======================

All PIMv6 show commands are VRF-aware and typically allow you to add a
``vrf`` option if information is desired about a specific VRF. If no
VRF is specified then the default VRF is assumed. Finally the special keyword
'all' allows you to look at all VRFs for the command. Naming a VRF 'all' will
cause great confusion.

PIM protocol state
------------------

.. clicmd:: show ipv6 pim [vrf NAME] group-type [json]

   Display SSM group ranges.

.. clicmd:: show ipv6 pim interface

   Display information about interfaces PIM is using.

.. clicmd:: show ipv6 pim [vrf NAME] join [X:X::X:X [X:X::X:X]] [json]
.. clicmd:: show ipv6 pim vrf all join [json]

   Display information about PIM joins received.  If one address is specified
   then we assume it is the Group we are interested in displaying data on.
   If the second address is specified then it is Source Group.

.. clicmd:: show ipv6 pim [vrf NAME] local-membership [json]

   Display information about PIM interface local-membership.

.. clicmd:: show ipv6 pim [vrf NAME] neighbor [detail|WORD] [json]
.. clicmd:: show ipv6 pim vrf all neighbor [detail|WORD] [json]

   Display information about PIM neighbors.

.. clicmd:: show ipv6 pim [vrf NAME] nexthop

   Display information about pim nexthops that are being used.

.. clicmd:: show ipv6 pim [vrf NAME] nexthop-lookup X:X::X:X X:X::X:X

   Display information about an S,G pair and how the RPF would be chosen. This
   is especially useful if there are ECMP's available from the RPF lookup.

.. clicmd:: show ipv6 pim [vrf NAME] rp-info [json]
.. clicmd:: show ipv6 pim vrf all rp-info [json]

   Display information about RP's that are configured on this router.

.. clicmd:: show ipv6 pim [vrf NAME] rpf [json]
.. clicmd:: show ipv6 pim vrf all rpf [json]

   Display information about currently being used S,G's and their RPF lookup
   information. Additionally display some statistics about what has been
   happening on the router.

.. clicmd:: show ipv6 pim [vrf NAME] secondary

   Display information about an interface and all the secondary addresses
   associated with it.

.. clicmd:: show ipv6 pim [vrf NAME] state [X:X::X:X [X:X::X:X]] [json]
.. clicmd:: show ipv6 pim vrf all state [X:X::X:X [X:X::X:X]] [json]

   Display information about known S,G's and incoming interface as well as the
   OIL and how they were chosen.

.. clicmd:: show ipv6 pim [vrf NAME] upstream [X:X::X:X [Y:Y::Y:Y]] [json]
.. clicmd:: show ipv6 pim vrf all upstream [json]

   Display upstream information about an S,G mroute.  Allow the user to
   specify sub Source and Groups that we are interested in.

.. clicmd:: show ipv6 pim [vrf NAME] upstream-join-desired [json]

   Display upstream information for S,G's and if we desire to
   join the multicast tree

.. clicmd:: show ipv6 pim [vrf NAME] upstream-rpf [json]

   Display upstream information for S,G's and the RPF data associated with them.

.. clicmd:: show ipv6 pim [vrf NAME] interface traffic [WORD] [json]

   Display information about the number of PIM protocol packets sent/received
   on an interface.

MLD state
---------

.. clicmd:: show ipv6 mld [vrf NAME] interface [IFNAME] [detail|json]

   Display per-interface MLD state, elected querier and related timers.  Use
   the ``detail`` or ``json`` options for further information (the JSON output
   always contains all details.)

.. clicmd:: show ipv6 mld [vrf NAME] statistics [interface IFNAME] [json]

   Display packet and error counters for MLD interfaces.  All counters are
   packet counters (not bytes) and wrap at 64 bit.  In some rare cases,
   malformed received MLD reports may be partially processed and counted on
   multiple counters.

.. clicmd:: show ipv6 mld [vrf NAME] joins [{interface IFNAME|groups X:X::X:X/M|sources X:X::X:X/M|detail}] [json]

   Display joined groups tracked by MLD.  ``interface``, ``groups`` and
   ``sources`` options may be used to limit output to a subset (note ``sources``
   refers to the multicast traffic sender, not the host that joined to receive
   the traffic.)

   The ``detail`` option also reports which hosts have joined (subscribed) to
   particular ``S,G``.  This information is only available for MLDv2 hosts with
   a MLDv2 querier.  MLDv1 joins are recorded as "untracked" and shown in the
   ``NonTrkSeen`` output column.

.. clicmd:: show ipv6 mld [vrf NAME] groups [json]

   Display MLD group information.

.. clicmd:: show ipv6 mld [vrf NAME] proxy [json]

   Display MLD proxy join information.

General multicast routing state
-------------------------------

.. clicmd:: show ipv6 multicast

   Display various information about the interfaces used in this PIM instance.

.. clicmd:: show ipv6 multicast count [vrf NAME] [json]

   Display multicast data packets count per interface for a VRF.

.. clicmd:: show ipv6 multicast count vrf all [json]

   Display multicast data packets count per interface for all VRF.

.. clicmd:: show ipv6 mroute [vrf NAME] [X:X::X:X [X:X::X:X]] [fill] [detail] [json]

   Display information about installed into the kernel S,G mroutes.  If
   one address is specified we assume it is the Group we are interested
   in displaying data on.  If the second address is specified then it is
   Source Group.  The keyword ``fill`` says to fill in all assumed data
   for test/data gathering purposes. ``detail`` adds an ``Origin`` column
   on each output. See :ref:`igmp-fwd-mroute`.

.. clicmd:: show ipv6 mroute [vrf NAME] count [json]

   Display information about installed into the kernel S,G mroutes and in
   addition display data about packet flow for the mroutes for a specific
   VRF.

.. clicmd:: show ipv6 mroute vrf all count [json]

   Display information about installed into the kernel S,G mroutes and in
   addition display data about packet flow for the mroutes for all VRFs.

.. clicmd:: show ipv6 mroute [vrf NAME] summary [json]

   Display total number of S,G mroutes and number of S,G mroutes installed
   into the kernel for a specific VRF.

.. clicmd:: show ipv6 mroute vrf all summary [json]

   Display total number of S,G mroutes and number of S,G mroutes
   installed into the kernel for all VRFs.

.. clicmd:: show ipv6 pim bsr [vrf NAME] [json]

   Display current BSR, its uptime and last received BSM age.

.. clicmd:: show ipv6 pim bsr candidate-bsr [vrf NAME] [json]

   Display information about the candidate BSR state on this router.

.. clicmd:: show ipv6 pim bsr candidate-rp [vrf NAME] [json]

   Display information about the candidate RP state on this router.

.. clicmd:: show ipv6 pim bsr candidate-rp-database [vrf NAME] [json]

   Display the current list of candidate RPs received by this router.

.. clicmd:: show ipv6 pim bsr groups [vrf NAME] [json]

   Display the current list of multicast group mapping received by
   this router from candidate RPs.

.. clicmd:: show ipv6 pim bsr rp-info [vrf NAME] [json]

   Display group-to-rp mappings received from E-BSR.

.. clicmd:: show ipv6 pim bsm-database [vrf NAME] [json]

   Display all fragments of stored bootstrap message in user readable format.

PIMv6 Clear Commands
====================

Clear commands reset various variables.

.. clicmd:: clear ipv6 mld [vrf NAME] interfaces

   Reset learned multicast groups / sources.

.. clicmd:: clear ipv6 mroute

   Reset multicast routes.

.. clicmd:: clear ipv6 mroute [vrf NAME] count

   When this command is issued, reset the counts of data shown for
   packet count, byte count and wrong interface to 0 and start count
   up from this spot.

.. clicmd:: clear ipv6 pim interfaces

   Reset PIMv6 interfaces.

.. clicmd:: clear ipv6 pim [vrf NAME] interface traffic

   When this command is issued, resets the information about the
   number of PIM protocol packets sent/received on an interface.

.. clicmd:: clear ipv6 pim oil

   Rescan PIMv6 OIL (output interface list).

.. clicmd:: clear ipv6 pim [vrf NAME] bsr-data

   This command will clear the BSM scope data struct. This command also
   removes the next hop tracking for the bsr and resets the upstreams
   for the dynamically learnt RPs.

PIMv6 Debug Commands
====================

The debugging subsystem for PIMv6 behaves in accordance with how FRR handles
debugging. You can specify debugging at the enable CLI mode as well as the
configure CLI mode. If you specify debug commands in the configuration cli
mode, the debug commands can be persistent across restarts of the FRR pim6d if
the config was written out.

.. clicmd:: debug mld

   This turns on debugging for MLD protocol activity.

.. clicmd:: debug pimv6 events

   This turns on debugging for PIMv6 system events. Especially timers.

.. clicmd:: debug pimv6 nht

   This turns on debugging for PIMv6 nexthop tracking. It will display
   information about RPF lookups and information about when a nexthop changes.

.. clicmd:: debug pimv6 nht detail

   This turns on debugging for PIMv6 nexthop in detail. This is not enabled
   by default.

.. clicmd:: debug pimv6 packet-dump

   This turns on an extraordinary amount of data. Each pim packet sent and
   received is dumped for debugging purposes. This should be considered a
   developer only command.

.. clicmd:: debug pimv6 packets

   This turns on information about packet generation for sending and about
   packet handling from a received packet.

.. clicmd:: debug pimv6 trace

   This traces pim code and how it is running.

.. clicmd:: debug pimv6 zebra

   This gathers data about events from zebra that come up through the ZAPI.

.. clicmd:: debug mroute6

   This turns on debugging for PIMv6 interaction with kernel MFC cache.

.. clicmd:: debug mroute6 detail

   This turns on detailed debugging for PIMv6 interaction with kernel MFC cache.

.. clicmd:: debug mld events

   This turns on debugging for MLD system events.

.. clicmd:: debug mld packets

   This turns on information about MLD protocol packets handling.

.. clicmd:: debug mld trace [detail]

   This traces mld code and how it is running.

.. clicmd:: debug pimv6 bsm

   This turns on debugging for BSR message processing.
