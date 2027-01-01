.. _bfd:

***
BFD
***

:abbr:`BFD (Bidirectional Forwarding Detection)` is:

  a protocol intended to detect faults in the bidirectional path between two
  forwarding engines, including interfaces, data link(s), and to the extent
  possible the forwarding engines themselves, with potentially very low
  latency.

  -- :rfc:`5880`

It is described and extended by the following RFCs:

* :rfc:`5880`
* :rfc:`5881`
* :rfc:`5882`
* :rfc:`5883`

Currently, there are two implementations of the BFD commands in FRR:

* :abbr:`PTM (Prescriptive Topology Manager)`: an external daemon which
  implements BFD;
* ``bfdd``: a BFD implementation that is able to talk with remote peers;

This document will focus on the later implementation: *bfdd*.


.. _bfd-starting:

Starting BFD
============

.. include:: config-include.rst

*bfdd* default configuration file is :file:`bfdd.conf`. *bfdd* searches
the current directory first then |INSTALL_PREFIX_ETC|/bfdd.conf. All of
*bfdd*'s command must be configured in :file:`bfdd.conf`.

*bfdd* specific invocation options are described below. Common options
may also be specified (:ref:`common-invocation-options`).

.. program:: bfdd

.. option:: --dplaneaddr <type>:<address>[<:port>]

   Configure the distributed BFD data plane listening socket bind address.

   One would expect the data plane to run in the same machine as FRR, so
   the suggested configuration would be:

      --dplaneaddr unix:/var/run/frr/bfdd_dplane.sock

   Or using IPv4:

      --dplaneaddr ipv4:127.0.0.1

   Or using IPv6:

      --dplaneaddr ipv6:[::1]

   It is also possible to specify a port (for IPv4/IPv6 only):

     --dplaneaddr ipv6:[::1]:50701

   (if omitted the default port is ``50700``).

   It is also possible to operate in client mode (instead of listening for
   connections). To connect to a data plane server append the letter 'c' to
   the protocol, example:

     --dplaneaddr ipv4c:127.0.0.1

.. note::

   When using UNIX sockets don't forget to check the file permissions
   before attempting to use it.

.. warning::

   This is an internal, trusted interface.  Using UNIX sockets (with
   restrictive permissions) is strongly recommended.  When using IP sockets,
   you must ensure only the intended BFD data plane entity can connect.

.. warning::

   A session that authenticates is offloaded only to a data plane that
   declared ``BFDDP_CAP_SESSION_AUTH``, and only over a UNIX socket or a
   loopback address. Its keys would otherwise be written in the clear to a
   connection with no transport security and no peer authentication, where
   anyone on the path can read them and reuse them. Such a session falls
   back to the BFD daemon, which authenticates it as usual; ``bfdd`` logs
   the refusal.

.. option:: --vrfs <vrf-list>

   Configure which VRFs the BFD daemon will listen. By default BFD
   listens on all VRFs present in the system, including the default VRF.
   Default VRF must be specified as "default".

   For example:
      ``--vrfs public,vrf1,vrf2``

.. _bfd-commands:

BFDd Commands
=============

.. clicmd:: bfd

   Opens the BFD daemon configuration node.

.. clicmd:: peer <A.B.C.D|X:X::X:X> [{multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME|vrf NAME}]

   Creates and configures a new BFD peer to listen and talk to.

   `multihop` tells the BFD daemon that we should expect packets with
   TTL less than 254 (because it will take more than one hop) and to
   listen on the multihop port (4784). When using multi-hop mode
   `echo-mode` will not work (see :rfc:`5883` section 3).

   `local-address` provides a local address that we should bind our
   peer listener to and the address we should use to send the packets.
   This option is mandatory for IPv6.

   `interface` selects which interface we should use.

   `vrf` selects which domain we want to use.


.. clicmd:: profile WORD

   Creates a peer profile that can be configured in multiple peers.

   Deleting the profile will cause all peers using it to reset to the default
   values.


.. clicmd:: show bfd [vrf NAME] peers [json]

    Show all configured BFD peers information and current status.

.. clicmd:: show bfd [vrf NAME] peer <WORD|<A.B.C.D|X:X::X:X> [{multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME}]> [json]

    Show status for a specific BFD peer.

.. clicmd:: show bfd [vrf NAME] peers brief [json]

    Show all configured BFD peers information and current status in brief.

.. clicmd:: show bfd distributed

   Show the BFD data plane (distributed BFD) statistics.


.. _bfd-peer-config:

Peer / Profile Configuration
----------------------------

BFD peers and profiles share the same BFD session configuration commands.

.. clicmd:: detect-multiplier (1-255)

   Configures the detection multiplier to determine packet loss. The
   larger value of a comparison between the local system's `transmit-interval`
   and the remote system's `receive-interval` will be multiplied by this value
   to determine the connection loss detection timer on the remote system. The
   default value is 3.

   Example: when the local system has `detect-multiplier 3` with
   `transmit-interval 300`, and the remote system has `receive-interval 200`
   the remote system will detect failures only after 900 milliseconds without
   receiving packets.

.. clicmd:: receive-interval (10-4294967)

   Configures the minimum interval that this system is capable of
   receiving control packets. The default value is 300 milliseconds.

.. clicmd:: transmit-interval (10-4294967)

   The minimum transmission interval (less jitter) that this system
   wants to use to send BFD control packets. Defaults to 300ms.

.. clicmd:: echo receive-interval <disabled|(10-4294967)>

   Configures the minimum interval that this system is capable of
   receiving echo packets. Disabled means that this system doesn't want
   to receive echo packets. The default value is 50 milliseconds.

.. clicmd:: echo transmit-interval (10-4294967)

   The minimum transmission interval (less jitter) that this system
   wants to use to send BFD echo packets. Defaults to 50ms.

.. clicmd:: echo-mode

   Enables or disables the echo transmission mode. This mode is disabled
   by default. If you are not using distributed BFD then echo mode works
   only when the peer is also FRR.

   It is recommended that the transmission interval of control packets
   to be increased after enabling echo-mode to reduce bandwidth usage.
   For example: `transmit-interval 2000`.

   Echo mode is not supported on multi-hop setups (see :rfc:`5883`
   section 3).

.. clicmd:: demand-mode

   Enables or disables demand mode. This mode is disabled by default.

   In demand mode this system asks the peer to cease periodic control
   packet transmission, on the understanding that connectivity is
   verified by some other means. The path is then verified only when a
   Poll Sequence is initiated, which happens when the contents of a
   control packet would otherwise change.

   Because nothing initiates a Poll Sequence on its own, enabling
   demand mode on both ends of a connection without `echo-mode` can
   leave a failed path undetected: neither system transmits and
   neither runs a detection timer. Pair demand mode with `echo-mode`,
   or ensure some other mechanism verifies the path.

   Unlike echo mode, demand mode is supported on multi-hop setups.

.. clicmd:: shutdown

   Enables or disables the peer. When the peer is disabled an
   'administrative down' message is sent to the remote peer.


.. clicmd:: passive-mode

   Mark session as passive: a passive session will not attempt to start
   the connection and will wait for control packets from peer before it
   begins replying.

   This feature is useful when you have a router that acts as the
   central node of a star network and you want to avoid sending BFD
   control packets you don't need to.

   The default is active-mode (or ``no passive-mode``).

.. clicmd:: minimum-ttl (1-254)

   For multi hop sessions only: configure the minimum expected TTL for
   an incoming BFD control packet.

   This feature serves the purpose of thightening the packet validation
   requirements to avoid receiving BFD control packets from other
   sessions.

   The default value is 254 (which means we only expect one hop between
   this system and the peer).

.. clicmd:: log-session-changes

   Enables or disables logging of session state transitions into Up
   state or when the session transitions from Up state to Down state.

.. clicmd:: authentication key-chain NAME

   Configure peer or profile to use a key-chain. That key-chain refers
   to a list of available key tuple made up of a crypto algorithm and
   a key-string. Those values are used in BFD packets. The following
   ``cryptographic-algorithm`` values are supported:

   - ``cleartext``: Simple Password authentication.
   - ``sha-1``: Keyed SHA1 as RFC 5880 Section 6.7.4 describes. Use this
     to interoperate with other BFD implementations.
   - ``hmac-sha-1``: Keyed SHA1 computed as an HMAC-SHA1 over the packet.
     Earlier releases used this for keyed SHA1. It only interoperates
     with FRR using ``hmac-sha-1``, so both ends of a session have to be
     changed to ``sha-1`` together.

   A key is used only if its ``cryptographic-algorithm`` is one of those,
   and if its ``key-string`` is within the length RFC 5880 allows: 1 to 16
   bytes for clear text, up to 20 bytes for keyed SHA1. A key defaults to
   no algorithm, so configuring ``key-string`` on its own leaves nothing
   the session can use.

   A session whose key-chain holds no usable key stays down. It is not
   brought up unauthenticated, since that would leave the link
   unprotected while the configuration says otherwise. ``show bfd peer``
   distinguishes the two: authentication is reported as enabled once a
   key is in effect, and as configured when only the key-chain is.

   A peer may refer to a key-chain that is not configured yet. Until it
   is, the peer uses the key-chain of its profile if any, and is not
   authenticated otherwise.

.. clicmd:: authentication algorithm meticulous

   Configure peer or profile to use meticulous mode when the key-chain
   is configured with a ``sha-1`` or ``hmac-sha-1`` crypto algorithm.

BFD Peer Specific Commands
--------------------------

.. clicmd:: profile BFDPROF

   Configure peer to use the profile configurations.

   Notes:

   - Profile configurations can be overridden on a peer basis by specifying
     non-default parameters in peer configuration node.
   - Non existing profiles can be configured and they will only be applied
     once they start to exist.
   - If the profile gets updated the new configuration will be applied to all
     peers with the profile without interruptions.


.. _bfd-bgp-peer-config:

BGP BFD Configuration
---------------------

The following commands are available inside the BGP configuration node.

.. clicmd:: neighbor <A.B.C.D|X:X::X:X|WORD> bfd

   Listen for BFD events registered on the same target as this BGP
   neighbor. When BFD peer goes down it immediately asks BGP to shutdown
   the connection with its neighbor and, when it goes back up, notify
   BGP to try to connect to it.

.. clicmd:: neighbor <A.B.C.D|X:X::X:X|WORD> bfd strict [hold-time <seconds>]

   Strict mode is similar to the default mode, but it will not allow BGP to
   establish a connection with the peer until the BFD session is up. This
   mode is useful when you want to avoid having BGP sessions up when the
   underlying link is down. And if the BFD session goes down, the BGP session will
   be closed immediately. The same is if BFD is administratively down.

   When the BGP hold-time is turned off (zero/0), BGP will not send a notifications
   immediately when the BFD session goes down, but it will wait for the hold-time
   to expire before sending the notification. This is useful when you want to
   avoid BGP session flapping when the BFD session goes down, but you still want
   to have the BGP session down when the BFD session is down for a longer period
   of time.

.. clicmd:: neighbor <A.B.C.D|X:X::X:X|WORD> bfd check-control-plane-failure

   Allow to write CBIT independence in BFD outgoing packets. Also allow to
   read both C-BIT value of BFD and lookup BGP peer status. This command is
   useful when a BFD down event is caught, while the BGP peer requested that
   local BGP keeps the remote BGP entries as staled if such issue is detected.
   This is the case when graceful restart is enabled, and it is wished to
   ignore the BD event while waiting for the remote router to restart.

   Disabling this disables presence of CBIT independence in BFD outgoing
   packets and pays attention to BFD down notifications. This is the default.


.. clicmd:: neighbor <A.B.C.D|X:X::X:X|WORD> bfd profile BFDPROF

   Same as command ``neighbor <A.B.C.D|X:X::X:X|WORD> bfd``, but applies the
   BFD profile to the sessions it creates or that already exist.


.. _bfd-isis-peer-config:

IS-IS BFD Configuration
-----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: isis bfd

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   A BFD session is created for each IS-IS adjacency on the interface. If IPv6
   is enabled on the circuit, FRR uses an IPv6 link-local address for the
   session; otherwise, if IPv4 is enabled, it uses IPv4. If IPv6 addresses are
   not yet available, FRR waits for them instead of falling back to IPv4.

.. clicmd:: isis bfd profile BFDPROF

   Use a BFD profile BFDPROF as provided in the BFD configuration.


.. _bfd-openfabric-peer-config:

OpenFabric BFD Configuration
----------------------------

The following command is available inside the interface configuration node.

.. clicmd:: openfabric bfd

   Enable BFD monitoring for OpenFabric adjacencies on the interface. A BFD
   session is created for each adjacency to monitor the link and provide fast
   failure detection. If IPv6 is enabled on the circuit, FRR uses an IPv6
   link-local address for the session; otherwise, if IPv4 is enabled, it uses
   IPv4. If IPv6 addresses are not yet available, FRR waits for them instead of
   falling back to IPv4.


.. _bfd-ospf-peer-config:

OSPF BFD Configuration
----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ip ospf bfd [multiplier min-rx-int min-tx-int] [quick]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.
   If the quick option is enabled, the BFD session is kept active even after the
   OSPF neighbor is removed. When BFD detects the peer again, OSPF can re-add the
   neighbor immediately (before learning the router ID) and drive a faster
   adjacency bring-up.

.. clicmd:: ip ospf bfd profile BFDPROF

   Applies the BFD profile to the sessions it creates or that already exist.
   Only takes effect if ``ip ospf bfd`` command is also present.


.. _bfd-ospf6-peer-config:

OSPF6 BFD Configuration
-----------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ipv6 ospf6 bfd [profile BFDPROF]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   Optionally uses the BFD profile ``BFDPROF`` in the created sessions under
   that interface.


.. _bfd-pim-peer-config:

PIM BFD Configuration
---------------------

The following commands are available inside the interface configuration node.

.. clicmd:: ip pim bfd [profile BFDPROF]

   Listen for BFD events on peers created on the interface. Every time
   a new neighbor is found a BFD peer is created to monitor the link
   status for fast convergence.

   Optionally uses the BFD profile ``BFDPROF`` in the created sessions under
   that interface.


.. _bfd-rip-peer-config:

RIP BFD configuration
---------------------

The following commands are available inside the interface configuration node:

.. clicmd:: ip rip bfd

   Automatically create BFD session for each RIP peer discovered in this
   interface. When the BFD session monitor signalize that the link is down
   the RIP peer is removed and all the learned routes associated with that
   peer are removed.


.. clicmd:: ip rip bfd profile BFD_PROFILE_NAME

   Selects a BFD profile for the BFD sessions created in this interface.


The following command is available in the RIP router configuration node:

.. clicmd:: bfd default-profile BFD_PROFILE_NAME

   Selects a default BFD profile for all sessions without a profile specified.


.. _bfd-static-peer-config:

BFD Static Route Monitoring Configuration
-----------------------------------------

A monitored static route conditions the installation to the RIB on the
BFD session running state: when BFD session is up the route is installed
to RIB, but when the BFD session is down it is removed from the RIB.

The following commands are available inside the configuration node:

.. clicmd:: ip route A.B.C.D/M A.B.C.D bfd [{multi-hop|source A.B.C.D|profile BFDPROF}]

   Configure a static route for ``A.B.C.D/M`` using gateway ``A.B.C.D`` and use
   the gateway address as BFD peer destination address.

.. clicmd:: ipv6 route X:X::X:X/M [from X:X::X:X/M] X:X::X:X bfd [{multi-hop|source X:X::X:X|profile BFDPROF}]

   Configure a static route for ``X:X::X:X/M`` using gateway
   ``X:X::X:X`` and use the gateway address as BFD peer destination
   address.

The static routes when uninstalled will no longer show up in the output of
the command ``show ip route`` or ``show ipv6 route``, instead we must use the
BFD static route show command to see these monitored route status.

.. clicmd:: show bfd static route [json]

   Show all monitored static routes and their status.

   Example output:

   ::

      Showing BFD monitored static routes:

        Route groups:
          rtg1 peer 172.16.0.1 (status: uninstalled):
              2001:db8::100/128

      Next hops:
        VRF default IPv4 Unicast:
            192.168.100.0/24 peer 172.16.0.1 (status: uninstalled)

        VRF default IPv4 Multicast:

        VRF default IPv6 Unicast:

.. _bfd-configuration:

Configuration
=============

Before applying ``bfdd`` rules to integrated daemons (like BGPd), we must
create the corresponding peers inside the ``bfd`` configuration node.

Here is an example of BFD configuration:

::

    bfd
     peer 192.168.0.1
       no shutdown
     !
    !
    router bgp 65530
     neighbor 192.168.0.1 remote-as 65531
     neighbor 192.168.0.1 bfd
     neighbor 192.168.0.2 remote-as 65530
     neighbor 192.168.0.2 bfd
     neighbor 192.168.0.3 remote-as 65532
     neighbor 192.168.0.3 bfd
    !

Peers can be identified by its address (use ``multihop`` when you need
to specify a multi hop peer).

Here are the available peer configurations:

::

   bfd
    ! Configure a fast profile
    profile fast
     receive-interval 150
     transmit-interval 150
    !

    ! Configure peer with fast profile
    peer 192.168.0.6
     profile fast
     no shutdown
    !

   ! Configure peer with fast profile and override receive speed.
    peer 192.168.0.7
     profile fast
     receive-interval 500
     no shutdown
    !

    ! configure a peer on an specific interface
    peer 192.168.0.1 interface eth0
     no shutdown
    !

    ! configure a multihop peer
    peer 192.168.0.2 multihop local-address 192.168.0.3
      shutdown
    !

    ! configure a peer in a different vrf
    peer 192.168.0.3 vrf foo
     shutdown
    !

    ! configure a peer with every option possible
    peer 192.168.0.4
     detect-multiplier 50
     receive-interval 60000
     transmit-interval 3000
     shutdown
    !

    ! configure a peer on an interface from a separate vrf
    peer 192.168.0.5 interface eth1 vrf vrf2
     no shutdown
    !

    ! remove a peer
    no peer 192.168.0.3 vrf foo


.. _bfd-status:

Status
======

You can inspect the current BFD peer status with the following commands:

::

   frr# show bfd peers
   BFD Peers:
        peer 192.168.0.1 local-address 192.168.0.2 vrf default interface veth1
                ID: 1
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 970ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

        peer 192.168.0.2 local-address 192.168.0.1 vrf default interface veth0
                ID: 2
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 790ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

   frr# show bfd peer 192.168.0.2
   BFD Peer:
        peer 192.168.0.2 local-address 192.168.0.1 vrf default interface veth0
                ID: 2
                Remote ID: 0
                Active mode
                Status: down
                Downtime: 5 second(s)
                Diagnostics: ok
                Remote diagnostics: ok
                Peer Type: configured
                RTT min/avg/max: 0/0/0 usec
                Profile: myprofile
                Local timers:
                        Detect-multiplier: 3
                        Receive interval: 300ms
                        Transmission interval: 300ms
                        Transmission interval (actual with jitter): 790ms
                        Detection timeout: 3000ms
                        Echo receive interval: 50ms
                        Echo transmission interval: disabled
                Remote timers:
                        Detect-multiplier: 3
                        Receive interval: 1000ms
                        Transmission interval: 1000ms
                        Echo receive interval: disabled

   frr# show bfd peer 192.168.0.2 json
   {
     "multihop":false,
     "peer":"192.168.0.2",
     "local":"192.168.0.1",
     "vrf":"default",
     "interface":"veth0",
     "authentication":{
       "enabled":false,
       "configured":false
     },
     "id":2,
     "remote-id":0,
     "passive-mode":false,
     "log-session-changes":false,
     "status":"down",
     "downtime":5,
     "diagnostic":"ok",
     "remote-diagnostic":"ok",
     "type":"configured",
     "profile":"myprofile",
     "receive-interval":300,
     "transmit-interval":300,
     "transmit-interval-actual":790,
     "detection-timeout":3000,
     "echo-receive-interval":50,
     "echo-transmit-interval":0,
     "detect-multiplier":3,
     "remote-receive-interval":1000,
     "remote-transmit-interval":1000,
     "remote-echo-receive-interval":0,
     "remote-detect-multiplier":3,
     "rtt-min":0,
     "rtt-avg":0,
     "rtt-max":0
   }

If you are running IPV4 BFD Echo, on a Linux platform, we also
calculate round trip time for the packets.  We display minimum,
average and maximum time it took to receive the looped Echo packets
in the RTT fields.

You can inspect the current BFD peer status in brief with the following commands:

::

   frr# show bfd peers brief
   Session count: 2
   SessionId  LocalAddress                             PeerAddress                             Status          Profile
   =========  ============                             ===========                             ======          =======
   1          192.168.0.2                              192.168.0.1                             down            myprofile
   2          192.168.0.1                              192.168.0.2                             down            myprofile

   frr# show bfd peers brief json
   [
     {
       "id":1,
       "local":"192.168.0.2",
       "peer":"192.168.0.1",
       "status":"down",
       "profile":"myprofile"
     },
     {
       "id":2,
       "local":"192.168.0.1",
       "peer":"192.168.0.2",
       "status":"down",
       "profile":"myprofile"
     }
   ]


You can also inspect peer session counters with the following commands:

::

   frr# show bfd peers counters
   BFD Peers:
        peer 192.168.2.1 interface r2-eth2
                Control packet input: 28 packets
                Control packet output: 28 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 2
                Rx fail packet: 0

        peer 192.168.0.1
                Control packet input: 54 packets
                Control packet output: 103 packets
                Echo packet input: 965 packets
                Echo packet output: 966 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0

   frr# show bfd peer 192.168.0.1 counters
        peer 192.168.0.1
                Control packet input: 126 packets
                Control packet output: 247 packets
                Echo packet input: 2409 packets
                Echo packet output: 2410 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0

   frr# show bfd peer 192.168.0.1 counters json
   {"multihop":false,"peer":"192.168.0.1","control-packet-input":348,"control-packet-output":685,"echo-packet-input":6815,"echo-packet-output":6816,"session-up":1,"session-down":0,"zebra-notifications":4}

You can also clear packet counters per session with the following commands, only the packet counters will be reset:

::

   frr# clear bfd peers counters

   frr# show bfd peers counters
   BFD Peers:
        peer 192.168.2.1 interface r2-eth2
                Control packet input: 0 packets
                Control packet output: 0 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 2
                Rx fail packet: 0

        peer 192.168.0.1
                Control packet input: 0 packets
                Control packet output: 0 packets
                Echo packet input: 0 packets
                Echo packet output: 0 packets
                Session up events: 1
                Session down events: 0
                Zebra notifications: 4
                Rx fail packet: 0


.. _bfd-distributed:

Distributed BFD
===============

The distributed BFD is the separation of the BFD protocol control plane from
the data plane. FRR implements its own BFD data plane protocol so vendors can
study and include it in their own software/hardware without having to modify
the FRR source code. The protocol definitions can be found at
``bfdd/bfddp_packet.h`` header (or the installed
``/usr/include/frr/bfdd/bfddp_packet.h``).

To use this feature the BFD daemon needs to be started using the command line
option :option:`--dplaneaddr`. When operating using this option the BFD daemon
will not attempt to establish BFD sessions, but it will offload all its work to
the data plane that is (or will be) connected. Data plane reconnection is also
supported.

The BFD data plane will be responsible for:

* Sending/receiving the BFD protocol control/echo packets

* Notifying BFD sessions state changes

* Keeping the number of packets/bytes received/transmitted per session

The BFD daemon does not listen for BFD packets in this mode, the echo port
included. A BFD daemon peer addresses its IPv6 echo packets to this system
rather than to itself, so returning them is also the data plane's job.


The FRR BFD daemon will be responsible for:

* Adding/updating BFD session settings

* Asking for BFD session counters

* Redistributing the state changes to the integrated protocols (``bgpd``,
  ``ospfd`` etc...)


A data plane may declare optional features it supports by sending a
``BFD_DP_CAPABILITIES`` message, ideally as the first message on the
connection. A session that needs a feature the data plane has not declared is
not offloaded and the BFD daemon runs it itself. A data plane that never sends
the message is treated as supporting none of them. The features are:

* ``BFDDP_CAP_SESSION_AUTH``: authenticates sessions with the keys the BFD
  daemon sends. Without it a session configured with an authentication key
  chain stays in the BFD daemon.

* ``BFDDP_CAP_AUTH_RFC_SHA1``: computes keyed SHA1 as RFC 5880 Section 6.7.4
  describes for keys flagged ``BFDDP_AUTH_KEY_RFC_SHA1``. Without it a
  session whose key chain holds a ``sha-1`` key stays in the BFD daemon.

A data plane may also decline a single session it was given and cannot run, for
example because it has no access to the interface, has no room for more
sessions, or the session needs something it does not support. It sends a
``BFD_SESSION_DECLINE`` message with the local discriminator of the session and
``decline`` set, and a ``reason``: 0 none given, 1 no access to the interface,
2 no room, 3 not supported. Any data plane can use it, in software or in
hardware. Only VPP was tested.

The BFD daemon runs a declined session itself. It sends nothing back. It offers
the session to that data plane again only when the data plane sends the message
with ``decline`` clear, or connects anew. With several data planes, the session
goes to the next one that did not decline it. A session that is up is taken down
when the BFD daemon takes it back, and negotiates again. A session that is shut
down stays so.

A data plane that declines must:

- let the BFD packets of a declined session reach the BFD daemon, which opens
  its sockets only while a data plane that declared its capabilities is
  connected,
- ignore a ``DP_ADD_SESSION`` that crossed its decline,
- keep its list of declined sessions itself: the BFD daemon does not tell it
  when such a session is deleted, and a new connection starts with an empty list.

A data plane that never declines works as before. A BFD daemon that does not
know the message ignores it, so a data plane should document the minimum version
it needs.

The command :clicmd:`show bfd peers` shows ``Runs in`` for a session that a data
plane runs and for one that a data plane declined, with the reason. The JSON
output has ``runs-in``, ``declined-by-data-plane`` and ``decline-reason``. A
reason the BFD daemon does not know is shown as a number.

BFD daemon will also keep record of data plane communication statistics with
the command :clicmd:`show bfd distributed`.

Sample output:

::

   frr# show bfd distributed
               Data plane
               ==========
          File descriptor: 16
             Capabilities: 0x1
              Input bytes: 1296
         Input bytes peak: 72
           Input messages: 42
      Input current usage: 0
             Output bytes: 568
        Output bytes peak: 136
          Output messages: 19
       Output full events: 0
     Output current usage: 0


.. _bfd-debugging:

BFD authentication overview
===========================

Bidirectional Forwarding Detection (BFD) authentication ensures that
BFD sessions are only established between trusted routers. This is
accomplished by using a keychain to store authentication keys. The
configuration involves creating a keychain, defining one or more keys
with a key string (password), and specifying an authentication algorithm.

There are two primary methods to apply
this authentication:

    Direct Peer Application: The keychain is directly associated
    with a specific BFD peer.

    Profile-based Application: The keychain is linked to a BFD profile,
    which is then applied to one or more peers. This allows for more
    scalable and manageable configurations.

Possible example is a simple cryptographic algorithm, which means
the key string is sent in clear text and will be visible in packet
captures (e.g., using tcpdump).

BFD authentication configuration
================================

Here are two examples demonstrating how to configure BFD authentication with a
keychain.

Example 1: Applying Authentication via a Profile

This method uses a BFD profile, which is useful for applying the same
authentication settings to multiple peers.

Define the Keychain and Key:

.. code-block:: frr

   key chain 0
    key 0
     key-string secret123456
     cryptographic-algorithm cleartext

Create a BFD Profile and Link the Keychain:

.. code-block:: frr

   bfd
    profile 0
     authentication key-chain 0

Apply the Profile to the BFD Peer:

.. code-block:: frr

   bfd
    peer 10.0.1.2 interface eth-rt2
     profile 0

Example 2: Applying Keyed SHA1 Authentication via a Profile

This method uses a BFD profile, which is useful for applying the same
keyed SHA1 authentication settings to multiple peers.

Define the Keychain and Key:

.. code-block:: frr

   key chain 0
    key 0
     key-string secret123456
     cryptographic-algorithm sha-1

Create a BFD Profile and Link the Keychain:

.. code-block:: frr

   bfd
    profile 0
     authentication key-chain 0

Apply the Profile to the BFD Peer:

.. code-block:: frr

   bfd
    peer 10.0.1.2 interface eth-rt2
     profile 0

Debugging
=========

By default only informational, warning and errors messages are going to be
displayed. If you want to get debug messages and other diagnostics then make
sure you have `debugging` level enabled:

::

   config
   log file /var/log/frr/frr.log debugging
   log syslog debugging

You may also fine tune the debug messages by selecting one or more of the
debug levels:

.. clicmd:: debug bfd distributed

   Toggle BFD data plane (distributed BFD) debugging.

   Activates the following debug messages:

   * Data plane received / send messages
   * Connection events

.. clicmd:: debug bfd network

   Toggle network events: show messages about socket failures and unexpected
   BFD messages that may not belong to registered peers.

.. clicmd:: debug bfd peer

   Toggle peer event log messages: show messages about peer creation/removal
   and state changes.

.. clicmd:: debug bfd zebra

   Toggle zebra message events: show messages about interfaces, local
   addresses, VRF and daemon peer registrations.
