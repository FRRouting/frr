.. _evpn:

****
EVPN
****

:abbr:`EVPN` stands for Ethernet Virtual Private Network. This is an extension
of BGP that enables the signaling of bridged (L2) and routed (L3)
:abbr:`VPNs (Virtual Private Networks)` over a common network. EVPN is described
in :rfc:`7432` and is updated by several additional RFCs and IETF drafts
including :rfc:`9135` (Integrated Routing and Bridging in Ethernet VPN),
:rfc:`9136` (IP Prefix Advertisement in Ethernet VPN), :rfc:`8584` (Framework
for Ethernet VPN Designated Forwarder Election Extensibility), and :rfc:`8365`
(A Network Virtualization Overlay Solution Using Ethernet VPN). FRR supports
All-Active Layer-2 Multihoming for devices (MHD) via LACP Ethernet Segments as
well as both Symmetric and Asymmetric IRB.  FRR implements MAC-VRFs using a
"VLAN-Based Service Interface" (:rfc:`7432`) and performs processing of
Symmetric IRB routes following the "Interface-less IP-VRF-to-IP-VRF Model"
(:rfc:`9136`).

.. _evpn-concepts:

EVPN Concepts
=============
BGP-EVPN is the control plane for the transport of Ethernet frames, regardless
of whether those frames are bridged or routed. In the case of a VLAN-Based
Service Interface with VXLAN encap, a single
:abbr:`VNI (VXLAN Network Identifier)` is used to represent an EVPN
Instance (EVI) and will have its own Route Distinguisher and set of
Import/Export Route-Targets.

A VNI is considered to be either Layer-2 (tied to a MAC-VRF) or Layer-3
(tied to an IP-VRF), which indicates what kind of information is represented by
the VRF. An IP-VRF represents a routing table (operating in much the same way as
a VRF traditionally operates in L3VPN), while a MAC-VRF represents a bridging
table i.e. MAC (fdb) and ARP/NDP entries.

A MAC-VRF can be thought of as a VLAN with or without an SVI associated with it.
An :abbr:`SVI (Switched Virtual Interface)` is a Layer-3 interface bound to a
bridging domain. In Linux an SVI can either be a traditional bridge or a VLAN
subinterface of a VLAN-aware bridge.  If there is an SVI for the VLAN, ARP/NDP
entries can be bound to the MACs within the broadcast domain. Without an SVI,
the VLAN operates in traditional L2 fashion and MACs are the only type of host
addresses known within the VLAN.

In the same way that there can be a many-to-one relationship of SVIs to a VRF,
there can also be a many-to-one relationship of MAC-VRFs (L2VNIs) to an IP-VRF
(L3VNI). In FRR the L3VNI association for an L2VNI is determined by the
presence of an SVI for the VLAN and the VRF membership of the SVI.
If an L2VNI does not have an SVI or its SVI is not enslaved to a VRF, the L2VNI
will be associated with the "default" VRF. If an L2VNI has an SVI whose master
device is a VRF, then that L2VNI will be associated with its master VRF.

.. _evpn-route-targets:

EVPN Route Targets
==================

EVPN uses Route Targets (BGP extended communities, :rfc:`4360`) to describe
which IP-VRFs and which EVIs / L2VNIs participate in which virtual
network. Route Targets consist of a global administrator and a local
administrator, they are commonly written as ``<global-admin>:<local-admin>``.


Every EVPN route is advertised with the export Route Targets of the
IP-VRF or EVI it originates from (one exception are Ethernet Segment
routes, which carry an ES-Import Route Target derived from the ESI instead).
Every receiving router imports routes into exactly those IP-VRFs and
EVIs whose import Route Targets match a Route Target carried by the
route.

The single most important rule for reasoning about EVPN route exchange is:

.. important::

   IP-VRFs and EVIs are identified by Route Targets, never by
   labels (VNIs or MPLS labels). The Route Targets alone determine into
   which IP-VRF or EVI a received route is imported. The label carried
   in a route (e.g. in the MPLS Label1 field) is never used to determine
   the import destination.

The VNI or MPLS label carried in an EVPN route is purely dataplane
information. It tells the ingress VTEP (VTEP that encapsulates traffic
and then forwards the encapsulated traffic to the egress VTEP) which
label to put on the wire so that the egress VTEP (VTEP that receives
encapsulated traffic from the ingress VTEP, decapsulates it and then forwards the
decapsulated traffic) can map received packets to the right VRF or bridge
domain (see :ref:`bgp-evpn-downstream-vni`). Labels do not have to match
between different peers for routes to be imported.
Consequently, a Route Target mismatch shows up as routes missing from the
receiving IP-VRFs / EVIs, while a label (VNI / MPLS Label) problem shows
up as imported routes whose traffic is dropped or misdelivered by the dataplane.

Route Targets can be configured manually, derived automatically, and for
the import direction, matched with wildcards. The concepts are described in
the next two sections. The configuration commands are documented in
:ref:`bgp-evpn-route-target-configuration`.


.. _evpn-wildcard-route-targets:

Wildcard Route Targets
----------------------

We discern between **fully qualified Route Targets**
(``AS2:N``, ``AS4:N``, ``A.B.C.D:N``) and **wildcard Route Targets** (``*:N``).
Wildcard Route Targets are not standardised, they are a convenience
feature of FRR. Fully qualified Route Targets are normal Route Targets according
to :rfc:`4360`.

Wildcard Route Targets ``*:N`` match any fully qualified Route Target
whose local administrator is ``N``, regardless of the global administrator
(AS number ``AS2:N`` / ``AS4:N`` or IPv4 address ``A.B.C.D:N``).

In EVPN environments, the local administrator is typically the IP-VRF's or EVI's
VNI. This assumes that the administrator configures all peers to use the same VNI
for the same IP-VRF or EVI. If you make (excessive) use of the Downstream-VNI
feature, you likely have to configure Route Targets manually.

2-byte-AS Route Targets (``AS2:N``) have a 4-byte local administrator and
the full four bytes of the local administrator value are compared against ``N``.
4-byte-AS (``AS4:N``) and IPv4-address (``A.B.C.D:N``) Route Targets have
only a 2-byte local administrator. When the 2-byte local administrator is
compared against ``N``, there must be an exact match.

Therefore ``route-target import *:52`` matches e.g. ``64496:52``,
``4200000000:52`` and ``192.0.2.1:52``, while ``route-target import
*:70000`` can only match 2-byte-AS Route Targets such as ``64496:70000``,
because 70000 does not fit in the 2-byte local administrator of the other
types.

Wildcard Route Targets are particularly useful in eBGP fabrics, where each
leaf has a unique AS number and thus **by default** uses a unique ``AS:VNI``
Route Target. As a consequence those leafs originate routes with **different
Route Targets for the same IP-VRFs or EVIs**. Because without explicitly
importing every other leaf's Route Targets, there would be **no or limited
connectivity**, you typically want to import routes from **all Leafs**.

Without Wildcard Route Targets, there would be a huge overhead,
both operationally (adding one leaf requires you to update the configuration
on all other leafs) and in terms of configuration size (every leaf would have
to list every other leaf's Route Target).

Wildcard Route Targets solve this problem: **A single wildcard import Route Target
imports routes from all other leafs without having to list every leaf AS**

Note that you can override the automatic export Route Targets and e.g.
use the same ``<Manual AS>:VNI`` Route Target on all leafs.

.. _evpn-automatic-route-targets:

Automatic Route Targets
-----------------------

By default FRR derives one automatic Route Target per direction (import and
export) for every IP-VRF with an L3VNI and for every EVI / L2VNI, unless a manual
Route Target is configured for a respective direction. This allows EVPN to
mostly work out of the box without any manual route-target configuration.

.. important::
   Automatic import Route Targets for IP-VRFs with L3VNI and EVIs / L2VNIs
   are wildcard Route Targets and derived as ``*:VNI``, i.e. the
   local administrator value used for matching incoming routes is the VNI.
   See :ref:`evpn-wildcard-route-targets` for more details about why and how.

.. important::
   Automatic export Route Targets for IP-VRFs with L3VNI and EVIs / L2VNIs
   are fully qualified 2-byte-AS Route Targets (type ``0x00``, :rfc:`4360` section 3.1)
   and derived as ``(AS & 0xFFFF):VNI``.
   The global administrator value ``(AS & 0xFFFF)`` is the low order 2 bytes
   of the AS number of the originating BGP instance and the local administrator
   value is the VNI.


Because Route Targets only offer 48 bits of payload, it is not possible to encode
a full 4-byte AS number or 4-byte IPv4 address together with a 24-bit / 3-byte VNI.
Therefore, the automatic export Route Target uses only the
low order 2 bytes of the AS number.

The low order 2 bytes of an AS number can easily be derived from its asdot+ notation,
because they are simply the last of the two integers. :rfc:`5396` defines asdot+ as

.. code-block:: none

   a syntax scheme of representing all AS numbers using a notation of two integer
   values joined by a period character:
   <high order 16-bit value in decimal>.<low order 16-bit value in decimal>
   Using asdot+ notation, an AS number of value 65526 would be represented as
   the string "0.65526" and an AS number of value 65546 would be represented as
   the string "1.10".

As a neat side-effect, this allows using and allocating blocks of AS numbers
for different purposes in an intuitive way, e.g. assigning a block of AS numbers
``123.<low order 2 bytes>`` to a pod.
``123`` becomes kind of a prefix, conceptually similar to IP prefixes.
With this example, all leafs within a pod would originate their routes with different
Route Targets, which can be useful e.g. for debugging.
The opposite is also possible, e.g. defining a block as ``<low order 2 bytes>.123``,
to have all leafs within a pod originate their routes with the same Route Target.

Whether the automatic Route Target is used at all is controlled per
direction with the ``auto-route-target`` command (available for both
IP-VRFs and per EVI / L2VNI). The default mode, ``add-if-no-manual``,
adds the automatic Route Target only as long as no manual Route Target
is configured for that direction, and configuring a manual Route Target
will "remove" the automatic Route Target. The other two modes,
``add-always`` and ``add-never`` force the automatic Route Target on or off
independently of manual configuration.

Note that the configuration syntax is deliberately verbose: Automatic Route
Targets do not override, they are additive and simply appended to the list of
effective (operationally active) Route Targets.
See :ref:`bgp-evpn-route-target-configuration` for the exact syntax.


For interoperability with implementations that follow :rfc:`8365` section
5.1.2.1, ``auto-route-target <import|export|both> rfc8365-compatible``
changes the encoding of the automatic Route Target: the VXLAN encapsulation
type is encoded in the upper byte of the local administrator field, in
front of the VNI. On the import side the wildcard then matches this RFC
8365 encoded local administrator value instead.


.. _evpn-linux-vxlan-dataplane:

The Linux (VXLAN) Dataplane
============================

The Linux kernel network stack or dataplane was not built with EVPN in mind,
and does not line up well with the EVPN forwarding model. Therefore, configuration
may seem counterintuitive or overcomplicated.

.. topic:: TL;DR

   - Traditional VXLAN Device: A VXLAN device that can only receive traffic for a single VNI
   - Single VXLAN Device (SVD): A VXLAN device that can receive traffic for multiple VNIs
   - ``external`` flag (``VXLAN_F_COLLECT_METADATA``): Flag that allows a VXLAN device to receive traffic for *all* VNIs for a specific UDP ports, makes the device a "Single VXLAN Device", without ``vnifilter`` flag only one ``external`` VXLAN Device can exist per port
   - ``vnifilter`` flag (``VXLAN_F_VNIFILTER``): Only used together with ``external``, allows multiple ``external`` VXLAN devices to co-exist on the same port by limiting which VNIs are received on each device
   - **Single VXLAN Devices are the recommended approach for all EVPN deployments**
   - When using Single VXLAN Devices, it is good practice to always use ``vnifilter`` flag

Single VXLAN Devices (SVD)
-----------------------------
An :abbr:`SVD (Single VXLAN Device)` is a particular way of configuring a VXLAN
device or interface on Linux. This naming is particularly unfortunate, as it does
cause more confusion than it resolves until you understand what is actually going
on behind the scenes.
A better name would perhaps be :abbr:`MVVI (Multi-VNI VXLAN Interface)`,
which stands for "Multi-VNI VXLAN Interface".

In order to understand why SVDs are called SVDs, we have to look into the history
of VXLAN support in the Linux kernel.

When VXLAN support was first added to the Linux kernel, you had to create one VXLAN
device per VNI. This is what we now call the "Traditional VXLAN Device" model.
Creating one VXLAN device per VNI quickly leads to scaling issues, particularly in
datacenter deployments with thousands of VNIs.

``VXLAN_F_COLLECT_METADATA`` and the ``external`` flag
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Due to these scaling issues, support for receiving multiple VNIs on a single VXLAN
device was added in `kernel commit ee122c79d4227f6ec642157834b6a90fcffa4382
("vxlan: Flow based tunneling") <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ee122c79d4227f6ec642157834b6a90fcffa4382>`__.
In the kernel, the flag controlling this behaviour is called ``VXLAN_F_COLLECT_METADATA``.
In ``ip link`` this is the ``external`` flag.
While, technically, the naming is correct, as it indicates "whether an external
control plane (e.g. ip route encap) or the internal FDB should be used", it is also
not very intuitive.
In order to create a VXLAN device with this flag set, use

.. code-block:: shell

   ip link add dev <vxlanif> type vxlan external ...

**This flag is what essentially makes a VXLAN device a "Single VXLAN Device"!**

A VXLAN device with the ``external`` flag set **will receive traffic for all VNIs**
for a specific UDP Port on the entire system, and there **can be only ONE of
them per UDP Port (unless you add the** ``vnifilter`` **flag!)**

When you attempt to add a second VXLAN device with the ``external`` flag, without
using the ``vnifilter`` flag, you will get the following error:

.. code-block:: shell

   ip link add dev vxlan0 type vxlan external
   ip link add dev vxlan1 type vxlan external

   Error: A VXLAN device with the specified VNI already exists.


This is also where the name comes from: You only have **one** (a single)
VXLAN device on your system which handles all VNIs.
Nowadays (with the ``vnifilter`` flag), this means that for normal use cases,
you only have **one** (a single) VXLAN interface per bridge, handling all
VNIs of this bridge.

When this flag is active, you must use

.. code-block:: shell

   bridge vlan add dev <vxlanif> vid <vlan>
   bridge vlan add dev <vxlanif> vid <vlan> tunnel_info id <vni>

to map the VNI to a VLAN on a specific VXLAN device. The VXLAN interface must be
enslaved to a bridge for this to work. Note that depending on the Linux version,
you may be able to omit the first command.


``VXLAN_F_VNIFILTER`` and the ``vnifilter`` flag
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
At some point it was recognized that there are valid use cases for having
multiple "Single VXLAN Devices" on the same port on the same system
(and even on the same bridge). Therefore, in
`kernel commit f9c4bb0b245cee35ef66f75bf409c9573d934cf9
("vxlan: vni filtering support on collect metadata device") <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f9c4bb0b245cee35ef66f75bf409c9573d934cf9>`__,
the possibility to have multiple SVDs was added, using the ``vnifilter`` flag
(called ``VXLAN_F_VNIFILTER`` in the kernel).

This flag limits which VNIs are received on a specific "Single VXLAN Device",
ultimately allowing you to have multiple "Single VXLAN Devices" on the same
UDP Port on the same system... and even on the same bridge!

In order to create a VXLAN device with this flag set, use

.. code-block:: shell

   ip link add dev <vxlanif> type vxlan external vnifilter ...

**The vnifilter flag only works when the** ``external`` **flag is also set**

With this flag active, you must use

.. code-block:: shell

   bridge vlan vni add dev <vxlanif> vni <vni>

on the VXLAN device in order to allow this device to receive traffic for
the specified VNI. It works even when the VXLAN device is not enslaved to a bridge.
This command must be used **in addition to** the
``bridge vlan add dev <vxlanif> vid <vlan> tunnel_info id <vni>`` command!

Traditional VXLAN Devices
-----------------------------
A "Traditional VXLAN Device" is a VXLAN device without the ``external`` flag set.
A Traditional VXLAN Device will only receive traffic for a single VNI. This means
that in a multi-VNI environment, you need to create one Traditional
VXLAN Device per VNI.

.. _evpn-downstream-vni-rp-filter:

Downstream VNI and rp_filter
----------------------------

.. important::

   When you use the Linux Kernel VXLAN dataplane,
   **Downstream VNI needs** ``rp_filter=0`` **on the L3SVI (SVI used to map the L3VNI to a VRF).**

   The kernel uses the higher of ``net.ipv4.conf.all.rp_filter`` and the value of the interface.


Example setup:

- Our local VTEP 10.1.1.1 has ``vrf-A`` with L3VNI 1234.
- On ``vxlan0`` VLAN 1234 is mapped to VNI 1234 (the local VLAN ID is arbitrary)
- The L3SVI of ``vrf-A`` is ``l3-a`` (it has VLAN 1234 and is in ``vrf-A``, no IPv4 address)
- The remote VTEP 10.254.254.254 uses VNI 9999 for the same VRF.
- The remote VTEP advertises a default route as EVPN type-5 with VNI 9999.
- zebra installs that route in ``vrf-A`` as a downstream VNI route on
  ``vxlan0``:

  .. code-block:: shell

     # ip route show vrf vrf-A default
     default nhid 55 encap ip id 9999 src 0.0.0.0 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 proto bgp metric 20 onlink

- Our local VTEP announces a Type 5 Route for 203.0.113.0/24 with VNI 1234 in ``vrf-A``

Now a remote host with 10.98.11.2 pings our local host with 203.0.113.62 (which is in ``vrf-A``).

The remote VTEP encapsulates it with our local VNI 1234.
When our local VTEP receives the packet, ``vxlan0`` decapsulates
it into VLAN 1234, so it arrives on ``l3-a``. The reverse route for
10.98.11.2 in ``vrf-A`` is the default route above, which points to
``vxlan0``, not to ``l3-a``.

``__fib_validate_source()`` therefore finds no route via the receiving
device. Because ``l3-a`` has no IPv4 address, it then rejects the packet for
any non-zero ``rp_filter``, loose mode (2) included.

Using ``pwru`` and the command
``pwru --filter-track-skb --output-meta --output-tuple 'icmp and host 203.0.113.62'``
we can trace exactly what happens (only the IFACE, TUPLE and FUNC columns kept):

.. code-block:: none

   IFACE    TUPLE                                     FUNC
   eth1     10.254.254.254:60361->10.1.1.1:4789(udp)  eth_type_trans
   vxlan0   10.98.11.2->203.0.113.62(icmp)            gro_cells_receive
   vxlan0   10.98.11.2->203.0.113.62(icmp)            br_pass_frame_up
   l3-a     10.98.11.2->203.0.113.62(icmp)            ip_rcv
   vrf-A    10.98.11.2->203.0.113.62(icmp)            ip_route_input_slow
   vrf-A    10.98.11.2->203.0.113.62(icmp)            fib_validate_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            __fib_validate_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            ip_handle_martian_source
   vrf-A    10.98.11.2->203.0.113.62(icmp)            sk_skb_reason_drop(SKB_DROP_REASON_IP_RPFILTER)

Routes whose VNI equals the local L3VNI are not affected. zebra removes their
VNI label and installs them via the SVI, e.g.
``default via 10.254.254.254 dev l3-a onlink``, so the reverse route uses the
receiving device and the check passes even in strict mode.

This does not hold for a multipath route that mixes paths with the local
L3VNI and paths with a downstream VNI. zebra then keeps the VNI labels of all
paths, so the paths with the local L3VNI are installed on ``vxlan0`` as well:

.. code-block:: shell

   # ip route show vrf vrf-A default
   default nhid 56 proto bgp metric 20
           nexthop encap ip id 9999 src 0.0.0.0 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 weight 1 onlink
           nexthop encap ip id 1234 src 0.0.0.0 dst 10.254.254.253 ttl 0 tos 0 via 10.254.254.253 dev vxlan0 weight 1 onlink

.. _evpn-downstream-vni-source:

Downstream VNI and the VXLAN Source Address
-------------------------------------------

.. important::

   When FRR installs a received route whose L3VNI differs from the local L3VNI
   ("Downstream VNI"), VXLAN traffic may be sent out with an outer source IP
   that is not the ``local`` IP configured on the VXLAN device or the router's
   loopback address.

For a route whose L3VNI differs from the local L3VNI ("Downstream VNI"), zebra installs a
lightweight tunnel (lwtunnel) route on the SVD device:

.. code-block:: shell

   # ip route show vrf vrf-A default
   default nhid 55 encap ip id 9999 src 0.0.0.0 dst 10.254.254.254 ttl 0 tos 0 via 10.254.254.254 dev vxlan0 proto bgp metric 20 onlink

zebra sets no tunnel source (``src 0.0.0.0``). For an lwtunnel route the
kernel takes the outer source address from the route, not from the ``local``
address of the VXLAN device. With ``src 0.0.0.0`` it uses the source address
of the underlay route to the remote VTEP. On numbered underlay links that is
the link address, not the VTEP address:

.. code-block:: shell

   # ip route get 10.254.254.254
   10.254.254.254 via 10.99.0.1 dev eth1 src 10.99.0.11

Routes whose VNI equals the local L3VNI are not affected, because their
traffic goes through the bridge and the VXLAN FDB, which use the ``local``
address of the device. The exception is a multipath route that mixes them
with downstream VNI paths: all its paths are lwtunnel routes on the SVD device
(see :ref:`evpn-downstream-vni-rp-filter`).

Example: the host 10.98.11.2 behind the remote VTEP 10.254.254.254 pings
203.0.113.62, an address in ``vrf-A`` on the local VTEP 10.1.1.1. The ICMP
reply sent with downstream VNI on the local VTEP, traced with
``pwru --filter-track-skb --output-meta --output-tuple 'icmp and host 203.0.113.62'``
(only the IFACE, TUPLE and FUNC columns kept):

.. code-block:: none

   IFACE    TUPLE                                       FUNC
   vrf-A    10.98.11.2->203.0.113.62(icmp)              icmp_reply
   vxlan0   203.0.113.62->10.98.11.2(icmp)              neigh_resolve_output
   vxlan0   203.0.113.62->10.98.11.2(icmp)              iptunnel_xmit
   vxlan0   10.99.0.11:39801->10.254.254.254:4789(udp)  ip_local_out
   eth1     10.99.0.11:39801->10.254.254.254:4789(udp)  dev_hard_start_xmit

The reply is routed directly to ``vxlan0``, without the bridge, and leaves
with the outer source 10.99.0.11, which is the address of the numbered underlay
interface, and not the VXLAN device's ``local`` address or the router's
loopback address.

The problem only occurs when the source address selected for the remote VTEP
differs from the VTEP address. To use the VTEP address, set it as the source
of the underlay routes with a zebra route-map, e.g. for an OSPF underlay:

.. code-block:: frr

   route-map UNDERLAY-SRC permit 10
    set src 10.1.1.1
   !
   ip protocol ospf route-map UNDERLAY-SRC

Adjusting the source address is required for remote VTEPs that accept VXLAN
traffic only from known VTEP addresses, e.g. certain Juniper devices drop
traffic in the PFE with the exception ``Incorrect vxlan fw path executed``.

.. _evpn-frr-configuration:

FRR Configuration
=================
FRR learns about the system's Linux network interface configuration from the
kernel via Netlink, however it does not manage network interfaces directly.
The following sections will include examples of Linux interface configurations
that are compatible with FRR's EVPN implementation. While there are multiple
interface managers that can set up a proper kernel config (e.g. ifupdown2),
these examples will use iproute2 to add/configure the interfaces.

All of the examples will follow the same basic setup but use different, yet
compatible, interface configurations.

In this example we will set up the following:

* An IP-VRF named vrf1, associated with L3VNI 100
* An IP-VRF named vrf2, associated with L3VNI 200
* An IP-VRF named vrf3, with no L3VNI associations
* A MAC-VRF using VLAN 10, associated with L2VNI 110 and IP-VRF vrf1
* A MAC-VRF using VLAN 20, associated with L2VNI 220 and IP-VRF vrf2
* A MAC-VRF using VLAN 30, associated with L2VNI 330 and IP-VRF vrf3
* A MAC-VRF using VLAN 40, associated with L2VNI 440 and IP-VRF default
* A MAC-VRF using VLAN 50, associated with L2VNI 550 and operating L2-Only

.. _evpn-sample-configuration:

Sample Configuration
--------------------
This is a sample FRR configuration that implements the above EVPN environment.
The first snippet will be the config in its entirety, then each config element
will be explained individually later in the document.

The following snippet will result in a functional EVPN control plane if the
corresponding Linux interface configuration is correct, compatible, and active:

.. code-block:: frr

   vrf vrf1
    vni 100
   exit-vrf
   !
   vrf vrf2
    vni 200
   exit-vrf
   !
   router bgp 4200000000
    neighbor 192.168.122.12 remote-as internal
    !
    address-family ipv4 unicast
     network 100.64.0.1/32
    exit-address-family
    !
    address-family l2vpn evpn
     neighbor 192.168.122.12 activate
     advertise-all-vni
     advertise-svi-ip
    exit-address-family
   exit
   !
   router bgp 4200000000 vrf vrf1
    !
    address-family ipv4 unicast
     redistribute static
    exit-address-family
    !
    address-family ipv6 unicast
     redistribute static
    exit-address-family
    !
    address-family l2vpn evpn
     advertise ipv4 unicast
     advertise ipv6 unicast
    exit-address-family
   exit
   !
   router bgp 4200000000 vrf vrf2
    !
    address-family ipv4 unicast
     redistribute static
    exit-address-family
    !
    address-family ipv6 unicast
     redistribute static
    exit-address-family
    !
    address-family l2vpn evpn
     advertise ipv4 unicast
     advertise ipv6 unicast
    exit-address-family
   exit

A VRF will get its L3VNI association as a result of the ``vni`` command under
the ``vrf`` stanza. Until this L3VNI association is made, zebra will discover
the VNI from netlink but will consider it to be an L2VNI. The current L2 vs L3
context of a VNI can be seen in the output of ``show evpn vni``.

In this configuration we are telling zebra to consider VXLAN-ID 100 to be the
L3VNI for vrf1 and VXLAN-ID 200 to be the L3VNI for vrf2.

.. code-block:: frr

   vrf vrf1
    vni 100
   exit-vrf
   !
   vrf vrf2
    vni 200
   exit-vrf

The VTEP-IP (100.64.0.1) needs to be reachable by other VTEPs in the EVPN
environment in order for VXLAN decapsulation to function. In this example we
will advertise our local VTEP-IP using BGP (via the ``network`` statement), but
static routes or other routing protocols like IS-IS or OSPF can also be used.
The VTEP-IP can be either an IPv4 or IPv6 address for both Singlehomed and
Multihomed deployments.

In order to enable EVPN for a BGP instance, we must use the command
``advertise-all-vni``. In this example we will be using the default VRF to
carry the l2vpn evpn address-family, so we will enable EVPN for the default VRF.

In this example, we plan to exchange EVPN routes with 192.168.122.12, so we
will activate the l2vpn evpn address-family for this peer in order to allow
EVPN NLRI to be advertised and received.

The ``advertise-svi-ip`` command also belongs in the BGP instance where EVPN is
enabled. This command tells FRR to originate "self" Type-2 routes for all the
MAC/IP pairs associated with the local SVI interfaces.

.. code-block:: frr

   router bgp 4200000000
    neighbor 192.168.122.12 remote-as internal
    !
    address-family ipv4 unicast
     network 100.64.0.1/32
    exit-address-family
    !
    address-family l2vpn evpn
     neighbor 192.168.122.12 activate
     advertise-all-vni
     advertise-svi-ip
    exit-address-family
   exit

IPv4 and IPv6 BGP Prefixes from an IP-VRF are not exported to EVPN as Type-5
routes until the respective ``advertise <afi> unicast`` command has been
configured in the BGP instance of the VRF in question. All routes in the BGP
RIB (locally originated, learned from a peer, or leaked from another VRF) will
be eligible to be exported to EVPN so long as they are valid and selected in
the VRF's unicast table. Routes directly imported from EVPN are not exported
again. The optional ``skip-evpn-imported`` keyword additionally
prevents export of a route whose ultimate VRF-leak import parent is in the
EVPN table. This avoids re-export loops for EVPN-origin routes leaked between
VRFs.

In this example, the BGP instances for vrf1 and vrf2 will have their static
routes redistributed into the BGP loc-rib for the ipv4 unicast and ipv6 unicast
address-families via the ``redistribute static`` statements. These unicast
prefixes will then be exported into EVPN as Type-5 routes as a result of the
``advertise ipv4 unicast`` and ``advertise ipv6 unicast`` commands.

.. code-block:: frr

   router bgp 4200000000 vrf vrf1
    !
    address-family ipv4 unicast
     redistribute static
    exit-address-family
    !
    address-family ipv6 unicast
     redistribute static
    exit-address-family
    !
    address-family l2vpn evpn
     advertise ipv4 unicast
     advertise ipv6 unicast
    exit-address-family
   exit
   !
   router bgp 4200000000 vrf vrf2
    !
    address-family ipv4 unicast
     redistribute static
    exit-address-family
    !
    address-family ipv6 unicast
     redistribute static
    exit-address-family
    !
    address-family l2vpn evpn
     advertise ipv4 unicast
     advertise ipv6 unicast
    exit-address-family
   exit

.. _evpn-linux-interface-configuration:

Linux Interface Configuration
=============================
The Linux kernel offers several options for configuring netdevices for an
EVPN-VXLAN environment. The following section will include samples of a few
netdev configurations that are compatible with FRR which implement the
environment described above.

Some high-level config considerations:

* The local VTEP-IP should always be set to a reachable IP on the lo device.
* The local VTEP-IP can be either an IPv4 or IPv6 address.
* An L3VNI should always have an SVI (aka the L3-SVI).
* An L3-SVI should not be assigned an IP address, link-local or otherwise.

  * IPv6 address autoconfiguration can be disabled via ``addrgenmode none``.

* An SVI for an L2VNI is only needed for routing (IRB) or ARP/ND suppression.

  * ARP/ND suppression is a kernel function, it is not managed by FRR.
  * ARP/ND suppression is enabled per bridge_slave via ``neigh_suppress``.
  * ARP/ND suppression should only be enabled on vxlan interfaces.
  * IPv4/IPv6 forwarding should be disabled on SVIs not used for routing (IRB).

* Dynamic MAC/VTEP learning should be disabled on VXLAN interfaces used in EVPN.

  * Dynamic MAC learning is a function of the kernel bridge driver, not FRR.
  * Dynamic MAC learning is toggled per bridge_slave via ``learning {on|off}``.
  * Dynamic VTEP learning is a function of the kernel vxlan driver, not FRR.
  * Dynamic VTEP learning is toggled per vxlan interface via ``[no]learning``.

* The VXLAN interfaces should not have a ``remote`` VTEP defined.

  * Remote VTEPs are learned via EVPN, so static VTEPs are unnecessary.

.. _evpn-traditional-bridge-traditional-vxlan-devices:

Traditional Bridges and Traditional VXLAN Devices
-------------------------------------------------
In the traditional bridge model, we use a separate ``bridge`` interface per
MAC-VRF which acts as the SVI for that broadcast domain. A bridge is considered
"traditional" if ``vlan_filtering`` is set to ``0`` (disabled) which indicates
the bridge only has one broadcast domain which does not consider VLAN tags.
Similarly, only one VNI is carried by each "traditional" ``vxlan`` interface.
So in this deployment model, each VXLAN-enabled broadcast domain will have one
traditional vxlan interface enslaved to one traditional bridge.

Bridges created for an L3VNI broadcast domain should only have one member: the
L3VNI vxlan device. Bridges created for an L2VNI broadcast domain generally
have multiple members: the L2VNI vxlan device, plus any host/network ports
where the L2 domain will be carried.

To carry the broadcast domains of multiple traditional bridges over the same
host/network port, a tagged ``vlan`` sub-interface of the port must be created
per broadcast domain. The vlan sub-interfaces would then be enslaved to the
traditional bridge, ensuring that only packets tagged with the expected VID are
associated with the expected broadcast domain.

.. code-block:: shell

   ###################
   ## vxlan vtep-ip ##
   ###################
   ip addr add 100.64.0.1/32 dev lo

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   ip link add vrf1 type vrf table 1100
   ip link set vrf1 up
   ip link add br100 type bridge
   ip link set br100 master vrf1 addrgenmode none
   ip link set br100 addr aa:bb:cc:00:00:64
   ip link add vni100 type vxlan local 100.64.0.1 dstport 4789 id 100 nolearning
   ip link set vni100 master br100 addrgenmode none
   ip link set vni100 type bridge_slave neigh_suppress on learning off
   ip link set vni100 up
   ip link set br100 up

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   ip link add vrf2 type vrf table 1200
   ip link set vrf2 up
   ip link add br200 type bridge
   ip link set br200 master vrf2 addrgenmode none
   ip link set br200 addr aa:bb:cc:00:00:c8
   ip link add vni200 type vxlan local 100.64.0.1 dstport 4789 id 200 nolearning
   ip link set vni200 master br200 addrgenmode none
   ip link set vni200 type bridge_slave neigh_suppress on learning off
   ip link set vni200 up
   ip link set br200 up

   #################
   ## ip-vrf vrf3 ##
   #################
   ip link add vrf3 type vrf table 1300
   ip link set vrf3 up

   ###############
   ## l2vni 110 ##
   ###############
   ip link add br10 type bridge
   ip link set br10 master vrf1
   ip link set br10 addr aa:bb:cc:00:00:6e
   ip addr add 10.0.10.1/24 dev br10
   ip addr add 2001:db8:0:10::1/64 dev br10
   ip link add vni110 type vxlan local 100.64.0.1 dstport 4789 id 110 nolearning
   ip link set vni110 master br10 addrgenmode none
   ip link set vni110 type bridge_slave neigh_suppress on learning off
   ip link set vni110 up
   ip link set br10 up

   ###############
   ## l2vni 220 ##
   ###############
   ip link add br20 type bridge
   ip link set br20 master vrf2
   ip link set br20 addr aa:bb:cc:00:00:dc
   ip addr add 10.0.20.1/24 dev br20
   ip addr add 2001:db8:0:20::1/64 dev br20
   ip link add vni220 type vxlan local 100.64.0.1 dstport 4789 id 220 nolearning
   ip link set vni220 master br20 addrgenmode none
   ip link set vni220 type bridge_slave neigh_suppress on learning off
   ip link set vni220 up
   ip link set br20 up

   ###############
   ## l2vni 330 ##
   ###############
   ip link add br30 type bridge
   ip link set br30 master vrf3
   ip link set br30 addr aa:bb:cc:00:01:4a
   ip addr add 10.0.30.1/24 dev br30
   ip addr add 2001:db8:0:30::1/64 dev br30
   ip link add vni330 type vxlan local 100.64.0.1 dstport 4789 id 330 nolearning
   ip link set vni330 master br30 addrgenmode none
   ip link set vni330 type bridge_slave neigh_suppress on learning off
   ip link set vni330 up
   ip link set br30 up

   ###############
   ## l2vni 440 ##
   ###############
   ip link add br40 type bridge
   ip link set br40 addr aa:bb:cc:00:01:b8
   ip addr add 10.0.40.1/24 dev br40
   ip addr add 2001:db8:0:40::1/64 dev br40
   ip link add vni440 type vxlan local 100.64.0.1 dstport 4789 id 440 nolearning
   ip link set vni440 master br40 addrgenmode none
   ip link set vni440 type bridge_slave neigh_suppress on learning off
   ip link set vni440 up
   ip link set br40 up

   ###############
   ## l2vni 550 ##
   ###############
   ip link add br50 type bridge
   ip link set br50 addrgenmode none
   ip link set br50 addr aa:bb:cc:00:02:26
   ip link add vni550 type vxlan local 100.64.0.1 dstport 4789 id 550 nolearning
   ip link set vni550 master br50 addrgenmode none
   ip link set vni550 type bridge_slave neigh_suppress on learning off
   sysctl -w net.ipv4.conf.br50.forwarding=0
   sysctl -w net.ipv6.conf.br50.forwarding=0
   ip link set vni550 up
   ip link set br50 up

   ##################
   ## create vlan subinterface of eth0 for each l2vni vlan and enslave each
   ## subinterface to the corresponding bridge
   ##################
   ip link set eth0 up
   for i in 10 20 30 40 50; do
      ip link add link eth0 name eth0.$i type vlan id $i;
      ip link set eth0.$i master br$i;
      ip link set eth0.$i up;
   done


To begin with, it creates a ``vrf`` interface named "vrf1" that is bound to the
kernel routing table with ID 1100. This will represent the IP-VRF "vrf1" which
we will later allocate an L3VNI for.

.. code-block:: shell

   ip link add vrf1 type vrf table 1100

This block creates a traditional ``bridge`` interface named "br100", binds it to
the VRF named "vrf1", disables IPv6 address autoconfiguration, and statically
defines the MAC address of "br100". This traditional bridge is used for the
L3VNI broadcast domain mapping to VRF "vrf1", i.e. "br100" is vrf1's L3-SVI.

.. code-block:: shell

   ip link add br100 type bridge
   ip link set br100 master vrf1 addrgenmode none
   ip link set br100 addr aa:bb:cc:00:00:64

Here a traditional ``vxlan`` interface is created with the name "vni100" which
uses a VTEP-IP of 100.64.0.1, carries VNI 100, and has Dynamic VTEP learning
disabled. IPv6 address autoconfiguration is disabled for "vni100", then the
interface is enslaved to "br100", ARP/ND suppression is enabled, and Dynamic
MAC Learning is disabled.

.. code-block:: shell

   ip link add vni100 type vxlan local 100.64.0.1 dstport 4789 id 100 nolearning
   ip link set vni100 master br100 addrgenmode none
   ip link set vni100 type bridge_slave neigh_suppress on learning off

This completes the necessary configuration for a VRF and L3VNI.

Here a traditional bridge named "br10" is created. We add "br10" to "vrf1" by
setting "vrf1" as the ``master`` of "br10". It is not necessary to set the SVI
MAC statically, but it is done here for consistency's sake. Since "br10" will
be used for routing, IPv4 and IPv6 addresses are also added to the SVI.

.. code-block:: shell

   ip link add br10 type bridge
   ip link set br10 master vrf1
   ip link set br10 addr aa:bb:cc:00:00:6e
   ip addr add 10.0.10.1/24 dev br10
   ip addr add 2001:db8:0:10::1/64 dev br10

If the SVI will not be used for routing, IP addresses should not be assigned to
the SVI interface and IPv4/IPv6 "forwarding" should be disabled for the SVI via
the appropriate sysctl nodes.

.. code-block:: shell

   sysctl -w net.ipv4.conf.<ifname>.forwarding=0
   sysctl -w net.ipv6.conf.<ifname>.forwarding=0

The following commands create a ``vxlan`` interface for VNI 100. Other than the
VNI, The interface settings are the same for an L2VNI as they are for an L3VNI.

.. code-block:: shell

   ip link add vni110 type vxlan local 100.64.0.1 dstport 4789 id 110 nolearning
   ip link set vni110 master br10 addrgenmode none
   ip link set vni110 type bridge_slave neigh_suppress on learning off

Finally, to limit a traditional bridge's broadcast domain to traffic matching
specific VLAN-IDs, ``vlan`` subinterfaces of a host/network port need to be
set up. This example shows the creation of a VLAN subinterface of "eth0"
matching VID 10 with the name "eth0.10". By enslaving "eth0.10" to "br10"
(instead of "eth0") we ensure that only Ethernet frames ingressing "eth0"
tagged with VID 10 will be associated with the "br10" broadcast domain.

.. code-block:: shell

      ip link add link eth0 name eth0.10 type vlan id 10
      ip link set eth0.10 master br10

If you do not want to restrict the broadcast domain by VLAN-ID, you can skip
the creation of the VLAN subinterfaces and directly enslave "eth0" to "br10".

.. code-block:: shell

      ip link set eth0 master br10

This completes the necessary configuration for an L2VNI.

.. _evpn-vlan-filtering-bridge-single-vxlan-device:

VLAN Filtering Bridge and Single VXLAN Device
---------------------------------------------

In contrast to traditional bridges, each with its own VXLAN device, an EVPN
deployment with a single VXLAN device (SVD) uses a single bridge and a single
VXLAN interface with that bridge as its master. We'll use ``100.64.0.1`` as our
local VTEP endpoint, so add that address to the ``lo`` device.

.. code-block:: shell

   ip addr replace 100.64.0.1 dev lo

Then create our root bridge and VXLAN device. These devices will service all
VNIs, both L2VNIs and L3VNIs included. The bridge must be VLAN aware, i.e.,
``vlan_filtering 1``. It's best to set no default pvid to prevent accidentally
bridging two unrelated networks.

.. code-block:: shell

   ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
   # the key setting for SVD configuration is "external"
   # "vnifilter" isn't strictly necessary but is good practice
   # see above for an explanation of "external" and "vnifilter"
   ip link add vxlan0 type vxlan dstport 4789 local 100.64.0.1 nolearning external vnifilter
   ip link set br0 addrgenmode none
   ip link set vxlan0 addrgenmode none master br0

We will also choose a unique MAC address per VTEP which will be advertised along
with each Type-2 route advertising an IP address, and each Type-5 route. This
is called the ``routermac`` and supports symmetric routing.

.. code-block:: shell

   ip link set br0 address 11:22:33:44:55:66
   ip link set vxlan0 address 11:22:33:44:55:66
   ip link set br0 up
   ip link set vxlan0 up

Lastly, the vlan_tunnel setting allows creation of a mapping between a VNI (global
identifier) and a VLAN (local identifier). To function, this requires the ``external``
setting when creating the VXLAN device.

.. code-block:: shell

   #and the last key setting for SVD here is "vlan_tunnel"
   bridge link set dev vxlan0 vlan_tunnel on neigh_suppress on learning off

And also create our vrfs.

.. code-block:: shell

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   ip link add vrf1 type vrf table 1100
   ip link set vrf1 up

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   ip link add vrf2 type vrf table 1200
   ip link set vrf2 up

   #############################
   ## ip-vrf vrf3 / no l3vni  ##
   #############################
   ip link add vrf3 type vrf table 1300
   ip link set vrf3 up

Now we perform the VLAN filtering, the VLAN-VNI binding, and L2VNI to L3VNI
bindings.

.. code-block:: shell

   #############################
   ## ip-vrf vrf1 / l3vni 100 ##
   #############################
   # Choose any arbitrary VLAN for L3VNIs, since it never leaves the device
   # as long as it doesn't collide with another VLAN. It's used solely to
   # bind into a routing table (VRF)
   # vrf1br is often called "L3SVI" (as opposed to "L2SVI", which are
   # mapped to an L2VNI and e.g. used as gateway interfaces for IRB)
   bridge vlan add dev br0 vid 1100 self
   bridge vlan add dev vxlan0 vid 1100
   bridge vni add dev vxlan0 vni 100 # add vni if using vnifilter
   bridge vlan add dev vxlan0 vid 1100 tunnel_info id 100 # map vlan to vni
   ip link add vrf1br link br0 type vlan id 1100 # create vlan on top of bridge
   ip link set vrf1br address 11:22:33:44:55:66 addrgenmode none # set L3VNI devices to routermac and no address
   ip link set vrf1br master vrf1 # bind the device to the correct VRF, no address for L3VNI

   #############################
   ## ip-vrf vrf2 / l3vni 200 ##
   #############################
   bridge vlan add dev br0 vid 1200 self
   bridge vlan add dev vxlan0 vid 1200
   bridge vni add dev vxlan0 vni 200
   bridge vlan add dev vxlan0 vid 1200 tunnel_info id 200
   ip link add vrf2br link br0 type vlan id 1200
   ip link set vrf2br address 11:22:33:44:55:66 addrgenmode none
   ip link set vrf2br master vrf2

   ###############################
   ## ip-vrf vrf3 / no l3vni    ##
   ###############################
   # vrf3 has no L3VNI, so no bridge/vxlan configuration needed

   ip link set vrf1br up
   ip link set vrf2br up

   ###############
   ## l2vni 110 ##
   ###############
   # vlan10 is often called an "L2SVI" because it's mapped to an L2VNI
   # and e.g. used as gateway interface for IRB
   bridge vlan add dev br0 vid 10 self
   bridge vlan add dev vxlan0 vid 10
   bridge vni add dev vxlan0 vni 110
   bridge vlan add dev vxlan0 vid 10 tunnel_info id 110
   ip link add vlan10 link br0 type vlan id 10
   ip link set vlan10 master vrf1 # bind L2VNI to L3VNI (vrf1)
   ip link set vlan10 addr aa:bb:cc:00:00:6e # unique MAC per L2VNI+VTEP combo (or use anycast MAC, see below)
   ip addr add 10.0.10.1/24 dev vlan10 # shared gateway IP per L2VNI, on all VTEPs
   ip addr add 2001:db8:0:10::1/64 dev vlan10
   ip link set vlan10 up

   ###############
   ## l2vni 220 ##
   ###############
   bridge vlan add dev br0 vid 20 self
   bridge vlan add dev vxlan0 vid 20
   bridge vni add dev vxlan0 vni 220
   bridge vlan add dev vxlan0 vid 20 tunnel_info id 220
   ip link add vlan20 link br0 type vlan id 20
   ip link set vlan20 master vrf2 # bind L2VNI to L3VNI (vrf2)
   ip link set vlan20 addr aa:bb:cc:00:00:dc
   ip addr add 10.0.20.1/24 dev vlan20
   ip addr add 2001:db8:0:20::1/64 dev vlan20
   ip link set vlan20 up

   ###############
   ## l2vni 330 ##
   ###############
   bridge vlan add dev br0 vid 30 self
   bridge vlan add dev vxlan0 vid 30
   bridge vni add dev vxlan0 vni 330
   bridge vlan add dev vxlan0 vid 30 tunnel_info id 330
   ip link add vlan30 link br0 type vlan id 30
   ip link set vlan30 master vrf3 # bind L2VNI to vrf3 (no L3VNI)
   ip link set vlan30 addr aa:bb:cc:00:01:4a
   ip addr add 10.0.30.1/24 dev vlan30
   ip addr add 2001:db8:0:30::1/64 dev vlan30
   ip link set vlan30 up

   ###############
   ## l2vni 440 ##
   ###############
   bridge vlan add dev br0 vid 40 self
   bridge vlan add dev vxlan0 vid 40
   bridge vni add dev vxlan0 vni 440
   bridge vlan add dev vxlan0 vid 40 tunnel_info id 440
   ip link add vlan40 link br0 type vlan id 40
   # vlan40 is not enslaved to any VRF, so it's in the default VRF
   ip link set vlan40 addr aa:bb:cc:00:01:b8
   ip addr add 10.0.40.1/24 dev vlan40
   ip addr add 2001:db8:0:40::1/64 dev vlan40
   ip link set vlan40 up

   ###############
   ## l2vni 550 ##
   ###############
   bridge vlan add dev br0 vid 50 self
   bridge vlan add dev vxlan0 vid 50
   bridge vni add dev vxlan0 vni 550
   bridge vlan add dev vxlan0 vid 50 tunnel_info id 550
   ip link add vlan50 link br0 type vlan id 50
   # vlan50 is L2-only (no routing)
   ip link set vlan50 addr aa:bb:cc:00:02:26
   # no IP address for unrouted L2VNI
   sysctl -w net.ipv4.conf.vlan50.forwarding=0
   sysctl -w net.ipv6.conf.vlan50.forwarding=0
   ip link set vlan50 up

Lastly, add your carrier device(s) to the bridge along with the needed
bridge settings. In our case, we will have one device per L2VNI which will
be akin to access ports.

.. code-block:: shell

   ###################################
   ## l2vni 110 / eth10 access port ##
   ###################################
   ip link set eth10 master br0
   bridge vlan add dev eth10 vid 10 pvid untagged

   ###################################
   ## l2vni 220 / eth20 access port ##
   ###################################
   ip link set eth20 master br0
   bridge vlan add dev eth20 vid 20 pvid untagged

   ###################################
   ## l2vni 330 / eth30 access port ##
   ###################################
   ip link set eth30 master br0
   bridge vlan add dev eth30 vid 30 pvid untagged

   ###################################
   ## l2vni 440 / eth40 access port ##
   ###################################
   ip link set eth40 master br0
   bridge vlan add dev eth40 vid 40 pvid untagged

   ###################################
   ## l2vni 550 / eth50 access port ##
   ###################################
   ip link set eth50 master br0
   bridge vlan add dev eth50 vid 50 pvid untagged

You can also use a trunk port if preferred, or any combination of trunk
and access ports.

.. code-block:: shell

   ip link set eth0 master br0
   bridge vlan add dev eth0 vid 10
   bridge vlan add dev eth0 vid 20
   bridge vlan add dev eth0 vid 30
   bridge vlan add dev eth0 vid 40
   bridge vlan add dev eth0 vid 50

This completes device configuration for a single vxlan device.

.. _evpn-anycast-gateways-single-vxlan-device:

Anycast Gateways with Single VXLAN Device
-----------------------------------------

When using anycast gateways, you can use the same MAC address across all VTEPs
for each L2VNI instead of unique MAC addresses. This simplifies configuration
and enables seamless host mobility between VTEPs. To implement anycast gateways:

1. Use the same MAC address for each L2VNI across all VTEPs in the cluster
2. Add a local FDB entry to ensure packets destined to the anycast MAC don't
   traverse the overlay

Here's how to configure L2VNIs with anycast gateways:

.. code-block:: shell

   # Create a macvlan device from L2VNI to serve as anycast gateway
   ip link add vlan10agw link vlan10 type macvlan mode private
   # Example for L2VNI 110 with anycast MAC aa:bb:cc:dd:ee:ff
   ip link set vlan10agw addr aa:bb:cc:dd:ee:ff  # same MAC on all VTEPs
   ip addr add 10.0.10.1/24 dev vlan10agw
   ip addr add 2001:db8:0:10::1/64 dev vlan10agw

   # You may set unique address(es) on the L2VNI if it needs to be reachable in the overlay
   ip addr add 10.0.0.10/32 dev vlan10
   
   # Critical: add local FDB entry to prevent anycast MAC from going over overlay
   bridge fdb add aa:bb:cc:dd:ee:ff dev br0 self local
   
   ip link set vlan10agw up

Repeat this pattern for all L2VNIs using anycast gateways. The key differences
from the non-anycast configuration are:

* For each L2VNI, create a macvlan device which uses the same MAC address across all VTEPs
* Each VTEP must have a local FDB entry for the anycast MAC
* No risk of duplicate address detection (DAD) issues

This approach is recommended for most EVPN deployments as it simplifies
configuration management and improves host mobility.

Displaying EVPN information
---------------------------

BGP EVPN NLRI (including per-neighbor ``show bgp l2vpn evpn neighbors … routes``
with optional ``json`` and ``json brief``) is documented in the BGP chapter,
:ref:`bgp`.

.. clicmd:: show evpn mac vni (1-16777215) detail [json]

   Display detailed information about MAC addresses for
   a specified VNI.

.. clicmd:: show vrf [<NAME$vrf_name|all$vrf_all>] vni [json]

   Displays VRF to L3VNI mapping. It also displays L3VNI associated
   router-mac, svi interface and vxlan interface.
   User can get that information as JSON format when ``json`` keyword
   at the end of cli is presented.

   .. code-block:: frr

      tor2# show vrf vni
      VRF                                   VNI        VxLAN IF             L3-SVI               State Rmac
      sym_1                                 9288       vxlan21              vlan210_l3           Up    21:31:36:ff:ff:20
      sym_2                                 9289       vxlan21              vlan210_l3           Up    21:31:36:ff:ff:20
      sym_3                                 9290       vxlan21              vlan210_l3           Up    21:31:36:ff:ff:20
      tor2# show vrf sym_1 vni
      VRF                                   VNI        VxLAN IF             L3-SVI               State Rmac
      sym_1                                 9288       vxlan21              vlan210_l3           Up    44:38:36:ff:ff:20

.. _evpn-srv6-l2:

SRv6 L2 EVPN (VXLAN-decoupled)
==============================

FRR can deliver L2 EVPN services over an SRv6 dataplane instead of VXLAN, as
described in :rfc:`9252` (BGP Overlay Services Based on SRv6) using the SRv6
endpoint behaviors of :rfc:`8986`. In this model an EVPN Instance (EVI) is
*decoupled* from any VXLAN device: it is anchored on a VLAN-aware Linux bridge
and a set of per-EVI SRv6 service SIDs, and EVPN routes carry those SIDs instead
of a VXLAN VNI. Binding of VLANs to an EVI follows :rfc:`7432`.

Two L2 services are supported:

* **L2 EVPN** (broadcast domain) using EVPN Type-2 (MAC/IP) and Type-3 (IMET)
  routes. Each EVI is allocated an ``End.DT2U`` SID (bridge-domain unicast
  lookup and decap) and an ``End.DT2M`` SID (BUM flooding decap).
* **SRv6 VPWS / E-Line** using EVPN Type-1 (EAD/EVI) routes, with an
  ``End.DX2`` SID per attachment circuit (point-to-point cross-connect,
  :rfc:`8214`).

The EVI id reuses the BGP VNI value space (e.g. ``10``); there is no VXLAN
netdev for an SRv6 EVI. Service SIDs are carved from the EVI's SRv6 locator
(legacy or micro-SID / uSID format) using the SRv6 SID manager, and zebra
installs the matching ``seg6local`` decap bound to the EVI's ``sr6`` interface
so decapsulated traffic is delivered into the correct bridge domain.

Encapsulation is selected per EVI: an EVI configured under
``segment-routing srv6 l2-evpn`` uses SRv6, while VXLAN EVIs are unchanged and
can coexist in the same BGP instance.

.. note::

   FRR does not create the data-path network devices. The operator must
   pre-create and enslave them (for example with ``ip link`` or ifupdown2):

   * for an EVI: the VLAN-aware bridge (``vlan_filtering`` enabled) named in
     ``evi ... bridge``, plus an ``sr6-<n>`` interface (unicast) and a
     ``bum-sr6-<n>`` interface (BUM) enslaved to that bridge;
   * for VPWS: a bridge, the attachment-circuit interface and a
     ``vpws-sr6-<name>`` interface enslaved to that bridge.

   zebra discovers these interfaces, programs the SID, MTU and encapsulation
   mode into them in place, and on teardown resets their segment list but
   leaves the interfaces in place. See :ref:`srv6-l2-evpn` for the design.

.. note::

   The Linux kernel must support ``seg6local`` ``End.DT2U``/``End.DT2M``/
   ``End.DX2``, VLAN-aware bridging and the ``sr6`` interface type with in-place
   (changelink) SID updates. These are not all available in mainline Linux.

.. note::

   SRv6 L2 EVPN is a build-time option and is **disabled by default**, because
   it depends on the out-of-tree ``sr6`` kernel interface type described above.
   Configure FRR with ``--enable-srv6-l2evpn`` to compile the SRv6 L2 EVPN and
   VPWS dataplane in; a default build does not include it (and the feature's
   topotests are skipped automatically). Once the required kernel support
   reaches mainline Linux the default may change.

Configuring SRv6 L2 EVPN
------------------------

Define an SRv6 locator in zebra, bind EVIs to it, then enable the EVIs and
VPWS instances in BGP.

.. code-block:: frr

   segment-routing
    srv6
     locators
      locator LOC-R
       prefix 2001:db8:1::/48 block-len 32 node-len 16
      exit
     exit
     l2-evpn
      l2-mtu 9000
      evi 50000 locator LOC-R bridge br10
       service-type vlan-based
       l2-encap-mode reduced
       vlan 10
      exit
     exit
    exit
   !
   router bgp 65001
    segment-routing srv6
     locator LOC-R
    exit
    address-family l2vpn evpn
     advertise-srv6-evpn
     evi 50000
      rd 65001:50000
      route-target both 65000:50000
     exit-evi
     vpws-instance V2
      vpws-id source 200 target 100
      vpws-evi 1000
      rd 65001:1000
      route-target both 65000:1000
      interface cust0-vpws sid auto bridge br-vpws
      locator LOC-R
      l2-encap-mode full
     exit-vpws-instance
    exit-address-family

The remote PE needs reachability to the locator prefix (for example a static or
IGP route to ``2001:db8:1::/48``); FRR does not synthesize per-SID underlay
routes.

zebra commands (under ``segment-routing`` / ``srv6`` / ``l2-evpn``):

.. clicmd:: l2-evpn

   Enter the SRv6 L2 EVPN configuration node.

.. clicmd:: l2-mtu (1280-9216)

   Set the MTU of the ``sr6`` tunnel interfaces. The value is applied to
   existing interfaces immediately. When unset, the kernel default is kept
   (1422 on a 1500 byte underlay). The underlay must carry the inner frame plus
   the SRv6 overhead (about 78 bytes in full mode, 54 in reduced mode).

.. clicmd:: evi (1-16777215) [locator NAME] [bridge IFNAME]

   Create an SRv6 L2 EVI and enter its configuration node. ``locator`` selects
   the SRv6 locator from which the per-EVI service SIDs are carved, and
   ``bridge`` binds the EVI to a pre-created VLAN-aware Linux bridge. Changing
   the locator of an existing EVI reallocates its service SIDs and reinstalls
   the decap routes.

.. clicmd:: service-type <vlan-based|vlan-bundle>

   Under an ``evi``, select the EVPN service interface type. ``vlan-based``
   maps a single VLAN to the EVI (Ethernet Tag 0). ``vlan-bundle`` maps several
   VLANs into one bridge domain (Ethernet Tag 0). The service type cannot be
   changed once set; delete and recreate the EVI instead.
   ``vlan-aware-bundle`` is accepted by the parser but not yet implemented.

.. clicmd:: vlan (1-4094)

   Under an ``evi``, bind a VLAN to the EVI. ``vlan-based`` allows exactly one
   VLAN.

.. clicmd:: l2-encap-mode <full|reduced>

   Under an ``evi``, select the SRv6 L2 headend encapsulation used toward remote
   SIDs. ``full`` (the default) is ``H.Encaps.L2`` and keeps the SRH;
   ``reduced`` is ``H.Encaps.L2.Red`` and places the single SID in the outer
   IPv6 destination address with no SRH. A change is applied to the existing
   ``sr6`` interfaces without re-provisioning.

BGP commands (under ``router bgp`` / ``address-family l2vpn evpn``):

.. clicmd:: advertise-srv6-evpn

   Enable advertisement of SRv6 EVIs. EVPN routes for these EVIs are originated
   with SRv6 service SIDs rather than a VXLAN VNI.

.. clicmd:: [no] neighbor A.B.C.D advertise-srv6-evpn

   Control advertisement of SRv6-based EVPN service routes (those carrying an
   ``End.DT2U``/``End.DT2M``/``End.DX2`` SID) to an individual neighbor
   (:rfc:`9252`). Enabled by default for every activated ``l2vpn evpn``
   neighbor; use the ``no`` form to suppress SRv6 service routes to that peer
   while still exchanging VXLAN EVPN routes. Per-service control is provided by
   the ``evi`` and ``vpws-instance`` configuration.

.. clicmd:: evi (1-16777215)

   Associate the BGP EVPN configuration (RD, route targets) with the SRv6 EVI of
   the same id configured in zebra. This triggers allocation of its service SIDs
   (``End.DT2U``, ``End.DT2M``) and installation of the decap routes.

.. clicmd:: exit-evi

   Leave the ``evi`` sub-mode and return to ``address-family l2vpn evpn``.

.. clicmd:: vpws-instance NAME

   Create an EVPN VPWS (E-Line) instance and enter its configuration node. It
   creates a point-to-point connection using the SRv6 ``End.DX2`` behavior.

.. clicmd:: vpws-id source (1-4294967295) target (1-4294967295)

   Under a ``vpws-instance``, set the attachment circuit identifiers
   (:rfc:`8214`). The peer PE must mirror them with ``source`` and ``target``
   swapped for the pseudowire to come up.

.. clicmd:: vpws-evi (1-16777215)

   Under a ``vpws-instance``, set the EVPN instance identifier of the service.
   It is part of the route key and must be the same on both PEs.

.. clicmd:: rd ASN:NN_OR_IP-ADDRESS:NN

   Under a ``vpws-instance`` or ``evi``, set the Route Distinguisher of the EVPN
   routes it originates. Typically each PE uses its own RD.

.. clicmd:: route-target <import|export|both> RTLIST...

   Under a ``vpws-instance`` or ``evi``, set the import and/or export Route
   Targets. Both ends of a VPWS must share a Route Target for their routes to be
   imported.

.. clicmd:: interface IFNAME [sid auto] bridge IFNAME

   Under a ``vpws-instance``, bind the customer-facing attachment circuit and
   the pre-created bridge it is enslaved to. ``sid auto`` allocates the
   ``End.DX2`` SID dynamically from the locator.

.. clicmd:: locator NAME

   Under a ``vpws-instance``, draw the ``End.DX2`` SID from this SRv6 locator
   instead of the BGP-instance-wide locator. ``no locator`` reverts to the
   instance-wide locator.

.. clicmd:: l2-encap-mode <full|reduced>

   Under a ``vpws-instance``, select the SRv6 L2 headend encapsulation toward the
   peer ``End.DX2`` SID. Same semantics as the per-EVI command; default ``full``.

.. clicmd:: exit-vpws-instance

   Leave the ``vpws-instance`` sub-mode and return to
   ``address-family l2vpn evpn``.

Symmetric IRB over SRv6
-----------------------

An EVI bound to a VRF (``vrf VRF`` under the ``evi``) routes between bridge
domains with symmetric IRB. Each Type-2 route carries both the per-EVI
``End.DT2U`` SID and the per-VRF ``End.DT46`` SID, and ``advertise ipv4|ipv6
unicast`` in the VRF's ``address-family l2vpn evpn`` originates the VRF's
prefixes as Type-5 routes carrying the same ``End.DT46`` SID.

Remote Type-2 host routes are imported into the VRF by the ``route-target
import`` of the VRF's ``address-family l2vpn evpn``. Remote Type-5 routes that
carry an SRv6 L3 service TLV are handled as VPN routes: they are installed in
the VPN RIB and reach the VRF through the VPN-to-VRF leak. Enable the leak in
each address-family with ``import vpn`` and the same route target, otherwise
only the host routes are installed in the VRF and a remote subnet, or a remote
SVI address, is unreachable.

.. code-block:: frr

   router bgp 65001 vrf VRF-A
    sid vpn per-vrf export auto
    address-family ipv4 unicast
     redistribute connected
     import vpn
     rt vpn import 65001:200
    exit-address-family
    address-family ipv6 unicast
     redistribute connected
     import vpn
     rt vpn import 65001:200
    exit-address-family
    address-family l2vpn evpn
     advertise ipv4 unicast
     advertise ipv6 unicast
     route-target import 65001:200
     route-target export 65001:200
    exit-address-family

Displaying SRv6 L2 EVPN information
-----------------------------------

.. clicmd:: show evpn evi [detail] [json]

   Display the SRv6 EVIs known to zebra. ``detail`` adds per-EVI detail and
   ``json`` emits JSON.

.. clicmd:: show segment-routing srv6 sid

   The per-EVI ``End.DT2U``/``End.DT2M`` and per-VPWS ``End.DX2`` SIDs are
   listed with their EVI context.

.. clicmd:: show bgp l2vpn evpn srv6

   Display the EVPN routes carrying SRv6 service SIDs, as advertised and
   received by bgpd.

.. clicmd:: show bgp l2vpn evpn vpws [NAME]

   Display VPWS instance state: EVI, attachment circuit, local and peer
   ``End.DX2`` SIDs, locator, AC-IDs, RD and route targets.

.. clicmd:: show bgp segment-routing srv6 [evpn]

   Display the BGP SRv6 SID and locator state, including the SRv6 EVPN
   information for these EVIs.
