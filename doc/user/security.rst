.. SPDX-License-Identifier: CC-BY-4.0 OR ISC OR GPL-2.0-or-later

.. _secure_deploy:

**********************
Securely deploying FRR
**********************

Fundamental expectations and limitations
========================================

Before even beginning to consider an FRR production deployment, all users are
strongly advised to familiarize themselves in particular with the limitations
noted in the following sections.


Build updatable systems
-----------------------

FRRouting will, like most software, occasionally receive important security
upgrades.  If a deployment is required to meet some availability standard, it
is paramount to use redundancy mechanisms that allow taking individual systems
out of operation for updates.  The location this is hardest to execute on is
frequently BGP peerings on the open internet (DFZ, default-free zone).  A
setup built with a single exterior BGP session is a system that will repeatedly
become unavailable short windows of time, when upgrades must be installed.

Note that you are also expected to keep your operating system and libraries
up to date.  This will require full system reboots for kernel updates.


Supported versions & security updates
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The following versions of FRR can be expected to receive all relevant security
updates in a timely manner:

* the 4 most recent stable release base versions (e.g. ``X.Y``)

Security releases are built on top of the stable branch for each such version
and will include all accumulated fixes on that stable branch.  They also use
regular stable release version numbering.  Since there are generally 3 such
versions released per year, this amounts to an upgrade window of a year plus a
few months.  We recommend upgrading FRR no less than every 3 stable base
versions.

Linux distributions packaging and shipping FRR may have their own security
policy.  If using these packages, please refer to the distribution's
information regarding support and security updates.


Principle of minimum exposure
-----------------------------

Never run more components than necessary, whether in FRR or in the larger
system.  In particular, all FRR protocol daemons not in active use should be
disabled.  The same applies to unused interfaces (e.g. SNMP, gRPC).


Administrative domain concept
-----------------------------

The administrative domain ("AD") is a fundamental design block of network
security.  Most protocols are designed either for use within the same AD, or
use across the boundary between ADs.  The former will generally lack the
capabilities necessary to deliver security properties suitable for the boundary
between ADs.  Never use them across such a boundary.


Unsupported components
----------------------

The following two protocol daemons are considered _alpha_ quality in FRRouting
and should not be used productively:

* ``nhrpd`` (NHRP)
* ``eigrpd`` (EIGRP)
* ``sharpd`` (testing-only helper daemon)

All reports of security vulnerabilities on these daemons are considered
invalid.


Privilege levels in FRR
=======================

Kernel interface
----------------

The operating system kernel interfaces used/provided by ``zebra``, e.g.
netlink, route sockets, FPM, etc. are considered fully trusted.  Any access to
any of these interfaces is considered equivalent to ``root``.  This also
applies to other dataplane interfaces and the BFD control sockets.

If any of these interfaces is extended beyond the natural security boundary
provided by UNIX sockets and permissions, they must be strongly protected
against tampering.  This applies even when using ``::1``/``127.0.0.1``, since
any local user can connect to them.


FRR user
--------

The ``frr`` user and group (name may differ on your system) is the local
system user the FRR daemons run under, except for ``watchfrr``.  The ``frr``
user must be considered a privileged system user.  Any access to either the
user or group will always allow breaking the network configuration, and likely
allows gaining access to the ``root`` user.

**Never build access paths (e.g. sudo) to the** ``frr`` **user, or add users to
the** ``frr`` **group.**
This is a configuration error in all cases and security issues resulting from
doing so are considered fully invalid.  UNIX access permissions should be
resolved by using the ``frrvty`` group.

Concrete escalation paths that allow gaining ``root`` privileges from the
``frr`` user or group are considered low-severity security issues.  Note that
``watchfrr`` always runs as ``root`` since it starts the other daemons with
full initial privileges.


VTY and configuration
---------------------

The highest privilege level intended to be accessible to users is
VTY/configuration access.  This includes:

* write access to ``/etc/frr`` (or wherever the configuration files are
  located)
* system users that are members of the ``frrvty`` group
* system users able to execute ``vtysh`` to gain an interactive shell
  (generally the same as ``frrvty`` group members)
* write access to any YANG-based or NETCONF related interface
* write access through the SNMP, gRPC or other similar plugins
* users that can successfully authenticate on the deprecated telnet
  interfaces (tcp ports 2600+)
* access to the OSPF API

.. warning:: The **telnet interfaces are deprecated** and, if absolutely
   necessary to have available, should always be bound to 127.0.0.1 or ::1.

.. warning:: The current **PAM support in** ``vtysh`` **is deprecated** and
   should not be used.  It never functioned correctly since PAM is designed to
   be invoked as ``root``, but ``vtysh`` is not intended to be installed
   suid-root.  Any access restriction enforced through nothing other than PAM
   must be considered broken open.

Having access to VTY and configuration allows tampering with the system's
network configuration, making it unreachable at will, and in almost all cases
allows taking down other components in the administrative domain's network by
e.g. overloading them with garbage routing data.  The protocols used within
the same AD are not built to withstand this.

As a result of this, Denial-of-Service type attacks from this level are not
considered security vulnerabilities.  The same effect can likely be achieved
with a malicious configuration.

Vulnerabilities that allow escalation from this level to the ``frr`` user (or
``root``) are considered low-severity security vulnerabilities.  This is due
to this level of access already giving quite destructive capabilities in
itself.

.. note:: The read-only VTY access limitation mechanism ("enable" password)
   should be used if appropriate.  However, it is functionally also equivalent
   to being able to disrupt the system (e.g. by exhausting CPU resources
   through repeatedly issuing expensive read commands.)

   It is currently considered the same privilege level.

   If read-only VTY access is extended to lower-trust users, it is highly
   recommended to place a wrapper in front of it that rate limits and filters
   commands.


Same administrative domain
--------------------------

The following routing protocols implemented in FRR should only be used within
the same administrative domain, i.e. between trusted systems:

* ``ripngd`` (RIPng), ``ripd`` (RIP)
* ``ospf6d`` (OSPFv3), ``ospfd`` (OSPFv2)
* ``isisd`` (IS-IS)
* ``babeld`` (BABEL)
* ``pathd`` (PCE)
* ``ldpd`` (LDP)

This also applies to the following BGP SAFIs and protocols:

* BGP VNC

  * it is recommended to disable BGP VNC at build time if it won't be used

* BGP EVPN
* BGP Flowspec
* BGP Link-State
* RPKI router to cache/validator protocol
* BMP

Since these protocols are not generally designed to be resistant to malicious
participants, all access to them should still be considered equivalent to being
capable of Denial-of-Service attacks.  Most of them also (by design) lack
the ability to apply proper filtering to routing data.  The concept of route
hijacking is considered wholly inapplicable except if strong filtering is
expressly designed into the protocol (e.g. BABEL).

Security issues in these protocols that allow some kind of escalation to code
execution on another system are still only considered low severity security
issues.

Some of the BGP SAFIs listed above (e.g. Flowspec) are sometimes used across
administrative domain boundaries.  With appropriate filters and settings, this
may be secure "enough" to operate, but it is currently advised against.

The following two daemons operate only locally but are for the sake of
completeness included in this category:

* ``pbrd`` (policy-based routing)
* ``staticd`` (static routes)


Access control
^^^^^^^^^^^^^^

All Same-AD protocols must always be used with a configuration that prevents
unauthorized network interactions.  Any one of the following mechanisms is
suitable in this regard:

* cryptographic hash based protocol authentication methods, if they exist in
  the protocol in question

  * it is recommended to additionally configure firewalling as described in
    the next bullet point.  Maliciously injected traffic, especially with
    spoofed source addresses, can otherwise result in excessive CPU usage for
    cryptographic hash calculations.

* IP firewalling to ensure IP addresses used on routing infrastructure links
  cannot be spoofed from other network locations.

  * when configuring such firewall rules, note that most of these protocols use
    multicast for discovery, with ``224.0.0.…`` or ``ff02::…`` addresses.
    These multicast groups must be allowed in firewall configuration, and are
    "naturally" secure as they are link-scoped multicast.

* network segmentation (e.g. physically inaccessible links, tightly controlled
  VLANs) when combined with link-scoped protocol operation.  The following
  protocols are natively "link-scoped":

  * OSPFv3 (IPv6 link-local addresses)
  * IS-IS (non-routable, non-IP Ethernet transport)

.. warning:: Links carrying routing protocols should always be kept strictly
   separate from links attaching any end hosts.  If it is necessary to enable
   some routing protocols on host-facing interface, make use of ``passive``
   options where they exist.


Cross administrative domain
---------------------------

The following routing protocols are designed and implemented for use across
administrative and trust boundaries:

* ``bgpd`` (BGP)

  * excluding SAFIs: VNC, EVPN, Flowspec, and Link-State
  * excluding BMP

* ``bfdd`` (BFD)
* ``pimd`` (PIM-SM, MSDP)

When deploying these protocols, general security considerations for routing
protocols must be followed.  In particular:

* `BCP 194 <https://tools.ietf.org/html/bcp194/>`_
  (`RFC-7454 <https://tools.ietf.org/html/rfc7454/>`_): BGP Operations and
  Security

  * note that this document specifically recommends installing filters to
    prevent non-peers from reaching the BGP TCP port (179)

* for BGP peerings in the default-free zone, BGP RPKI should be deployed and
  validated.  Additionally, the following FRR features should be used:

  * eBGP Policy required (:clicmd:`bgp ebgp-requires-policy`)
  * Session roles (:clicmd:`neighbor PEER local-role LOCAL-ROLE [strict-mode]`)
  * Prefix limit (:clicmd:`neighbor PEER maximum-prefix NUMBER [force]`)
  * set up per-peer policies to accept only routes you expect to see from them

Similar considerations apply to BFD sessions related to BGP sessions.  Further
information and resources regarding DFZ peering security can be found in public
operator resources like the `MANRS (Mutually Agreed Norms for Routing Security)
initiative <https://manrs.org/>`_, e.g.
https://docs.manrs.org/docs/network-guide/filtering/.

Due to the complexity of multicast routing, operators running PIM are expected
to have sufficient background to appropriately secure their systems;  no
specific recommendations can be given here.


Untrusted link-local protocols
------------------------------

The following components are built for the specific deployment intent of
interfacing with untrusted end hosts, but limited to the immediately attached
IP network:

* ``pimd`` (MLD, IGMP)
* ``zebra`` (IPv6 Router Advertisements)
* ``vrrpd`` (VRRP)

Where possible, it is strongly advised to configure packet filters to prevent
unintended hosts from interacting with these protocols.  In particular, for
IPv6, most use of these protocols should rely on and be limited to link-local
addresses.
