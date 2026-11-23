.. _bgp-yang-conversion:

===================
BGP YANG Northbound
===================

This document summarizes the key design choices for the ``bgpd`` YANG
northbound configuration model and CLI conversion.

Instance Identity
=================

BGP instances map to ``frr-routing`` ``control-plane-protocol`` list entries::

   /frr-routing:routing/control-plane-protocols/control-plane-protocol
     [type='frr-bgp:bgp' | 'frr-bgp:bgp-view'][name='NAME'][vrf='VRF']
       /frr-bgp:bgp
         /global/...

.. list-table::
   :header-rows: 1

   * - CLI
     - ``type`` key
     - ``name`` key
     - ``vrf`` key
     - ``instance-type-view``
   * - ``router bgp AS``
     - ``frr-bgp:bgp``
     - ``default`` (``VRF_DEFAULT_NAME``)
     - ``default``
     - ``false``
   * - ``router bgp AS vrf NAME``
     - ``frr-bgp:bgp``
     - ``NAME``
     - ``NAME``
     - ``false``
   * - ``router bgp AS view NAME``
     - ``frr-bgp:bgp-view``
     - ``NAME``
     - ``default``
     - ``true``

A BGP view always operates in the ``default`` VRF. The ``frr-bgp:bgp-view``
identity (derived from ``frr-bgp:bgp``) discriminates views from VRF and
default instances in the ``control-plane-protocol`` list key without colliding
with a VRF named ``view`` or with the default instance
(``router bgp AS view default``).

- Mandatory leaf on create: ``/frr-bgp:bgp/global/local-as``.
- Optional leaves on create: ``/global/as-notation``,
  ``/global/instance-type-view``.

Neighbor Lists
==============

.. list-table::
   :header-rows: 1

   * - Kind
     - List key
     - XPath under ``/frr-bgp:bgp``
   * - Numbered
     - ``remote-address``
     - ``neighbors/neighbor``
   * - Unnumbered
     - ``interface``
     - ``neighbors/unnumbered-neighbor``
   * - Peer-group
     - ``peer-group-name``
     - ``peer-groups/peer-group``

AFI/SAFI
========

Keyed list ``afi-safis/afi-safi[afi-safi-name]`` using ``frr-routing``
AFI/SAFI identities (``ipv4-unicast``, ``l2vpn-evpn``, ``link-state``, etc.).
The per-family containers inside ``afi-safi`` are ``presence`` containers so
libyang does not materialize and auto-delete 16 non-matching ``when``-gated
subtrees on every candidate validation.

Modules
=======

.. list-table::
   :header-rows: 1

   * - Module
     - When registered
   * - ``frr-bgp``
     - Always (core)
   * - ``frr-bgp-route-map``
     - Always (route-map match/set)
   * - ``frr-bgp-filter``
     - Always (community, extcommunity, large-community, AS-path lists)
   * - ``frr-bgp-rpki``
     - When ``bgpd_rpki`` module is loaded
   * - ``frr-bgp-vnc``
     - Only if built with ``--enable-vnc`` (enables YANG feature ``vnc``)

Inheritance and Validation Rules
================================

- **Explicit configuration only**: YANG stores explicit peer and peer-group
  configuration. Runtime inherit/override remains in the existing
  ``PEER_FLAG_*`` and peer-group C APIs, and ``cli_show`` suppresses inherited
  values to match classic ``show running-config``.
- **Candidate-only validation**: ``NB_EV_VALIDATE`` callbacks validate purely
  against the candidate YANG tree (using the helpers in
  ``bgpd/bgp_nb_candidate.h``) rather than reading live ``struct bgp`` /
  ``struct peer`` state, so batch commits and initial config loads validate
  consistently. The few checks that depend on zebra/kernel operational state
  (such as zebra-learned L3VNI membership or local interface addresses) are
  explicitly annotated ``RUNTIME-STATE``.
- **Reload-safe constraints**: Setting ``ip-transparent`` without the
  neighbor's own ``update-source`` is rejected in validation. A peer-group
  ``update-source`` does not satisfy that check. Removing ``update-source``
  while ``ip-transparent`` stays set is accepted, matching the classic CLI,
  which only requires ``update-source`` when ``ip-transparent`` is turned on.
  ``cli_show`` omits the ``ip-transparent`` line while the neighbor has no
  ``update-source`` of its own. Classic ``show running-config`` prints it,
  but reloading that line fails. With whole-batch rejection that failure
  would take the whole ``router bgp`` block with it. After a save and reload
  the flag is off either way. Typing ``neighbor X ip-transparent`` again
  without ``update-source`` prints ``% Missing update-source``, as classic
  does.
- **CLI shorthands**: ``bgp default <afi-safi>`` writes an explicit
  ``enabled`` leaf for each implicit peer (``bgp_cli_pin_default_af_peers``).
  ``bgp default dynamic-capability``, ``link-local-capability``, and
  ``software-version-capability`` pin the previous value on peers that have
  no leaf of their own (``bgp_cli_pin_default_cap_peers``). A neighbor
  created while a default is on is given that leaf then, including one
  that is not running yet. When a default is turned off, members that
  hold the capability as their own setting keep it. A false leaf on a
  member is removed, so a cleared override follows the group.
  ``no neighbor ... capability dynamic`` or ``software-version`` on a
  member stores false while that default is on, and destroys the leaf
  while it is off.
  ``addpath-tx-bestpath-per-AS`` writes ``deterministic-med``. A
  ``remote-as`` change that makes a peer non-iBGP removes its
  ``route-reflector-client`` leaves, as ``peer_as_change()`` clears the flag
  (``bgp_cli_drop_rr_client_on_as_change``); a peer-group's remote-as does
  the same for the members that follow it. Binding a member to a peer-group
  whose numeric remote-as is not iBGP drops it too, so the leaf and the bind
  load in one batch. Classic leaves the flag set on that path.
  ``neighbor X remote-as`` on a
  neighbor that already exists sets ``remote-as-explicit``, which decides
  whether a later peer-group bind or group remote-as replaces the member's
  AS. A client that is not the CLI has to write those leaves itself. A leaf created only in
  ``APPLY`` does not survive the commit, because the running tree is replaced
  by the candidate. The runtime check in ``bgpd/bgp_addpath.c`` remains a
  backstop for per-AS addpath.
- **APPLY cannot reject a commit**: ``nb_candidate_commit_apply()`` ignores
  the apply result and replaces the running tree with the candidate.
  Constraints belong in validation. A peer-group bind that fails after those
  checks is logged.
- **``show configuration running|candidate``** prints each BGP instance
  through the same ordered writer as ``show running-config``
  (``cli_show_subtree`` on the ``bgp`` node). With ``with-defaults`` it uses
  the generic schema-order walk, which is informational only. It is not a
  loadable configuration: address-family blocks can appear before
  neighbors, and ``no bgp graceful-restart disable-eor`` can be printed at
  the wrong node.

Commands Intentionally Left Classic
===================================

- ``exit-address-family`` (CLI node exit)
- Hidden ``bgp local-mac``
- EVPN test helpers (``evpnrt5``, ``test_es_*``)
- ``rpki reset`` (operational reset, not configuration)
- Operational ``show``, ``clear``, ``debug``, and ``dump`` commands
