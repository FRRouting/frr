#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Aviz Networks
#
"""
Shared helpers for the SRv6 L2 EVPN topotests.

Kernel-capability probing and kernel-state inspection for the SRv6 L2 EVPN
suites live here so the individual test modules do not run `ip` / `subprocess`
in the host root namespace at pytest-collection time.  Collection-time host
probes needed root, were Linux-only, and leaked throwaway netdevs if pytest was
interrupted.  Every probe here runs INSIDE a router namespace via
`router.run(...)`, called from each suite's `setup_module()` after the topology
is up, so a throwaway probe netdev lives (and dies) with the router namespace
and never touches the host.
"""

import os

# Placeholder SID handed to a probe netdev; never forwarded.
_SR6_PROBE_SID = "2001:db8:5262::1"


def srv6_l2evpn_build_enabled(override_env="SRV6_L2EVPN_BUILD", frrdir=None):
    """Return True if FRR was built with --enable-srv6-l2evpn.

    The SRv6 L2 EVPN dataplane requires an out-of-tree sr6 kernel UAPI, so it is
    an opt-in configure option that defaults OFF.  A default (feature-disabled)
    build has no SRv6 L2 EVPN CLI or datapath, so the suite must SKIP rather
    than error out when it loads an frr.conf full of commands the daemons do not
    know (the same reason the RPKI suites skip without --enable-rpki).

    Delegate to topotest.frr_configured_with(), which reads the configure args
    FRR embeds in its version banner from `bgpd -v` / `zebra -v` -- the daemons,
    not vtysh, carry the -v/--version option -- so this works before any daemon
    is started.  frr_configured_with() returns None when the configure args
    cannot be read; that is deliberately NOT treated as disabled, so an
    indeterminate probe runs the suite instead of silently skipping it.
    `SRV6_L2EVPN_BUILD=0/1` overrides the auto-detect if ever needed.
    """
    env = os.environ.get(override_env)
    if env is not None:
        return env not in ("0", "", "no", "false")

    from lib import topotest  # local import to avoid a load-time cycle

    return topotest.frr_configured_with("srv6-l2evpn", frrdir) is not False


def sr6_kernel_supported(router, override_env="SR6_SUPPORTED"):
    """Return True if `router`'s kernel recognises the 'sr6' netdev type.

    End.DT2U/DT2M/DX2 forwarding needs an 'sr6' netdev that is not in mainline
    Linux.  Probe with a bare `ip link add type sr6` inside the router
    namespace: the kernel rejects it because sr6 needs a segment list, but that
    rejection still proves the type is RECOGNISED, so treat it as supported.
    Only an "unknown device type" (stock kernel) means unsupported.
    `SR6_SUPPORTED=0/1` overrides the auto-detect if ever needed.
    """
    env = os.environ.get(override_env)
    if env is not None:
        return env not in ("0", "", "no", "false")

    probe = "sr6probe"
    out = router.run("ip link add name %s type sr6 2>&1" % probe)
    router.run("ip link del %s 2>/dev/null" % probe)
    low = (out or "").lower()
    # No output -> the netdev was created (type recognised) -> supported.  A
    # recognised type with our minimal (segless) args is still rejected, but
    # that error text is not "unknown"/"not supported"; only a stock kernel
    # that lacks sr6 reports an unknown/unsupported link type.
    if low.strip() == "":
        return True
    return not ("unknown" in low or "not supported" in low)


def sr6_reprogram_supported(router, override_env="SR6_REPROGRAM"):
    """Return True if `router`'s sr6 driver accepts an in-place segs rewrite.

    Operator-owned sr6 model: the operator pre-creates the sr6 netdev with a
    placeholder SID and zebra rewrites it in place (RTM_SETLINK / IFLA_SR6_SRH
    changelink) with the dynamically-allocated End.DT2U/DT2M/DX2 SID.  Some sr6
    drivers accept `segs` only at create time and reject the in-place change
    with EOPNOTSUPP; without the kernel patch that adds changelink support the
    netdev keeps the placeholder SID and L2 *encap* cannot work.  Probe once so
    the forwarding tests SKIP (not fail) there.  `SR6_REPROGRAM=0/1` overrides.
    """
    env = os.environ.get(override_env)
    if env is not None:
        return env not in ("0", "", "no", "false")
    if not sr6_kernel_supported(router):
        return False

    dev = "sr6repr"
    add = router.run(
        "ip link add name %s type sr6 mode full segs %s 2>&1" % (dev, _SR6_PROBE_SID)
    )
    if (add or "").strip() != "":
        # create itself failed -> cannot probe the in-place rewrite
        router.run("ip link del %s 2>/dev/null" % dev)
        return False
    chg = router.run(
        "ip link set %s type sr6 mode full segs 2001:db8::2 2>&1" % dev
    )
    router.run("ip link del %s 2>/dev/null" % dev)
    # An empty result means the in-place segs rewrite was accepted.
    return (chg or "").strip() == ""


def ipv6_routes(router):
    """Return `ip -6 route show` text from inside the router namespace.

    End.DX2 decap is netlink-direct (never enters the zebra RIB), so some
    kernel-state checks cannot use vtysh and must read the kernel route table;
    doing it through this helper keeps the raw `ip` call out of the test bodies.
    """
    return router.run("ip -6 route show")


def l2dev_decap_devices(router, behavior, include_prefix=None, exclude_prefix=None):
    """Set of l2dev decap netdev names in `router`'s kernel for `behavior`.

    `behavior` is a seg6local behavior string as `ip -6 route` prints it, e.g.
    "End.DT2U".  Optionally restrict to names starting with `include_prefix`
    and/or drop names starting with `exclude_prefix` (e.g. include "sr6-" but
    exclude the "bum-sr6-"/"vpws-sr6-" ports).
    """
    devs = set()
    for ln in ipv6_routes(router).splitlines():
        if behavior not in ln:
            continue
        toks = ln.split()
        if "l2dev" not in toks:
            continue
        name = toks[toks.index("l2dev") + 1]
        if include_prefix and not name.startswith(include_prefix):
            continue
        if exclude_prefix and name.startswith(exclude_prefix):
            continue
        devs.add(name)
    return devs
