# BGP YANG Northbound — Key Design Freeze

Date: 2026-07-21

## Instance identity

BGP instances map to `frr-routing` control-plane-protocol list entries:

```
/frr-routing:routing/control-plane-protocols/control-plane-protocol
  [type='frr-bgp:bgp' | 'frr-bgp:bgp-view'][name='NAME'][vrf='VRF']
    /frr-bgp:bgp
      /global/...
```

| CLI | `type` key | `name` key | `vrf` key | `instance-type-view` |
|-----|------------|------------|-----------|----------------------|
| `router bgp AS` | `frr-bgp:bgp` | `default` (or `VRF_DEFAULT_NAME`) | `default` | false |
| `router bgp AS vrf NAME` | `frr-bgp:bgp` | NAME | NAME | false |
| `router bgp AS view NAME` | `frr-bgp:bgp-view` | NAME | `default` | true |

A BGP view always operates in the `default` VRF; the `frr-bgp:bgp-view`
identity (derived from `frr-bgp:bgp`) discriminates views from VRF and default
instances in the `control-plane-protocol` list key without colliding with a
VRF named `view` or with the default instance (`router bgp AS view default`).

Mandatory leaf: `/frr-bgp:bgp/global/local-as` (set on create with the AS).

Optional on create: `/global/as-notation`, `/global/instance-type-view`.

## Neighbor lists

| Kind | List key | XPath under `/frr-bgp:bgp` |
|------|----------|----------------------------|
| Numbered | `remote-address` | `neighbors/neighbor` |
| Unnumbered | `interface` | `neighbors/unnumbered-neighbor` |
| Peer-group | `peer-group-name` | `peer-groups/peer-group` |

## AFI/SAFI

Keyed list `afi-safis/afi-safi[afi-safi-name]` using `frr-routing` AFI/SAFI identities (`ipv4-unicast`, `l2vpn-evpn`, `link-state`, …).

## Optional modules

| Module | When registered |
|--------|-----------------|
| `frr-bgp` | Always (core) |
| `frr-bgp-route-map` | Already registered |
| `frr-bgp-filter` | With filter conversion |
| `frr-bgp-rpki` | With RPKI conversion |
| `frr-bgp-vnc` | Only if `--enable-vnc`; enable YANG feature `vnc` |

## Inheritance rule

YANG stores **explicit** peer/peer-group configuration only. Runtime inherit/override remains in existing `PEER_FLAG_*` / peer-group C APIs. `cli_show` must suppress inherited values like today's `bgp_config_write_peer`.

## bgpyang WIP note

`remotes/bgpyang/*` uses module name `frr-bgpd` and leaf `is-view`. Master schemas use **`frr-bgp`** and **`instance-type-view`**. Do not copy WIP XPaths verbatim; adapt helpers to master YANG.

## Config CLI conversion status (2026-07-22)

Daemon-local NB **configuration** CLI conversion for BGP is effectively
complete for vertical slices covered by this effort (globals, neighbors,
AFI/SAFI, filters, RPKI, interface MPLS, VNC when enabled, SNMP trap knobs).

Inventory: regenerate `yang/BGP_YANG_CLI_GAP.{csv,md}` with
`python3 yang/tools/extract_bgp_cli_config.py`. Prefer the
**CONVERTED** / **INTENTIONAL** columns over older MISSING heuristics —
commands defined with `DEFUN_YANG` / `DEFPY_YANG` are already on NB even
when path matching was wrong.

**Intentionally left classic**

- `exit-address-family` (node exit)
- Hidden `bgp local-mac`
- EVPN test helpers (`evpnrt5`, `test_es_*`)
- `rpki reset` (operational reset in RPKI config mode, not NB config)
- Debug / show / clear / dump (out of scope)

**Follow-ups (not blocking “config done”)**

- Dual-path classic `config_write` largely replaced by YANG `cli_show`
  (RPKI, daemon-wide `/frr-bgp:bgp-daemon`, filter lists, VNC, BMP, and
  per-instance dump via `bgp_nb_cli_show_instance` with peer AF injected
  inside address-family frames; orphaned classic AF/peer writers removed)
- Ops (debug/show/clear) remain classic by design
- Do not YANG-convert `rpki reset` as configuration
- Remaining classic writers: dump/debug (and other ops)
