#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Usage: frr_babeltrace.py trace_path

FRR pushes data into lttng tracepoints in the least overhead way possible
i.e. as binary-data/crf_arrays. These traces need to be converted into pretty
strings for easy greping etc. This script is a babeltrace python plugin for
that pretty printing.

Copyright (C) 2021  NVIDIA Corporation
Anuradha Karuppiah
"""

import datetime
import ipaddress
import os
import socket
import sys

import babeltrace


########################### common parsers - start ############################


def print_location_gr_deferral_timer_start(field_val):
    if field_val == 1:
        return "Tier 1 deferral timer start"
    elif field_val == 2:
        return "Tier 2 deferral timer start"


def print_location_gr_eors(field_val):
    if field_val == 1:
        return "Check all EORs"
    elif field_val == 2:
        return "All dir conn EORs rcvd"
    elif field_val == 3:
        return "All multihop EORs NOT rcvd"
    elif field_val == 4:
        return "All EORs rcvd"
    elif field_val == 5:
        return "No multihop EORs pending"
    elif field_val == 6:
        return "EOR rcvd,check path select"
    elif field_val == 7:
        return "Do deferred path selection"


def print_location_gr_eor_peer(field_val):
    if field_val == 1:
        return "EOR awaited from"
    elif field_val == 2:
        return "EOR ignore"
    elif field_val == 3:
        return "Multihop EOR awaited"
    elif field_val == 4:
        return "Ignore EOR rcvd after tier1 expiry"
    elif field_val == 5:
        return "Dir conn EOR awaited"


def print_ip_addr(field_val):
    """
    pretty print "struct ipaddr"
    """
    if field_val[0] == socket.AF_INET:
        addr = [str(fv) for fv in field_val[4:8]]
        return str(ipaddress.IPv4Address(".".join(addr)))

    if field_val[0] == socket.AF_INET6:
        tmp = "".join("%02x" % fb for fb in field_val[4:])
        addr = []
        while tmp:
            addr.append(tmp[:4])
            tmp = tmp[4:]
        addr = ":".join(addr)
        return str(ipaddress.IPv6Address(addr))

    if not field_val[0]:
        return ""

    return field_val


def print_prefix_addr(field_val):
    """
    pretty print "struct prefix"
    """
    if field_val[0] == socket.AF_INET:
        addr = [str(fv) for fv in field_val[8:12]]
        return str(ipaddress.IPv4Address(".".join(addr)))

    if field_val[0] == socket.AF_INET6:
        tmp = "".join("%02x" % fb for fb in field_val[8:24])
        addr = []
        while tmp:
            addr.append(tmp[:4])
            tmp = tmp[4:]
        addr = ":".join(addr)
        return str(ipaddress.IPv6Address(addr))

    if not field_val[0]:
        return ""

    return str(field_val)


def print_mac(field_val):
    """
    pretty print "u8 mac[6]"
    """
    return ":".join("%02x" % fb for fb in field_val)


def print_net_ipv4_addr(field_val):
    """
    pretty print ctf_integer_network ipv4
    """
    return str(ipaddress.IPv4Address(field_val))


def print_net_ipv6_addr(field_val):
    """
    pretty print ctf_array/ctf_integer_network ipv6 (struct in6_addr)
    """
    if isinstance(field_val, (list, tuple)):
        # If it's a list/tuple of bytes (from ctf_array)
        if len(field_val) == 16:
            ipv6_bytes = bytes(field_val)
            return str(ipaddress.IPv6Address(ipv6_bytes))
    else:
        # If it's already in a format that IPv6Address can handle
        try:
            return str(ipaddress.IPv6Address(field_val))
        except:
            pass
    return str(field_val)


def zebra_route_string(proto_val):
    # Mapping based on upstream route_types.txt order
    # Note: ZEBRA_ROUTE_NHG appears first in route_info array but enum order
    # follows route_types.txt. Using canonical names from route_types.txt.
    zebra_routes = {
        0: "system",  # ZEBRA_ROUTE_SYSTEM
        1: "kernel",  # ZEBRA_ROUTE_KERNEL
        2: "connected",  # ZEBRA_ROUTE_CONNECT
        3: "local",  # ZEBRA_ROUTE_LOCAL
        4: "static",  # ZEBRA_ROUTE_STATIC
        5: "rip",  # ZEBRA_ROUTE_RIP
        6: "ripng",  # ZEBRA_ROUTE_RIPNG
        7: "ospf",  # ZEBRA_ROUTE_OSPF
        8: "ospf6",  # ZEBRA_ROUTE_OSPF6
        9: "isis",  # ZEBRA_ROUTE_ISIS
        10: "bgp",  # ZEBRA_ROUTE_BGP
        11: "pim",  # ZEBRA_ROUTE_PIM
        12: "eigrp",  # ZEBRA_ROUTE_EIGRP
        13: "nhrp",  # ZEBRA_ROUTE_NHRP
        14: "hsls",  # ZEBRA_ROUTE_HSLS
        15: "olsr",  # ZEBRA_ROUTE_OLSR
        16: "table",  # ZEBRA_ROUTE_TABLE
        17: "ldp",  # ZEBRA_ROUTE_LDP
        18: "vnc",  # ZEBRA_ROUTE_VNC
        19: "vnc-direct",  # ZEBRA_ROUTE_VNC_DIRECT
        20: "vnc-rn",  # ZEBRA_ROUTE_VNC_DIRECT_RH
        21: "bgp-direct",  # ZEBRA_ROUTE_BGP_DIRECT
        22: "bgp-direct-to-nve-groups",  # ZEBRA_ROUTE_BGP_DIRECT_EXT
        23: "babel",  # ZEBRA_ROUTE_BABEL
        24: "sharp",  # ZEBRA_ROUTE_SHARP
        25: "pbr",  # ZEBRA_ROUTE_PBR
        26: "bfd",  # ZEBRA_ROUTE_BFD
        27: "openfabric",  # ZEBRA_ROUTE_OPENFABRIC
        28: "vrrp",  # ZEBRA_ROUTE_VRRP
        29: "zebra",  # ZEBRA_ROUTE_NHG (canonical name is "zebra" per route_types.txt)
        30: "srte",  # ZEBRA_ROUTE_SRTE
        31: "table-direct",  # ZEBRA_ROUTE_TABLE_DIRECT
        32: "any",  # ZEBRA_ROUTE_ALL
    }
    return zebra_routes.get(proto_val, f"unknown_proto_{proto_val}")


def bfd_packet_validation_error2str(field_val):
    """Convert BFD packet validation error code to string"""
    errors = {
        1: "PACKET_TOO_SMALL",
        2: "INVALID_TTL",
        3: "BAD_VERSION",
        4: "ZERO_DETECT_MULT",
        5: "INVALID_LENGTH",
        6: "MULTIPOINT_SET",
        7: "ZERO_DISCRIMINATOR",
        8: "WRONG_VRF",
    }
    return errors.get(field_val, f"UNKNOWN_ERROR_{field_val}")


def bfd_dplane_op2str(field_val):
    """Convert BFD data plane operation code to string"""
    ops = {
        1: "socket",
        2: "bind",
        3: "listen",
        4: "accept",
        5: "connect",
        6: "setsockopt_reuseaddr",
    }
    return ops.get(field_val, f"UNKNOWN_OP_{field_val}")


def bfd_state2str(field_val):
    """Convert BFD state to string"""
    states = {0: "ADM_DOWN", 1: "DOWN", 2: "INIT", 3: "UP"}
    return states.get(field_val, f"UNKNOWN_STATE_{field_val}")


def print_bfd_addr(field_val, family):
    """
    pretty print BFD address (struct in6_addr with separate family)
    """
    if family == socket.AF_INET:
        addr = [str(fv) for fv in field_val[:4]]
        return str(ipaddress.IPv4Address(".".join(addr)))

    if family == socket.AF_INET6:
        tmp = "".join("%02x" % fb for fb in field_val)
        addr = []
        while tmp:
            addr.append(tmp[:4])
            tmp = tmp[4:]
        addr = ":".join(addr)
        return str(ipaddress.IPv6Address(addr))

    if not family:
        return ""

    return field_val


def bfd_auth_type2str(field_val):
    """Convert BFD authentication type to string"""
    auth_types = {0: "NULL", 1: "SIMPLE", 2: "CRYPTOGRAPHIC"}
    return auth_types.get(field_val, f"UNKNOWN_AUTH_{field_val}")


def print_esi(field_val):
    """
    pretty print ethernet segment id, esi_t
    """
    return ":".join("%02x" % fb for fb in field_val)


def print_afi_string(field_val):
    if field_val == 0:
        return "UNSPEC"
    elif field_val == 1:
        return "IPV4"
    elif field_val == 2:
        return "IPV6"
    elif field_val == 3:
        return "L2VPN"
    elif field_val == 4:
        return "MAX"
    return f"UNKNOWN({field_val})"


def print_safi_string(field_val):
    if field_val == 0:
        return "UNSPEC"
    elif field_val == 1:
        return "UNICAST"
    elif field_val == 2:
        return "MULTICAST"
    elif field_val == 3:
        return "MPLS_VPN"
    elif field_val == 4:
        return "ENCAP"
    elif field_val == 5:
        return "EVPN"
    elif field_val == 6:
        return "LABELED_UNICAST"
    elif field_val == 7:
        return "FLOWSPEC"
    return f"UNKNOWN({field_val})"


def zapi_route_note_to_string(note_val):
    notes = {
        1: "ROUTE_INSTALLED",
        2: "ROUTE_REMOVED",
        3: "ROUTE_CHANGED",
        4: "ROUTE_ADDED",
        5: "ROUTE_DELETED",
    }
    return notes.get(note_val, f"UNKNOWN({note_val})")


def parse_bgp_dest_flags(flags_val):
    flags = int(flags_val)
    flag_strings = []

    # BGP destination flags with minimal naming
    if flags & 0x00000001:  # BGP_NODE_SCHEDULE_FOR_INSTALL
        flag_strings.append("install")
    if flags & 0x00000002:  # BGP_NODE_SCHEDULE_FOR_DELETE
        flag_strings.append("delete")
    if flags & 0x00000004:  # BGP_NODE_SCHEDULE_FOR_UPDATE
        flag_strings.append("update")
    if flags & 0x00000008:  # BGP_NODE_SCHEDULE_FOR_ANNOUNCEMENT
        flag_strings.append("announce")
    if flags & 0x00000010:  # BGP_NODE_SCHEDULE_FOR_WITHDRAWAL
        flag_strings.append("withdraw")
    if flags & 0x00000020:  # BGP_NODE_SCHEDULE_FOR_IMPORT
        flag_strings.append("import")
    if flags & 0x00000040:  # BGP_NODE_SCHEDULE_FOR_EXPORT
        flag_strings.append("export")
    if flags & 0x00000080:  # BGP_NODE_SCHEDULE_FOR_AGGREGATION
        flag_strings.append("aggregate")
    if flags & 0x00000100:  # BGP_NODE_SCHEDULE_FOR_ORIGINATION
        flag_strings.append("originate")
    if flags & 0x00000200:  # BGP_NODE_SCHEDULE_FOR_ANNOUNCEMENT_TO_ZEBRA
        flag_strings.append("zebra_announce")
    if flags & 0x00000400:  # BGP_NODE_SCHEDULE_FOR_WITHDRAWAL_FROM_ZEBRA
        flag_strings.append("zebra_withdraw")

    if not flag_strings:
        return "none"

    return " | ".join(flag_strings)


def get_field_list(event):
    """
    only fetch fields added via the TP, skip metadata etc.
    """
    return event.field_list_with_scope(babeltrace.CTFScope.EVENT_FIELDS)


def parse_event(event, field_parsers):
    """
    Wild card event parser; doesn't make things any prettier
    """
    field_list = get_field_list(event)
    field_info = {}
    for field in field_list:
        if field in field_parsers:
            field_parser = field_parsers.get(field)
            field_info[field] = field_parser(event.get(field))
        else:
            field_info[field] = event.get(field)
    print(event.name, field_info)


def print_family_str(field_val):
    """
    pretty print kernel family to string
    """
    if field_val == socket.AF_INET:
        cmd_str = "ipv4"
    elif field_val == socket.AF_INET6:
        cmd_str = "ipv6"
    elif field_val == socket.AF_BRIDGE:
        cmd_str = "bridge"
    elif field_val == 128:  # RTNL_FAMILY_IPMR:
        cmd_str = "ipv4MR"
    elif field_val == 129:  # RTNL_FAMILY_IP6MR:
        cmd_str = "ipv6MR"
    else:
        cmd_str = "Invalid family"

    return cmd_str


def location_gr_client_not_found(field_val):
    if field_val == 1:
        return "Process from GR queue"
    elif field_val == 2:
        return "Stale route delete from table"


############################ common parsers - end #############################


############################ BFD parsers - start ###############################
def parse_frr_bfd_state_change(event):
    """Parse BFD state change events"""
    family = event.get("family")
    field_parsers = {
        "old_state": bfd_state2str,
        "new_state": bfd_state2str,
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family),
        "peer_addr": lambda x: print_bfd_addr(x, family),
        "mhop": lambda x: "multihop" if x else "singlehop",
        "diag": lambda x: {
            0: "No Diagnostic",
            1: "Control Detection Time Expired",
            2: "Echo Function Failed",
            3: "Neighbor Signaled Session Down",
            4: "Forwarding Plane Reset",
            5: "Path Down",
            6: "Concatenated Path Down",
            7: "Administratively Down",
            8: "Reverse Concatenated Path Down",
        }.get(x, f"Unknown Diag {x}"),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_vrf_lifecycle(event):
    """Parse BFD VRF lifecycle events"""
    field_parsers = {
        "action": lambda x: {1: "CREATE", 2: "DELETE", 3: "ENABLE", 4: "DISABLE"}.get(
            x, f"UNKNOWN_ACTION_{x}"
        )
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_dplane_init_error(event):
    """Parse BFD data plane initialization error events"""
    field_parsers = {
        "op_code": bfd_dplane_op2str,
        "errno_val": lambda x: f"{x} ({os.strerror(x)})" if x > 0 else str(x),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_packet_validation_error(event):
    """Parse BFD packet validation error events"""
    family = event.get("family", 0)
    error_code = event.get("error_code", 0)

    # Format error_value/expected_value based on error type
    def format_error_detail(error_code, error_val, expected_val):
        details = {
            1: f"size={error_val} (min={expected_val})",  # PACKET_TOO_SMALL
            2: f"ttl={error_val} (expected={expected_val})",  # INVALID_TTL
            3: f"version={error_val} (expected={expected_val})",  # BAD_VERSION
            4: f"detect_mult={error_val} (expected>={expected_val})",  # ZERO_DETECT_MULT
            5: f"pkt_len={error_val}, actual_len={expected_val}",  # INVALID_LENGTH
            6: f"M_bit={error_val} (expected={expected_val})",  # MULTIPOINT_SET
            7: f"my_discr={error_val} (expected!={expected_val})",  # ZERO_DISCRIMINATOR
            8: f"pkt_vrf={error_val}, session_vrf={expected_val}",  # WRONG_VRF
        }
        return details.get(error_code, f"value={error_val}, expected={expected_val}")

    expected_val = event.get("expected_value", 0)

    field_parsers = {
        "error_code": bfd_packet_validation_error2str,
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "error_value": lambda x: format_error_detail(error_code, x, expected_val),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_auth_event(event):
    """Parse BFD authentication events"""
    family = event.get("family", 0)
    field_parsers = {
        "is_success": lambda x: "SUCCESS" if x else "FAILURE",
        "auth_type": bfd_auth_type2str,
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_session_enable_event(event):
    """Parse BFD session enable/disable events"""
    family = event.get("family")
    field_parsers = {
        "is_enable": lambda x: "ENABLE" if x else "DISABLE",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family),
        "peer_addr": lambda x: print_bfd_addr(x, family),
        "state": bfd_state2str,
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_remote_discriminator_change(event):
    """Parse BFD remote discriminator change events"""
    family = event.get("family", 0)
    field_parsers = {
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_control_notify(event):
    """Parse BFD control notification events"""
    family = event.get("family", 0)
    field_parsers = {
        "notify_state": bfd_state2str,
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "mhop": lambda x: "multihop" if x else "singlehop",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_session_lifecycle(event):
    """Parse BFD session lifecycle (create/delete) events"""
    family = event.get("family")
    field_parsers = {
        "is_create": lambda x: "CREATE" if x else "DELETE",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "mhop": lambda x: "multihop" if x else "singlehop",
        "local_addr": lambda x: print_bfd_addr(x, family),
        "peer_addr": lambda x: print_bfd_addr(x, family),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_packet_session_not_found(event):
    """Parse BFD packet session not found events"""
    family = event.get("family", 0)
    field_parsers = {
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_packet_remote_discr_zero(event):
    """Parse BFD packet remote discriminator zero events"""
    family = event.get("family", 0)
    field_parsers = {
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "session_state": bfd_state2str,
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_packet_ttl_exceeded(event):
    """Parse BFD packet TTL exceeded events (multihop)"""
    family = event.get("family", 0)
    field_parsers = {
        "mhop": lambda x: "multihop" if x else "singlehop",
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_echo_packet_error(event):
    """Parse BFD echo packet error events"""
    family = event.get("family", 0)
    field_parsers = {
        "error_type": lambda x: {1: "PACKET_TOO_SMALL", 2: "ZERO_DISCRIMINATOR"}.get(
            x, f"UNKNOWN_ERROR_{x}"
        ),
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_echo_mode_change(event):
    """Parse BFD echo mode change events"""
    field_parsers = {"echo_enabled": lambda x: "ENABLED" if x else "DISABLED"}
    parse_event(event, field_parsers)


def parse_frr_bfd_control_client_event(event):
    """Parse BFD control client connect/disconnect events"""
    field_parsers = {"is_connect": lambda x: "CONNECT" if x else "DISCONNECT"}
    parse_event(event, field_parsers)


def parse_frr_bfd_dplane_session_update(event):
    """Parse BFD data plane session update events"""
    field_parsers = {"is_add": lambda x: "ADD" if x else "DELETE"}
    parse_event(event, field_parsers)


def parse_frr_bfd_dplane_echo(event):
    """Parse BFD data plane echo request/reply events"""
    field_parsers = {"is_request": lambda x: "REQUEST" if x else "REPLY"}
    parse_event(event, field_parsers)


def parse_frr_bfd_zebra_interface_event(event):
    """Parse BFD zebra interface events"""
    field_parsers = {
        "action": lambda x: {1: "ADD", 2: "DELETE", 3: "UP", 4: "DOWN"}.get(
            x, f"UNKNOWN_ACTION_{x}"
        )
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_zebra_address_event(event):
    """Parse BFD zebra address events"""
    family = event.get("family", 0)
    field_parsers = {
        "action": lambda x: {1: "ADD", 2: "DELETE"}.get(x, f"UNKNOWN_ACTION_{x}"),
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_control_protocol_error(event):
    """Parse BFD control protocol error events"""
    field_parsers = {
        "error_type": lambda x: {
            1: "SMALL_MESSAGE",
            2: "INVALID_LENGTH",
            3: "BAD_VERSION",
            4: "UNHANDLED_MESSAGE",
        }.get(x, f"UNKNOWN_ERROR_{x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_ptm_session_event(event):
    """Parse BFD PTM session events"""
    family = event.get("family", 0)
    field_parsers = {
        "action": lambda x: {1: "ADD", 2: "DELETE"}.get(x, f"UNKNOWN_ACTION_{x}"),
        "diag": lambda x: {
            0: "No Diagnostic",
            1: "Control Detection Time Expired",
            2: "Echo Function Failed",
            3: "Neighbor Signaled Session Down",
            4: "Forwarding Plane Reset",
            5: "Path Down",
            6: "Concatenated Path Down",
            7: "Administratively Down",
            8: "Reverse Concatenated Path Down",
        }.get(x, f"Unknown Diag {x}"),
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family),
        "peer_addr": lambda x: print_bfd_addr(x, family),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_ptm_client_event(event):
    """Parse BFD PTM client events"""
    field_parsers = {
        "action": lambda x: {1: "REGISTER", 2: "DEREGISTER"}.get(
            x, f"UNKNOWN_ACTION_{x}"
        )
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_ptm_error(event):
    """Parse BFD PTM error events"""
    field_parsers = {
        "error_type": lambda x: {
            1: "IFNAME_TOO_BIG",
            2: "VRF_ID_NOT_FOUND",
            3: "CLIENT_REGISTER_FAILED",
            4: "CLIENT_DEREGISTER_FAILED",
            5: "REPLAY_CMD_NOT_FOUND",
            6: "SESSION_CREATE_FAILED",
            7: "SESSION_NOT_FOUND",
            8: "CLIENT_NOT_FOUND",
            9: "INVALID_MSG_TYPE",
        }.get(x, f"UNKNOWN_ERROR_{x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_ptm_config_refcount_error(event):
    """Parse BFD PTM config refcount error - CLI session has refcount=0"""
    family = event.get("family", 0)
    field_parsers = {
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family),
        "peer_addr": lambda x: print_bfd_addr(x, family),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_packet_send_error(event):
    """Parse BFD packet send error events"""
    family = event.get("family", 0)
    field_parsers = {
        "error_type": lambda x: {1: "SEND_FAILURE", 2: "PARTIAL_SEND"}.get(
            x, f"UNKNOWN_ERROR_{x}"
        ),
        "family": lambda x: "IPv4"
        if x == socket.AF_INET
        else "IPv6"
        if x == socket.AF_INET6
        else f"AF_{x}",
        "local_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "peer_addr": lambda x: print_bfd_addr(x, family) if family != 0 else "N/A",
        "mhop": lambda x: "multihop" if x else "singlehop",
        "errno_val": lambda x: f"{x} ({os.strerror(x)})" if x > 0 else str(x),
    }
    parse_event(event, field_parsers)


def parse_frr_bfd_stats_error(event):
    """Parse BFD statistics error events"""
    field_parsers = {
        "error_type": lambda x: {1: "COUNTERS_UPDATE_FAILED"}.get(
            x, f"UNKNOWN_ERROR_{x}"
        ),
        "error_code": lambda x: f"{x} ({os.strerror(x)})" if x > 0 else str(x),
    }
    parse_event(event, field_parsers)


def bfd_sess_lastev2str(field_val):
    """0=UNINSTALL, 1=INSTALL (matches enum bfd_session_event in lib/bfd.c)."""
    return {0: "UNINSTALL", 1: "INSTALL"}.get(field_val, f"UNKNOWN({field_val})")


def zapi_bfd_command2str(field_val):
    """
    ZAPI command sent by _bfd_sess_send(); 0 indicates the DEREGISTER
    early-out (no wire message). Values match the enum in lib/zclient.h.
    """
    return {
        0: "NONE_EARLY_OUT",
        27: "ZEBRA_BFD_DEST_REGISTER",
        28: "ZEBRA_BFD_DEST_DEREGISTER",
        29: "ZEBRA_BFD_DEST_UPDATE",
    }.get(field_val, f"ZEBRA_CMD_{field_val}")


def getsockname_status2str(field_val):
    """bgp_getsockname() outcome: 0=SUCCESS, -1=FAILURE."""
    return {0: "SUCCESS", -1: "FAILURE"}.get(field_val, f"UNKNOWN({field_val})")


def parse_frr_libfrr_bfd_sess_send(event):
    """Parse BFD client-lib session send events (lib/bfd.c)."""
    family = event.get("family", 0)
    field_parsers = {
        "family": lambda x: "IPv4" if x == socket.AF_INET
                            else "IPv6" if x == socket.AF_INET6
                            else f"AF_{x}",
        "dst": lambda x: print_bfd_addr(x, family) if family else "N/A",
        "src": lambda x: print_bfd_addr(x, family) if family else "N/A",
        "lastev": bfd_sess_lastev2str,
        "command": zapi_bfd_command2str,
        "installed_out": lambda x: "true" if x else "false",
    }
    parse_event(event, field_parsers)


def parse_frr_libfrr_bfd_sess_remove(event):
    """Parse BFD client-lib _bfd_sess_remove() entries (lib/bfd.c)."""
    family = event.get("family", 0)
    field_parsers = {
        "family": lambda x: "IPv4" if x == socket.AF_INET
                            else "IPv6" if x == socket.AF_INET6
                            else f"AF_{x}",
        "dst": lambda x: print_bfd_addr(x, family) if family else "N/A",
        "installed": lambda x: "true" if x else "false",
        "ev_pending": lambda x: "true" if x else "false",
    }
    parse_event(event, field_parsers)


def parse_frr_libfrr_bfd_sess_defer_linklocal_without_intf(event):
    """Parse BFD client-lib single-hop link-local defer events (lib/bfd.c)."""
    family = event.get("family", 0)
    field_parsers = {
        "family": lambda x: "IPv4" if x == socket.AF_INET
                            else "IPv6" if x == socket.AF_INET6
                            else f"AF_{x}",
        "dst": lambda x: print_bfd_addr(x, family) if family else "N/A",
        "src": lambda x: print_bfd_addr(x, family) if family else "N/A",
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bfd_update_source_enter(event):
    """Parse entry to bgp_peer_bfd_update_source() (bgpd/bgp_bfd.c)."""
    field_parsers = {
        "fsm_status": bgp_status_to_string,
        "su_local_present": lambda x: "true" if x else "false",
        "established": lambda x: "true" if x else "false",
        "nexthop_ifp_set": lambda x: "true" if x else "false",
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_getsockname_result(event):
    """Parse bgp_getsockname() result (bgpd/bgp_network.c)."""
    field_parsers = {
        "status": getsockname_status2str,
    }
    parse_event(event, field_parsers)


############################ BFD parsers - end #################################


############################ evpn parsers - start #############################
def parse_frr_bgp_evpn_mac_ip_zsend(event):
    """
    bgp evpn mac-ip parser; raw format -
    ctf_array(unsigned char, mac, &pfx->prefix.macip_addr.mac,
            sizeof(struct ethaddr))
    ctf_array(unsigned char, ip, &pfx->prefix.macip_addr.ip,
            sizeof(struct ipaddr))
    ctf_integer_network_hex(unsigned int, vtep, vtep.s_addr)
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {
        "ip": print_ip_addr,
        "mac": print_mac,
        "esi": print_esi,
        "vtep": print_ip_addr,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_bum_vtep_zsend(event):
    """
    bgp evpn bum-vtep parser; raw format -
    ctf_integer_network_hex(unsigned int, vtep,
            pfx->prefix.imet_addr.ip.ipaddr_v4.s_addr)

    """
    field_parsers = {"vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_nh_rmac_send(event):
    """
    bgp evpn nh-rmac parser; raw format -
    ctf_array(unsigned char, rmac, &nh->rmac, sizeof(struct ethaddr))
    """
    field_parsers = {"rmac": print_mac}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_es_add_zrecv(event):
    """
    bgp evpn local-es parser; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    ctf_integer_network_hex(unsigned int, vtep, vtep.s_addr)
    """
    field_parsers = {"esi": print_esi, "vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_es_del_zrecv(event):
    """
    bgp evpn local-es parser; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_es_evi_add_zrecv(event):
    """
    bgp evpn local-es-evi parser; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_es_evi_del_zrecv(event):
    """
    bgp evpn local-es-evi parser; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_es_evi_vtep_add(event):
    """
    bgp evpn remote ead evi remote vtep add; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi,
                     "vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_es_evi_vtep_del(event):
    """
    bgp evpn remote ead evi remote vtep del; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi,
                     "vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_ead_es_evi_route_upd(event):
    """
    bgp evpn local ead evi vtep; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi,
                     "vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_mh_local_ead_es_evi_route_del(event):
    """
    bgp evpn local ead evi vtep del; raw format -
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"esi": print_esi,
                     "vtep": print_ip_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_local_vni_add_zrecv(event):
    """
    bgp evpn local-vni parser; raw format -
    ctf_integer_network_hex(unsigned int, vtep, vtep.s_addr)
    ctf_integer_network_hex(unsigned int, mc_grp, mc_grp.s_addr)
    """
    field_parsers = {"vtep": print_ip_addr, "mc_grp": print_net_ipv4_addr}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_local_l3vni_add_zrecv(event):
    """
    bgp evpn local-l3vni parser; raw format -
    ctf_integer_network_hex(unsigned int, vtep, vtep.s_addr)
    ctf_array(unsigned char, svi_rmac, svi_rmac, sizeof(struct ethaddr))
    ctf_array(unsigned char, vrr_rmac, vrr_rmac, sizeof(struct ethaddr))
    """
    field_parsers = {
        "vtep": print_ip_addr,
        "svi_rmac": print_mac,
        "vrr_rmac": print_mac,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_local_macip_add_zrecv(event):
    """
    bgp evpn local-mac-ip parser; raw format -
    ctf_array(unsigned char, ip, ip, sizeof(struct ipaddr))
    ctf_array(unsigned char, mac, mac, sizeof(struct ethaddr))
    ctf_array(unsigned char, esi, esi, sizeof(esi_t))
    """
    field_parsers = {"ip": print_ip_addr, "mac": print_mac, "esi": print_esi}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_local_macip_del_zrecv(event):
    """
    bgp evpn local-mac-ip del parser; raw format -
    ctf_array(unsigned char, ip, ip, sizeof(struct ipaddr))
    ctf_array(unsigned char, mac, mac, sizeof(struct ethaddr))
    """
    field_parsers = {"ip": print_ip_addr, "mac": print_mac}

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_advertise_type5(event):
    """
    local originated type-5 route
    """
    field_parsers = {
        "ip": print_ip_addr,
        "rmac": print_mac,
        "vtep": print_ip_addr,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_evpn_withdraw_type5(event):
    """
    local originated type-5 route withdraw
    """
    field_parsers = {"ip": print_ip_addr}


def parse_frr_bgp_gr_deferral_timer_start(event):
    field_parsers = {
        "location": print_location_gr_deferral_timer_start,
        "afi": print_afi_string,
        "safi": print_safi_string,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_deferral_timer_expiry(event):
    field_parsers = {"afi": print_afi_string, "safi": print_safi_string}

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_eors(event):
    field_parsers = {
        "location": print_location_gr_eors,
        "afi": print_afi_string,
        "safi": print_safi_string,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_eor_peer(event):
    field_parsers = {
        "location": print_location_gr_eor_peer,
        "afi": print_afi_string,
        "safi": print_safi_string,
    }

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_start_deferred_path_selection(event):
    field_parsers = {"afi": print_afi_string, "safi": print_safi_string}

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_send_fbit_capability(event):
    field_parsers = {"afi": print_afi_string, "safi": print_safi_string}

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_continue_deferred_path_selection(event):
    field_parsers = {"afi": print_afi_string, "safi": print_safi_string}

    parse_event(event, field_parsers)


def parse_frr_bgp_gr_zebra_update(event):
    field_parsers = {"afi": print_afi_string, "safi": print_safi_string}

    parse_event(event, field_parsers)


def parse_frr_zebra_gr_client_not_found(event):
    field_parsers = {"location": location_gr_client_not_found}
    parse_event(event, field_parsers)


############################ evpn parsers - end *#############################


def location_bgp_session_state_change(field_val):
    locations = {
        1: "START_TIMER_EXPIRE",
        2: "CONNECT_TIMER_EXPIRE",
        3: "HOLDTIME_EXPIRE",
        4: "ROUTEADV_TIMER_EXPIRE",
        5: "DELAY_OPEN_TIMER_EXPIRE",
        6: "BGP_OPEN_MSG_DELAYED",
        7: "Unable to get Nbr's IP Addr, waiting..",
        8: "Waiting for NHT, no path to Nbr present",
        9: "FSM_HOLDTIME_EXPIRE",
    }
    return locations.get(field_val, f"UNKNOWN({field_val})")


def bgp_status_to_string(field_val):
    statuses = {
        1: "Idle",
        2: "Connect",
        3: "Active",
        4: "OpenSent",
        5: "OpenConfirm",
        6: "Established",
        7: "Clearing",
        8: "Deleted",
    }
    return statuses.get(field_val, f"UNKNOWN({field_val})")


def bgp_event_to_string(field_val):
    events = {
        1: "BGP_Start",
        2: "BGP_Stop",
        3: "TCP_connection_open",
        4: "TCP_connection_open_w_delay",
        5: "TCP_connection_closed",
        6: "TCP_connection_open_failed",
        7: "TCP_fatal_error",
        8: "ConnectRetry_timer_expired",
        9: "Hold_Timer_expired",
        10: "KeepAlive_timer_expired",
        11: "DelayOpen_timer_expired",
        12: "Receive_OPEN_message",
        13: "Receive_KEEPALIVE_message",
        14: "Receive_UPDATE_message",
        15: "Receive_NOTIFICATION_message",
        16: "Clearing_Completed",
    }
    return events.get(field_val, f"UNKNOWN({field_val})")


def parse_frr_bgp_session_state_change(event):
    field_parsers = {
        "location": location_bgp_session_state_change,
        "old_status": bgp_status_to_string,
        "new_status": bgp_status_to_string,
        "event": bgp_event_to_string,
    }
    parse_event(event, field_parsers)


def connection_status_to_string(field_val):
    statuses = {0: "connect_error", 1: "connect_success", 2: "connect_in_progress"}
    return statuses.get(field_val, f"UNKNOWN({field_val})")


def parse_frr_bgp_connection_attempt(event):
    field_parsers = {
        "status": connection_status_to_string,
        "current_status": bgp_status_to_string,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_fsm_event(event):
    field_parsers = {
        "event": bgp_event_to_string,
        "current_status": bgp_status_to_string,
        "next_status": bgp_status_to_string,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_close_after_ibuf(event):
    field_parsers = {
        "status": bgp_status_to_string,
        "conn_errcode": bgp_event_to_string,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bfd_session_status_update(event):
    field_parsers = {"fsm_status": bgp_status_to_string}
    parse_event(event, field_parsers)


def print_location_bgp_bfd_session_register(field_val):
    return {
        1: "config_apply",
        2: "config_apply_group",
        3: "update_source",
    }.get(field_val, f"unknown({field_val})")


def print_location_bgp_bfd_session_deregister(field_val):
    return {
        1: "fast_shutdown",
        2: "update_source_change",
        3: "multihop_change",
        4: "peer_config_removal",
        5: "peer_group_config_removal",
    }.get(field_val, f"unknown({field_val})")


def parse_frr_bgp_bfd_session_register(event):
    field_parsers = {"location": print_location_bgp_bfd_session_register}
    parse_event(event, field_parsers)


def parse_frr_bgp_bfd_session_install_deferred(event):
    field_parsers = {"location": print_location_bgp_bfd_session_register}
    parse_event(event, field_parsers)


def parse_frr_bgp_bfd_session_deregister(event):
    field_parsers = {"location": print_location_bgp_bfd_session_deregister}
    parse_event(event, field_parsers)


def parse_frr_bgp_bfd_fast_shutdown(event):
    field_parsers = {"upgrade": lambda x: "true" if x else "false"}
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_err_str(event):
    field_parsers = {
        "location": lambda x: {
            1: "failed in bgp_accept",
            2: "failed in bgp_connect",
        }.get(x, f"Unknown BGP error string location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_add_del_update(event):
    field_parsers = {
        "location": lambda x: {
            0: "Interface Delete",
            1: "Interface Index Add",
            2: "Interface Index is Shutdown. Won't Wake it up",
        }.get(x, f"Unknown if add/del/update location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_zebra_process_local_ip_prefix_zrecv(event):
    field_parsers = {"prefix": print_prefix_addr}
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_zebra_vxlan_flood_control(event):
    field_parsers = {
        "flood_enabled": lambda x: "Flooding Enabled" if x else "Flooding Disabled"
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_zebra_route_notify_owner(event):
    field_parsers = {
        "route_status": zapi_route_note_to_string,
        "dest_flags": parse_bgp_dest_flags,
        "prefix": print_prefix_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_zebra_evpn_advertise_type(event):
    field_parsers = {
        "location": lambda x: {
            1: "Subnet advertisement",
            2: "SVI MAC-IP advertisement",
            3: "Gateway MAC-IP advertisement",
            4: "All VNI advertisement",
        }.get(x, f"Unknown BGP zebra EVPN advertise location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_protodown(event):
    field_parsers = {
        "location": lambda x: {
            1: "Intf Update Protodown",
            2: "Early return if already down & reason bitfield matches",
            3: "Early return if already set queued to dplane & reason bitfield matches",
            4: "Early return if already unset queued to dplane & reason bitfield matches",
            5: "Intf protodown dplane change",
            6: "Bond Mbr Protodown on Rcvd but already sent to dplane",
            7: "Bond Mbr Protodown off  Rcvd but already sent to dplane",
            8: "Bond Mbr reinstate protodown in the dplane",
            9: "Intf Sweeping Protodown",
            10: "clear external protodown",
        }.get(x, f"Unknown if protodown location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_bgp_zebra_radv_operation(event):
    field_parsers = {
        "location": lambda x: {1: "Initiating", 2: "Terminating"}.get(
            x, f"Unknown BGP zebra RADV operation location {x}"
        )
    }
    parse_event(event, field_parsers)


def dplane_op2str(field_val):
    dplane_ops = {
        0: "DPLANE_OP_NONE",
        1: "DPLANE_OP_ROUTE_INSTALL",
        2: "DPLANE_OP_ROUTE_UPDATE",
        3: "DPLANE_OP_ROUTE_DELETE",
        4: "DPLANE_OP_ROUTE_NOTIFY",
        5: "DPLANE_OP_NH_INSTALL",
        6: "DPLANE_OP_NH_UPDATE",
        7: "DPLANE_OP_NH_DELETE",
        8: "DPLANE_OP_LSP_INSTALL",
        9: "DPLANE_OP_LSP_UPDATE",
        10: "DPLANE_OP_LSP_DELETE",
        11: "DPLANE_OP_LSP_NOTIFY",
        12: "DPLANE_OP_PW_INSTALL",
        13: "DPLANE_OP_PW_UNINSTALL",
        14: "DPLANE_OP_SYS_ROUTE_ADD",
        15: "DPLANE_OP_SYS_ROUTE_DELETE",
        16: "DPLANE_OP_ADDR_INSTALL",
        17: "DPLANE_OP_ADDR_UNINSTALL",
        18: "DPLANE_OP_MAC_INSTALL",
        19: "DPLANE_OP_MAC_DELETE",
        20: "DPLANE_OP_NEIGH_INSTALL",
        21: "DPLANE_OP_NEIGH_UPDATE",
        22: "DPLANE_OP_NEIGH_DELETE",
        23: "DPLANE_OP_VTEP_ADD",
        24: "DPLANE_OP_VTEP_DELETE",
        25: "DPLANE_OP_RULE_ADD",
        26: "DPLANE_OP_RULE_DELETE",
        27: "DPLANE_OP_RULE_UPDATE",
        28: "DPLANE_OP_NEIGH_DISCOVER",
        29: "DPLANE_OP_BR_PORT_UPDATE",
        30: "DPLANE_OP_IPTABLE_ADD",
        31: "DPLANE_OP_IPTABLE_DELETE",
        32: "DPLANE_OP_IPSET_ADD",
        33: "DPLANE_OP_IPSET_DELETE",
        34: "DPLANE_OP_IPSET_ENTRY_ADD",
        35: "DPLANE_OP_IPSET_ENTRY_DELETE",
        36: "DPLANE_OP_NEIGH_IP_INSTALL",
        37: "DPLANE_OP_NEIGH_IP_DELETE",
        38: "DPLANE_OP_NEIGH_TABLE_UPDATE",
        39: "DPLANE_OP_GRE_SET",
        40: "DPLANE_OP_INTF_ADDR_ADD",
        41: "DPLANE_OP_INTF_ADDR_DEL",
        42: "DPLANE_OP_INTF_NETCONFIG",
        43: "DPLANE_OP_INTF_INSTALL",
        44: "DPLANE_OP_INTF_UPDATE",
        45: "DPLANE_OP_INTF_DELETE",
        46: "DPLANE_OP_TC_QDISC_INSTALL",
        47: "DPLANE_OP_TC_QDISC_UNINSTALL",
        48: "DPLANE_OP_TC_CLASS_ADD",
        49: "DPLANE_OP_TC_CLASS_DELETE",
        50: "DPLANE_OP_TC_CLASS_UPDATE",
        51: "DPLANE_OP_TC_FILTER_ADD",
        52: "DPLANE_OP_TC_FILTER_DELETE",
        53: "DPLANE_OP_TC_FILTER_UPDATE",
        54: "DPLANE_OP_VLAN_INSTALL",
        55: "DPLANE_OP_STARTUP_STAGE",
        56: "DPLANE_OP_SRV6_ENCAP_SRCADDR_SET",
    }
    return dplane_ops.get(field_val, f"UNKNOWN_OP_{field_val}")


def dplane_res2str(field_val):
    dplane_results = {
        0: "ZEBRA_DPLANE_REQUEST_QUEUED",
        1: "ZEBRA_DPLANE_REQUEST_SUCCESS",
        2: "ZEBRA_DPLANE_REQUEST_FAILURE",
    }
    return dplane_results.get(field_val, f"UNKNOWN_RES_{field_val}")


def parse_frr_zebra_if_upd_ctx_dplane_result(event):
    field_parsers = {
        "oper": dplane_op2str,
        "location": lambda x: {
            0: "Zebra Inf Upd Success",
            1: "Int Zebra INFO Ptr is NULL",
            2: "Int Zebra Upd Failed",
        }.get(x, f"Unknown if upd ctx dplane result {x}"),
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_vrf_change(event):
    field_parsers = {
        "location": lambda x: {
            0: "DPLANE_OP_INTF_DELETE",
            1: "DPLANE_OP_INTF_UPDATE",
        }.get(x, f"Unknown if VRF change location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_dplane_result(event):
    field_parsers = {"oper": dplane_op2str, "dplane_result": dplane_res2str}
    parse_event(event, field_parsers)


def parse_frr_zebra_if_dplane_ifp_handling(event):
    field_parsers = {
        "location": lambda x: {
            0: "RTM_DELLINK",
            1: "RTM_NEWLINK UPD: Intf has gone Down-1",
            2: "RTM_NEWLINK UPD: Intf PTM up, Notifying clients",
            3: "RTM_NEWLINK UPD: Intf Br changed MAC Addr",
            4: "RTM_NEWLINK UPD: Intf has come Up",
            5: "RTM_NEWLINK UPD: Intf has gone Down-2",
            6: "RTM_NEWLINK UPD: ignoring PROMISCUITY change",
        }.get(x, f"Unknown if dplane ifp handling location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_dplane_ifp_handling_new(event):
    field_parsers = {
        "location": lambda x: {0: "RTM_NEWLINK ADD", 1: "RTM_NEWLINK UPD"}.get(
            x, f"Unknown if dplane ifp handling new location {x}"
        )
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_ifp_oper(event):
    field_parsers = {
        "location": lambda x: {1: "Intf UP", 2: "Intf DOWN"}.get(
            x, f"Unknown BGP IFP operation location {x}"
        )
    }
    parse_event(event, field_parsers)


def parse_bgp_redistribute_zrecv(event):
    field_parsers = {"prefix": print_prefix_addr}
    parse_event(event, field_parsers)


def parse_frr_interface_addr_oper_zrecv(event):
    field_parsers = {
        "location": lambda x: {
            1: "Rx Intf address Add",
            2: "Rx Intf address Delete",
            3: "Rx Intf Neighbor Add",
            4: "Rx Intf Neighbor Delete",
        }.get(x, f"Unknown interface operation zrecv location {x}"),
        "address": print_prefix_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_ip_addr_add_del(event):
    field_parsers = {
        "location": lambda x: {
            0: "RTM_NEWADDR IPv4",
            1: "RTM_DELADDR IPv4",
            2: "RTM_NEWADDR IPv6",
            3: "RTM_DELADDR IPv6",
        }.get(x, f"Unknown if IP addr add/del location {x}"),
        "address": print_prefix_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_router_id_update_zrecv(event):
    field_parsers = {"router_id": print_prefix_addr}
    parse_event(event, field_parsers)


def parse_frr_bgp_ug_bgp_aggregate_install(event):
    field_parsers = {
        "prefix": print_prefix_addr,
        "afi": print_afi_string,
        "safi": print_safi_string,
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_ug_create_delete(event):
    field_parsers = {
        "operation": lambda x: {
            1: "BGP update-group create",
            2: "BGP update-group delete",
        }.get(x, f"Unknown UG create/delete operation {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_ug_subgroup_create_delete(event):
    field_parsers = {
        "operation": lambda x: {
            1: "BGP update-group subgroup create",
            2: "BGP update-group subgroup delete",
        }.get(x, f"Unknown UG subgroup create/delete operation {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_ug_subgroup_add_remove_peer(event):
    field_parsers = {
        "operation": lambda x: {
            1: "BGP update-group subgroup add peer",
            2: "BGP update-group subgroup remove peer",
        }.get(x, f"Unknown UG subgroup add/remove peer operation {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_upd_rmac_is_self_mac(event):
    field_parsers = {"rmac": print_mac}
    parse_event(event, field_parsers)


def parse_frr_bgp_attr_type_unsupported(event):
    field_parsers = {
        "attr": lambda x: {
            1: "SRv6 sub sub TLV",
            2: "SRv6 sub TLV",
            3: "Prefix SID",
        }.get(x, f"Unknown attribute type {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_update_prefix_filter(event):
    field_parsers = {
        "location": lambda x: {
            1: "Originator-id same as remote router id",
            2: "Filtered via ORF",
            3: "Output Filter",
        }.get(x, f"Unknown prefix filter reason {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_upd_mp_unrecognized_afi_safi(event):
    field_parsers = {
        "loc": lambda x: {
            1: "MP_REACH_NLRI",
            2: "MP_UNREACH_NLRI",
        }.get(x, f"Unknown location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_get_iflink_speed(event):
    field_parsers = {
        "location": lambda x: {
            1: "Failure to read interface",
            2: "IOCTL failure to read interface",
        }.get(x, f"Unknown iflink speed error {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_macfdb_change(event):
    field_parsers = {
        "mac": print_mac,
        "vtep_ip": print_ip_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_neigh_update_msg_encode(event):
    field_parsers = {
        "ip": print_ip_addr,
        "mac": print_mac,
        "family": print_family_str,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_nexthop_msg_encode_err(event):
    field_parsers = {
        "location": lambda x: {
            1: "kernel nexthops not supported, ignoring",
            2: "proto-based nexthops only, ignoring",
            3: "Local Interface Address is NULL",
        }.get(x, f"Unknown netlink nexthop msg encode error {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_route_multipath_msg_encode(event):
    field_parsers = {"pfx": print_prefix_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_vrf_change(event):
    field_parsers = {
        "location": lambda x: {
            1: "IFLA_INFO_DATA missing from VRF message",
            2: "IFLA_VRF_TABLE missing from VRF message",
        }.get(x, f"Unknown netlink VRF change error {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_msg_err(event):
    field_parsers = {
        "location": lambda x: {
            1: "Invalid address family",
            2: "netlink msg bad size",
            3: "Invalid prefix length-V4",
            4: "Invalid prefix length-V6",
            5: "Invalid/tentative addr",
            6: "No local interface address",
            7: "wrong kernel message",
        }.get(x, f"Unknown netlink message error {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_netlink_intf_err(event):
    field_parsers = {
        "location": lambda x: {
            2: "RTM_NEWLINK for interface without MTU set",
            3: "Cannot find VNI for VID and IF for vlan state update",
            4: "Cannot find bridge-vlan IF for vlan update",
            5: "Ignoring non-vxlan IF for vlan update",
        }.get(x, f"Unknown netlink interface error {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_interface_nhg_reinstall(event):
    field_parsers = {
        "location": lambda x: {
            1: "Interface dependent NHE",
            2: "Dependents of NHE",
        }.get(x, f"Unknown interface NHG reinstall location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_nhg_dplane_result(event):
    field_parsers = {"op": dplane_op2str, "status": dplane_res2str}
    parse_event(event, field_parsers)


def parse_frr_zebra_nhg_install(event):
    field_parsers = {
        "location": lambda x: {
            1: "Queuing NH ADD changing the type to Zebra",
            2: "Queuing NH ADD",
        }.get(x, f"Unknown NHG install location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zread_nhg_add(event):
    field_parsers = {"proto": zebra_route_string}
    parse_event(event, field_parsers)


def parse_frr_zebra_zread_nhg_del(event):
    field_parsers = {"proto": zebra_route_string}
    parse_event(event, field_parsers)


def parse_frr_zebra_dplane_vtep_add_del(event):
    field_parsers = {
        "ip_addr": print_ip_addr,
        "location": lambda x: {1: "VTEP ADD", 2: "VTEP DELETE"}.get(
            x, f"Unknown VTEP operation {x}"
        ),
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_get_srv6_sid(event):
    field_parsers = {"sid_value": print_net_ipv6_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_get_srv6_sid_explicit(event):
    field_parsers = {
        "sid_value": print_net_ipv6_addr,
        "location": lambda x: {
            1: "Returning existing SRv6 SID",
            2: "Allocated explicit SRv6 SID function",
        }.get(x, f"Unknown get_srv6_sid_explicit location {x}"),
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_release_srv6_sid(event):
    field_parsers = {"sid_value": print_net_ipv6_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_release_srv6_sid_func_explicit(event):
    field_parsers = {"block_prefix": print_prefix_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_srv6_manager_get_sid_internal(event):
    field_parsers = {
        "sid_value": print_net_ipv6_addr,
        "location": lambda x: {
            1: "Getting existing SRv6 SID",
            2: "Not got SRv6 SID",
            3: "Got existing SRv6 SID",
            4: "Got new SRv6 SID",
        }.get(x, f"Unknown srv6_manager_get_sid_internal location {x}"),
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_vxlan_handle_vni_transition(event):
    field_parsers = {
        "location": lambda x: {
            1: "Del L2-VNI - transition to L3-VNI",
            2: "Adding L2-VNI - transition from L3-VNI",
        }.get(x, f"Unknown VNI transition location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_vxlan_remote_macip_add(event):
    field_parsers = {
        "ip": print_ip_addr,
        "esi": print_esi,
        "mac": print_mac,
        "vtep_ip": print_ip_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_vxlan_remote_macip_del(event):
    field_parsers = {"ip": print_ip_addr, "mac": print_mac, "vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_vxlan_remote_vtep_add(event):
    field_parsers = {"vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_zebra_vxlan_remote_vtep_del(event):
    field_parsers = {"vtep_ip": print_ip_addr, "client_proto": zebra_route_string}
    parse_event(event, field_parsers)


def parse_frr_zebra_evpn_dplane_remote_nh_add(event):
    field_parsers = {"nh_ip": print_ip_addr, "rmac": print_mac}
    parse_event(event, field_parsers)


def parse_frr_zebra_evpn_dplane_remote_nh_del(event):
    field_parsers = {"nh_ip": print_ip_addr, "rmac": print_mac}
    parse_event(event, field_parsers)


def parse_frr_zebra_evpn_dplane_remote_rmac_add(event):
    field_parsers = {"rmac": print_mac, "vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_evpn_dplane_remote_rmac_del(event):
    field_parsers = {"rmac": print_mac, "vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_l3vni_remote_rmac(event):
    field_parsers = {
        "vtep_ip": print_ip_addr,
        "rmac": print_mac,
        "location": lambda x: {1: "Add", 2: "Del"}.get(
            x, f"Unknown L3VNI remote RMAC location {x}"
        ),
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_l3vni_remote_rmac_update(event):
    field_parsers = {
        "new_vtep": print_ip_addr,
        "rmac": print_mac,
        "old_vtep_ip": print_ip_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_l3vni_remote_vtep_nh_upd(event):
    field_parsers = {
        "old_vtep": print_ip_addr,
        "rmac": print_mac,
        "new_vtep_ip": print_ip_addr,
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_remote_nh_add_rmac_change(event):
    field_parsers = {"oldmac": print_mac, "newmac": print_mac, "vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_send_l3vni_oper_to_client(event):
    field_parsers = {
        "location": lambda x: {0: "l3vni oper up", 1: "l3vni oper down"}.get(
            x, f"Unknown l3vni oper event {x}"
        )
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_zevpn_build_l2vni_hash(event):
    field_parsers = {"vtep_ip": print_ip_addr}
    parse_event(event, field_parsers)


def parse_frr_zebra_zevpn_build_vni_hash(event):
    field_parsers = {
        "location": lambda x: {
            1: "Create l3vni hash",
            2: "EVPN hash already present",
            3: "EVPN instance does not exist",
        }.get(x, f"Unknown zevpn build vni hash location {x}")
    }
    parse_event(event, field_parsers)


def parse_frr_zebra_if_netlink_parse_error(event):
    field_parsers = {
        "location": lambda x: {
            1: "IFLA_VLAN_ID missing",
            2: "IFLA_GRE_LOCAL missing",
            3: "IFLA_GRE_REMOTE missing",
            4: "IFLA_GRE_LINK missing",
            5: "IFLA_VXLAN_ID missing",
            6: "IFLA_VXLAN_LOCAL missing",
            7: "IFLA_VXLAN_LINK missing",
            8: "IFLA_WIRELESS ignored",
            9: "Invalid interface name",
        }.get(x, f"Unknown if_netlink_parse_error location {x}")
    }
    parse_event(event, field_parsers)


########################### SAFI_UNREACH parsers - start ############################
def print_prefix_with_len(field_val):
    """
    pretty print "struct prefix" with prefix length (e.g., 2001:db8::/64).
    struct prefix layout: [0]=family, [2]=prefixlen, [8:24]=address.
    """
    prefixlen = field_val[2]

    if field_val[0] == socket.AF_INET:
        addr = [str(fv) for fv in field_val[8:12]]
        ip_str = str(ipaddress.IPv4Address(".".join(addr)))
        return f"{ip_str}/{prefixlen}"

    if field_val[0] == socket.AF_INET6:
        tmp = "".join("%02x" % fb for fb in field_val[8:24])
        addr = []
        while tmp:
            addr.append(tmp[:4])
            tmp = tmp[4:]
        addr = ":".join(addr)
        ip_str = str(ipaddress.IPv6Address(addr))
        return f"{ip_str}/{prefixlen}"

    if not field_val[0]:
        return ""

    return field_val


def print_reporter_id(field_val):
    """
    pretty print SAFI_UNREACH Reporter Identifier (struct in_addr, 4 bytes).
    """
    return str(ipaddress.IPv4Address(bytes(field_val)))


def print_unreach_timestamp(field_val):
    """
    pretty print SAFI_UNREACH Sub-TLV Type 2 Timestamp (epoch seconds).
    """
    if field_val:
        return datetime.datetime.fromtimestamp(field_val).strftime(
            '%Y-%m-%dT%H:%M:%S')
    return "0"


def parse_frr_bgp_unreach_tlv_parse_error(event):
    field_parsers = {}
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_nlri_parse_error(event):
    field_parsers = {
        "prefix": print_prefix_with_len
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_nlri_received(event):
    field_parsers = {
        "prefix": print_prefix_with_len,
        "reporter_id": print_reporter_id,
        "timestamp": print_unreach_timestamp
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_nlri_withdraw_received(event):
    field_parsers = {
        "prefix": print_prefix_with_len
    }
    parse_event(event, field_parsers)


def print_unreach_info_oper(field_val):
    """
    pretty print unreach_info_add oper field (1=ADD, 0=UPD).
    """
    return "ADD" if field_val else "UPD"


def parse_frr_bgp_unreach_info_add(event):
    field_parsers = {
        "prefix": print_prefix_with_len,
        "reporter_id": print_reporter_id,
        "timestamp": print_unreach_timestamp,
        "oper": print_unreach_info_oper
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_info_delete(event):
    field_parsers = {
        "prefix": print_prefix_with_len
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_vty_inject(event):
    field_parsers = {
        "prefix": print_prefix_with_len,
        "reporter_id": print_reporter_id,
        "timestamp": print_unreach_timestamp
    }
    parse_event(event, field_parsers)


def parse_frr_bgp_unreach_vty_delete(event):
    field_parsers = {
        "prefix": print_prefix_with_len
    }
    parse_event(event, field_parsers)
########################### SAFI_UNREACH parsers - end ##############################


def main():
    """
    FRR lttng trace output parser; babel trace plugin
    """
    event_parsers = {
        "frr_bgp:evpn_mac_ip_zsend": parse_frr_bgp_evpn_mac_ip_zsend,
        "frr_bgp:evpn_bum_vtep_zsend": parse_frr_bgp_evpn_bum_vtep_zsend,
        "frr_bgp:evpn_mh_nh_rmac_zsend": parse_frr_bgp_evpn_mh_nh_rmac_send,
        "frr_bgp:evpn_mh_local_es_add_zrecv": parse_frr_bgp_evpn_mh_local_es_add_zrecv,
        "frr_bgp:evpn_mh_local_es_del_zrecv": parse_frr_bgp_evpn_mh_local_es_del_zrecv,
        "frr_bgp:evpn_mh_local_es_evi_add_zrecv": parse_frr_bgp_evpn_mh_local_es_evi_add_zrecv,
        "frr_bgp:evpn_mh_local_es_evi_del_zrecv": parse_frr_bgp_evpn_mh_local_es_evi_del_zrecv,
        "frr_bgp:evpn_mh_es_evi_vtep_add": parse_frr_bgp_evpn_mh_es_evi_vtep_add,
        "frr_bgp:evpn_mh_es_evi_vtep_del": parse_frr_bgp_evpn_mh_es_evi_vtep_del,
        "frr_bgp:evpn_mh_local_ead_es_evi_route_upd": parse_frr_bgp_evpn_mh_local_ead_es_evi_route_upd,
        "frr_bgp:evpn_mh_local_ead_es_evi_route_del": parse_frr_bgp_evpn_mh_local_ead_es_evi_route_del,
        "frr_bgp:evpn_local_vni_add_zrecv": parse_frr_bgp_evpn_local_vni_add_zrecv,
        "frr_bgp:evpn_local_l3vni_add_zrecv": parse_frr_bgp_evpn_local_l3vni_add_zrecv,
        "frr_bgp:evpn_local_macip_add_zrecv": parse_frr_bgp_evpn_local_macip_add_zrecv,
        "frr_bgp:evpn_local_macip_del_zrecv": parse_frr_bgp_evpn_local_macip_del_zrecv,
        "frr_bgp:evpn_advertise_type5": parse_frr_bgp_evpn_advertise_type5,
        "frr_bgp:evpn_withdraw_type5": parse_frr_bgp_evpn_withdraw_type5,
        "frr_bgp:session_state_change": parse_frr_bgp_session_state_change,
        "frr_bgp:connection_attempt": parse_frr_bgp_connection_attempt,
        "frr_bgp:fsm_event": parse_frr_bgp_fsm_event,
        "frr_bgp:close_after_ibuf": parse_frr_bgp_close_after_ibuf,
        "frr_bgp:bfd_session_status_update": parse_frr_bgp_bfd_session_status_update,
        "frr_bgp:bfd_session_register": parse_frr_bgp_bfd_session_register,
        "frr_bgp:bfd_session_install_deferred": parse_frr_bgp_bfd_session_install_deferred,
        "frr_bgp:bfd_session_deregister": parse_frr_bgp_bfd_session_deregister,
        "frr_bgp:bfd_fast_shutdown": parse_frr_bgp_bfd_fast_shutdown,
        "frr_bgp:bgp_err_str": parse_frr_bgp_bgp_err_str,
        "frr_bgp:bgp_zebra_process_local_ip_prefix_zrecv": parse_frr_bgp_bgp_zebra_process_local_ip_prefix_zrecv,
        "frr_bgp:bgp_zebra_vxlan_flood_control": parse_frr_bgp_bgp_zebra_vxlan_flood_control,
        "frr_bgp:bgp_zebra_route_notify_owner": parse_frr_bgp_bgp_zebra_route_notify_owner,
        "frr_bgp:bgp_zebra_evpn_advertise_type": parse_frr_bgp_bgp_zebra_evpn_advertise_type,
        "frr_bgp:bgp_zebra_radv_operation": parse_frr_bgp_bgp_zebra_radv_operation,
        "frr_bgp:bgp_ifp_oper": parse_frr_bgp_ifp_oper,
        "frr_bgp:bgp_redistribute_add_zrecv": parse_bgp_redistribute_zrecv,
        "frr_bgp:bgp_redistribute_delete_zrecv": parse_bgp_redistribute_zrecv,
        "frr_bgp:interface_address_oper_zrecv": parse_frr_interface_addr_oper_zrecv,
        "frr_bgp:router_id_update_zrecv": parse_frr_bgp_router_id_update_zrecv,
        "frr_bgp:ug_bgp_aggregate_install": parse_frr_bgp_ug_bgp_aggregate_install,
        "frr_bgp:ug_create_delete": parse_frr_bgp_ug_create_delete,
        "frr_bgp:ug_subgroup_create_delete": parse_frr_bgp_ug_subgroup_create_delete,
        "frr_bgp:ug_subgroup_add_remove_peer": parse_frr_bgp_ug_subgroup_add_remove_peer,
        "frr_bgp:upd_rmac_is_self_mac": parse_frr_bgp_upd_rmac_is_self_mac,
        "frr_bgp:upd_attr_type_unsupported": parse_frr_bgp_attr_type_unsupported,
        "frr_bgp:upd_prefix_filtered_due_to": parse_frr_update_prefix_filter,
        "frr_bgp:upd_mp_unrecognized_afi_safi": parse_frr_bgp_upd_mp_unrecognized_afi_safi,
        "frr_bgp:unreach_tlv_parse_error": parse_frr_bgp_unreach_tlv_parse_error,
        "frr_bgp:unreach_nlri_parse_error": parse_frr_bgp_unreach_nlri_parse_error,
        "frr_bgp:unreach_nlri_received": parse_frr_bgp_unreach_nlri_received,
        "frr_bgp:unreach_nlri_withdraw_received": parse_frr_bgp_unreach_nlri_withdraw_received,
        "frr_bgp:unreach_info_add": parse_frr_bgp_unreach_info_add,
        "frr_bgp:unreach_info_delete": parse_frr_bgp_unreach_info_delete,
        "frr_bgp:unreach_vty_inject": parse_frr_bgp_unreach_vty_inject,
        "frr_bgp:unreach_vty_delete": parse_frr_bgp_unreach_vty_delete,
        "frr_zebra:if_add_del_update": parse_frr_zebra_if_add_del_update,
        "frr_zebra:if_protodown": parse_frr_zebra_if_protodown,
        "frr_zebra:if_upd_ctx_dplane_result": parse_frr_zebra_if_upd_ctx_dplane_result,
        "frr_zebra:if_vrf_change": parse_frr_zebra_if_vrf_change,
        "frr_zebra:if_dplane_result": parse_frr_zebra_if_dplane_result,
        "frr_zebra:if_dplane_ifp_handling": parse_frr_zebra_if_dplane_ifp_handling,
        "frr_zebra:if_dplane_ifp_handling_new": parse_frr_zebra_if_dplane_ifp_handling_new,
        "frr_zebra:if_ip_addr_add_del": parse_frr_zebra_if_ip_addr_add_del,
        "frr_zebra:get_iflink_speed": parse_frr_zebra_get_iflink_speed,
        "frr_zebra:netlink_macfdb_change": parse_frr_zebra_netlink_macfdb_change,
        "frr_zebra:netlink_neigh_update_msg_encode": parse_frr_zebra_netlink_neigh_update_msg_encode,
        "frr_zebra:netlink_nexthop_msg_encode_err": parse_frr_zebra_netlink_nexthop_msg_encode_err,
        "frr_zebra:netlink_route_multipath_msg_encode": parse_frr_zebra_netlink_route_multipath_msg_encode,
        "frr_zebra:netlink_vrf_change": parse_frr_zebra_netlink_vrf_change,
        "frr_zebra:netlink_msg_err": parse_frr_zebra_netlink_msg_err,
        "frr_zebra:netlink_intf_err": parse_frr_zebra_netlink_intf_err,
        "frr_zebra:zebra_interface_nhg_reinstall": parse_frr_zebra_interface_nhg_reinstall,
        "frr_zebra:zebra_nhg_dplane_result": parse_frr_zebra_zebra_nhg_dplane_result,
        "frr_zebra:zebra_nhg_install_kernel": parse_frr_zebra_nhg_install,
        "frr_zebra:zread_nhg_add": parse_frr_zebra_zread_nhg_add,
        "frr_zebra:zread_nhg_del": parse_frr_zebra_zread_nhg_del,
        "frr_zebra:dplane_vtep_add_del": parse_frr_zebra_dplane_vtep_add_del,
        "frr_zebra:get_srv6_sid": parse_frr_zebra_get_srv6_sid,
        "frr_zebra:get_srv6_sid_explicit": parse_frr_zebra_get_srv6_sid_explicit,
        "frr_zebra:release_srv6_sid": parse_frr_zebra_release_srv6_sid,
        "frr_zebra:release_srv6_sid_func_explicit": parse_frr_zebra_release_srv6_sid_func_explicit,
        "frr_zebra:srv6_manager_get_sid_internal": parse_frr_zebra_srv6_manager_get_sid_internal,
        "frr_zebra:zebra_vxlan_handle_vni_transition": parse_frr_zebra_zebra_vxlan_handle_vni_transition,
        "frr_zebra:zebra_vxlan_remote_macip_add": parse_frr_zebra_zebra_vxlan_remote_macip_add,
        "frr_zebra:zebra_vxlan_remote_macip_del": parse_frr_zebra_zebra_vxlan_remote_macip_del,
        "frr_zebra:zebra_vxlan_remote_vtep_add": parse_frr_zebra_zebra_vxlan_remote_vtep_add,
        "frr_zebra:zebra_vxlan_remote_vtep_del": parse_frr_zebra_zebra_vxlan_remote_vtep_del,
        "frr_zebra:evpn_dplane_remote_nh_add": parse_frr_zebra_evpn_dplane_remote_nh_add,
        "frr_zebra:evpn_dplane_remote_nh_del": parse_frr_zebra_evpn_dplane_remote_nh_del,
        "frr_zebra:evpn_dplane_remote_rmac_add": parse_frr_zebra_evpn_dplane_remote_rmac_add,
        "frr_zebra:evpn_dplane_remote_rmac_del": parse_frr_zebra_evpn_dplane_remote_rmac_del,
        "frr_zebra:l3vni_remote_rmac": parse_frr_zebra_l3vni_remote_rmac,
        "frr_zebra:l3vni_remote_rmac_update": parse_frr_zebra_l3vni_remote_rmac_update,
        "frr_zebra:l3vni_remote_vtep_nh_upd": parse_frr_zebra_l3vni_remote_vtep_nh_upd,
        "frr_zebra:remote_nh_add_rmac_change": parse_frr_zebra_remote_nh_add_rmac_change,
        "frr_zebra:send_l3vni_oper_to_client": parse_frr_zebra_send_l3vni_oper_to_client,
        "frr_zebra:zevpn_build_l2vni_hash": parse_frr_zebra_zevpn_build_l2vni_hash,
        "frr_zebra:zevpn_build_vni_hash": parse_frr_zebra_zevpn_build_vni_hash,
        "frr_zebra:if_netlink_parse_error": parse_frr_zebra_if_netlink_parse_error,
        "frr_bgp:gr_deferral_timer_start": parse_frr_bgp_gr_deferral_timer_start,
        "frr_bgp:gr_deferral_timer_expiry": parse_frr_bgp_gr_deferral_timer_expiry,
        "frr_bgp:gr_eors": parse_frr_bgp_gr_eors,
        "frr_bgp:gr_eor_peer": parse_frr_bgp_gr_eor_peer,
        "frr_bgp:gr_start_deferred_path_selection": parse_frr_bgp_gr_start_deferred_path_selection,
        "frr_bgp:gr_send_fbit_capability": parse_frr_bgp_gr_send_fbit_capability,
        "frr_bgp:gr_continue_deferred_path_selection": parse_frr_bgp_gr_continue_deferred_path_selection,
        "frr_bgp:gr_zebra_update": parse_frr_bgp_gr_zebra_update,
        "frr_zebra:gr_client_not_found": parse_frr_zebra_gr_client_not_found,
        "frr_bfd:state_change": parse_frr_bfd_state_change,
        "frr_bfd:vrf_lifecycle": parse_frr_bfd_vrf_lifecycle,
        "frr_bfd:dplane_init_error": parse_frr_bfd_dplane_init_error,
        "frr_bfd:packet_validation_error": parse_frr_bfd_packet_validation_error,
        "frr_bfd:auth_event": parse_frr_bfd_auth_event,
        "frr_bfd:session_enable_event": parse_frr_bfd_session_enable_event,
        "frr_bfd:control_notify": parse_frr_bfd_control_notify,
        "frr_bfd:remote_discriminator_change": parse_frr_bfd_remote_discriminator_change,
        "frr_bfd:session_lifecycle": parse_frr_bfd_session_lifecycle,
        "frr_bfd:packet_session_not_found": parse_frr_bfd_packet_session_not_found,
        "frr_bfd:packet_remote_discr_zero": parse_frr_bfd_packet_remote_discr_zero,
        "frr_bfd:packet_ttl_exceeded": parse_frr_bfd_packet_ttl_exceeded,
        "frr_bfd:echo_packet_error": parse_frr_bfd_echo_packet_error,
        "frr_bfd:echo_mode_change": parse_frr_bfd_echo_mode_change,
        "frr_bfd:control_client_event": parse_frr_bfd_control_client_event,
        "frr_bfd:dplane_session_update": parse_frr_bfd_dplane_session_update,
        "frr_bfd:dplane_echo": parse_frr_bfd_dplane_echo,
        "frr_bfd:zebra_interface_event": parse_frr_bfd_zebra_interface_event,
        "frr_bfd:zebra_address_event": parse_frr_bfd_zebra_address_event,
        "frr_bfd:control_protocol_error": parse_frr_bfd_control_protocol_error,
        "frr_bfd:ptm_session_event": parse_frr_bfd_ptm_session_event,
        "frr_bfd:ptm_client_event": parse_frr_bfd_ptm_client_event,
        "frr_bfd:ptm_error": parse_frr_bfd_ptm_error,
        "frr_bfd:ptm_config_refcount_error": parse_frr_bfd_ptm_config_refcount_error,
        "frr_bfd:packet_send_error": parse_frr_bfd_packet_send_error,
        "frr_bfd:stats_error": parse_frr_bfd_stats_error,
        "frr_libfrr:bfd_sess_send": parse_frr_libfrr_bfd_sess_send,
        "frr_libfrr:bfd_sess_remove": parse_frr_libfrr_bfd_sess_remove,
        "frr_libfrr:bfd_sess_defer_linklocal_without_intf":
            parse_frr_libfrr_bfd_sess_defer_linklocal_without_intf,
        "frr_bgp:bfd_update_source_enter": parse_frr_bgp_bfd_update_source_enter,
        "frr_bgp:bgp_getsockname_result": parse_frr_bgp_bgp_getsockname_result,
    }

    # get the trace path from the first command line argument
    trace_path = sys.argv[1]

    # grab events
    trace_collection = babeltrace.TraceCollection()
    trace_collection.add_traces_recursive(trace_path, "ctf")

    for event in trace_collection.events:
        if event.name in event_parsers:
            event_parser = event_parsers.get(event.name)
            event_parser(event)
        else:
            parse_event(event, {})


if __name__ == "__main__":
    main()
