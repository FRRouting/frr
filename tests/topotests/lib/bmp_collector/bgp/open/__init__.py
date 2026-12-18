# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.
# Authored by Farid Mihoub <farid.mihoub@6wind.com>
#
import ipaddress
import struct


class BGPOpen:
    UNPACK_STR = "!16sHBBHH4sB"

    @classmethod
    def dissect(cls, data):
        marker, length, open_type = struct.unpack_from("!16sHB", data)
        open_data = data[:length]
        data = data[length:]

        # bgpd sends a bare BGP header when it has no saved OPEN
        if length < struct.calcsize(cls.UNPACK_STR):
            return data, {"capabilities": []}

        (
            marker,
            length,
            open_type,
            version,
            my_as,
            hold_time,
            bgp_id,
            optional_params_len,
        ) = struct.unpack_from(cls.UNPACK_STR, open_data)

        params_start = struct.calcsize(cls.UNPACK_STR)
        param_len_fmt = "!BB"
        params_len = optional_params_len
        # RFC 9072: a non-zero Opt Parm Len followed by type 255 introduces
        # a two-byte Extended Opt Parm Length and two-byte parameter lengths
        if (
            optional_params_len
            and open_data[params_start : params_start + 1] == b"\xff"
        ):
            param_len_fmt = "!BH"
            ext_len = open_data[params_start + 1 : params_start + 3]
            params_len = int.from_bytes(ext_len, "big") if len(ext_len) == 2 else 0
            params_start += 3
        params = open_data[params_start : params_start + params_len]

        capabilities = []
        offset = 0
        param_hdr_len = struct.calcsize(param_len_fmt)
        while offset + param_hdr_len <= len(params):
            param_type, param_len = struct.unpack_from(param_len_fmt, params, offset)
            offset += param_hdr_len
            param_end = min(offset + param_len, len(params))
            if param_type == 2:
                while offset + 2 <= param_end:
                    code, length = struct.unpack_from("!BB", params, offset)
                    if offset + 2 + length > param_end:
                        break
                    capabilities.append({"code": code, "length": length})
                    offset += 2 + length
            offset = param_end

        return data, {
            "version": version,
            "my_as": my_as,
            "hold_time": hold_time,
            "bgp_id": str(ipaddress.IPv4Address(bgp_id)),
            "optional_params_len": optional_params_len,
            "capabilities": capabilities,
        }
