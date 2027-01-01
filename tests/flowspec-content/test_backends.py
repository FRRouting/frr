#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the rule compiler and helper without changing kernel state.
No root, BGP session or kernel changes required.
"""

import ctypes as C
import importlib.util
import os
import pathlib
import shlex
import random
import struct
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
ROOT = (
    HERE.parents[2]
    if HERE.parent.name == "flowspec-content"
    else HERE.parent / "frr-integrated"
)
HELPER = ROOT / "tools/flowspec_iptables_helper.py"
if not HELPER.exists():
    HELPER = ROOT.parent / "frr-helper/tools/flowspec_iptables_helper.py"
NATIVE = ROOT / "zebra/zebra_flowspec_compile.c"
if not NATIVE.exists():
    NATIVE = ROOT.parent / "frr-integrated/zebra/zebra_flowspec_compile.c"


class Spec(C.Structure):
    _fields_ = [
        ("argv", C.c_char_p * 256),
        ("argc", C.c_uint),
        ("action_start", C.c_uint),
        ("used", C.c_size_t),
        ("text", C.c_char * 32768),
    ]


class Plan(C.Structure):
    _fields_ = [
        ("spec", Spec * 2),
        ("count", C.c_uint),
        ("dscp", C.c_int),
        ("redirect", C.c_bool),
        ("target", C.c_char * 64),
        ("continue_matching", C.c_bool),
    ]


if HELPER.exists():
    desc = importlib.util.spec_from_file_location("helper", HELPER)
    helper = importlib.util.module_from_spec(desc)
    desc.loader.exec_module(helper)
else:
    helper = None


def num(kind, value, op=0x81, width=1):
    return bytes(
        [kind, op | ({1: 0, 2: 0x10, 4: 0x20, 8: 0x30}[width])]
    ) + value.to_bytes(width, "big")


def pc(content=b"XX", mask=None, otype=2, offset=0):
    if mask is None:
        mask = b"\xff" * len(content)
    return (
        bytes([14, 0x10 | otype])
        + offset.to_bytes(2, "big")
        + bytes([len(content)])
        + content
        + mask
    )


BASE = bytes.fromhex("01200a140002") + num(3, 17) + num(5, 9000, width=2)


def action(rate=0, subtype=6):
    return bytes([0x80, subtype, 0, 0]) + struct.pack("!f", rate)


def eval_bpf(code, packet):
    parts = code.split(",")
    ins = [list(map(int, p.split())) for p in parts[1:]]
    assert int(parts[0]) == len(ins)
    a = x = pcounter = 0
    mem = {}
    while pcounter < len(ins):
        op, jt, jf, k = ins[pcounter]
        pcounter += 1
        if op in (0x30, 0x50, 0xB1):
            at = k + (x if op == 0x50 else 0)
            if at >= len(packet):
                return False
            if op == 0xB1:
                x = (packet[at] & 15) * 4
            else:
                a = packet[at]
        elif op == 0x54:
            a &= k
        elif op == 0x74:
            a >>= k
        elif op in (0x28, 0x48):
            at = k + (x if op == 0x48 else 0)
            if at + 2 > len(packet):
                return False
            a = int.from_bytes(packet[at : at + 2], "big")
        elif op == 0x00:
            a = k
        elif op == 0x02:
            mem[k] = a
        elif op == 0x60:
            a = mem[k]
        elif op == 0x7C:
            a >>= x
        elif op == 0x87:
            a = x
        elif op == 0x61:
            x = mem[k]
        elif op == 0x0C:
            a += x
        elif op == 0x1C:
            a = (a - x) & 0xFFFFFFFF
        elif op == 0x07:
            x = a
        elif op in (0x35, 0x3D):
            pcounter += jt if a >= (x if op == 0x3D else k) else jf
        elif op == 0x15:
            pcounter += jt if a == k else jf
        elif op == 0x06:
            return k != 0
        elif op == 0x16:
            return a != 0
        else:
            raise AssertionError(op)
    raise AssertionError("no return")


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        if NATIVE.exists():
            libpath = pathlib.Path(cls.tmp.name) / "backend.so"
            source = NATIVE.parents[1]
            build = pathlib.Path.cwd()
            # FRR's make check runs pytest from the build tree's tests directory.
            if build.name == "tests":
                build = build.parent
            if not (build / "config.h").is_file():
                build = source
            libdir = build / "lib/.libs"
            subprocess.run(
                [
                    "cc",
                    "-std=gnu11",
                    "-DHAVE_CONFIG_H",
                    "-fms-extensions",
                    *shlex.split(os.environ.get("CPPFLAGS", "")),
                    "-I" + str(build),
                    "-I" + str(build / "lib"),
                    "-I" + str(source),
                    "-I" + str(source / "lib"),
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fPIC",
                    "-shared",
                    str(NATIVE),
                    *shlex.split(os.environ.get("LDFLAGS", "")),
                    "-L" + str(libdir),
                    "-Wl,-rpath," + str(libdir),
                    "-lfrr",
                    "-lm",
                    "-o",
                    str(libpath),
                ],
                check=True,
            )
            cls.lib = C.CDLL(str(libpath))
            cls.lib.zebra_flowspec_add_arg.argtypes = [C.POINTER(Spec), C.c_char_p]
            cls.lib.zebra_flowspec_add_arg.restype = C.c_int
            cls.lib.zebra_flowspec_nlri_cmp.argtypes = [
                C.c_char_p,
                C.c_size_t,
                C.c_char_p,
                C.c_size_t,
            ]
            cls.lib.zebra_flowspec_nlri_cmp.restype = C.c_int
            cls.lib.zebra_flowspec_compile.argtypes = [
                C.c_char_p,
                C.c_size_t,
                C.c_char_p,
                C.c_size_t,
                C.c_char_p,
                C.POINTER(Plan),
            ]
        else:
            cls.lib = None

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def native(self, nlri, ecom=None):
        if self.lib is None:
            self.skipTest("native compiler is in the integrated archive")
        if ecom is None:
            ecom = action()
        plan = Plan()
        rc = self.lib.zebra_flowspec_compile(
            nlri, len(nlri), ecom, len(ecom), b"0123456789abcdefghij", C.byref(plan)
        )
        if rc:
            raise ValueError("unsupported rule")
        return [
            [s.argv[i].decode() for i in range(s.argc)] for s in plan.spec[: plan.count]
        ]

    def builds(self, nlri, ecom=None):
        if ecom is None:
            ecom = action()
        result = []
        if self.lib is not None:
            result += self.native(nlri, ecom)
        if helper is not None:
            result += helper.build_specs(nlri, ecom, False)
        self.assertTrue(result)
        return result

    def rejects(self, nlri, ecom=None):
        if ecom is None:
            ecom = action()
        if self.lib is not None:
            with self.assertRaises(ValueError):
                self.native(nlri, ecom)
        if helper is not None:
            with self.assertRaises(ValueError):
                helper.build_specs(nlri, ecom, False)

    def test_compiler_argument_capacity(self):
        if self.lib is None:
            self.skipTest("native compiler required")
        spec = Spec()
        append = self.lib.zebra_flowspec_add_arg
        for i in range(255):
            self.assertEqual(append(C.byref(spec), b"%s", C.c_char_p(b"x")), 0)
        self.assertEqual(spec.argc, 255)
        self.assertIsNone(spec.argv[255])
        used = spec.used
        self.assertNotEqual(append(C.byref(spec), b"x"), 0)
        self.assertEqual((spec.argc, spec.used), (255, used))
        self.assertIsNone(spec.argv[255])

    def test_compiler_text_capacity(self):
        if self.lib is None:
            self.skipTest("native compiler required")
        spec = Spec()
        append = self.lib.zebra_flowspec_add_arg
        self.assertNotEqual(
            append(C.byref(spec), b"%s", C.c_char_p(b"x" * 32768)), 0
        )
        self.assertEqual((spec.argc, spec.used), (0, 0))
        self.assertIsNone(spec.argv[0])
        self.assertEqual(
            append(C.byref(spec), b"%s", C.c_char_p(b"x" * 32767)), 0
        )
        self.assertEqual((spec.argc, spec.used), (1, 32768))
        self.assertEqual(len(spec.argv[0]), 32767)
        self.assertIsNone(spec.argv[1])
        self.assertNotEqual(append(C.byref(spec), b"x"), 0)
        self.assertEqual((spec.argc, spec.used), (1, 32768))

    def test_udp_drop(self):
        for args in self.builds(BASE + pc()):
            self.assertIn("9000", args)
            self.assertIn("DROP", args)
            self.assertIn("bpf", args)

    def test_otypes(self):
        for otype in range(4):
            data = num(3, 6 if otype == 3 else 17) + pc(otype=otype, offset=31)
            args = self.builds(data)
            bytecodes = [a[a.index("--bytecode") + 1] for a in args]
            self.assertEqual(len(set(bytecodes)), 1)

    def test_255_bytes(self):
        for args in self.builds(BASE + pc(b"A" * 255)):
            programs = [args[i + 1] for i, v in enumerate(args) if v == "--bytecode"]
            self.assertEqual(len(programs), 22)
            self.assertTrue(all(int(p.split(",")[0]) <= 64 for p in programs))

    def test_partial_mask(self):
        self.builds(BASE + pc(b"AB", b"\xf0\x0f"))

    def test_empty_mask(self):
        self.rejects(BASE + pc(b"AB", b"\0\0"))

    def test_zero_length(self):
        self.rejects(BASE + pc(b""))

    def test_truncated(self):
        data = BASE + pc()
        for n in range(len(BASE) + 1, len(data)):
            self.rejects(data[:n])

    def test_duplicate(self):
        self.rejects(num(3, 17) + num(3, 17))

    def test_unordered(self):
        self.rejects(num(5, 80, width=2) + num(3, 17))

    def test_bad_prefix(self):
        self.rejects(bytes([1, 33]) + b"12345")

    def test_bad_ptype(self):
        self.rejects(num(3, 17) + bytes([14, 0x22, 0, 0, 1, 88, 255]))

    def test_bad_otype(self):
        self.rejects(num(3, 17) + bytes([14, 0x14, 0, 0, 1, 88, 255]))

    def test_conflict(self):
        self.rejects(num(3, 6) + pc(otype=2))

    def test_port_expansion(self):
        if self.lib is not None:
            self.assertEqual(len(self.native(num(5, 80, width=2))), 2)
        if helper:
            self.assertEqual(
                len(helper.build_specs(num(5, 80, width=2), action(), False)), 2
            )

    def test_first_numeric_and_bit_is_ignored(self):
        self.assertEqual(
            self.native(num(3, 17) + num(5, 80, width=2)),
            self.native(num(3, 17) + num(5, 80, op=0xC1, width=2)),
        )

    def test_numeric_operator_sets(self):
        # (destination port >= 80 AND <= 82) OR destination port == 90.
        args, = self.native(num(3, 17) + bytes([5, 3, 80, 0x45, 82, 0x81, 90]))
        self.assertEqual(args[args.index("--dports") + 1], "80:82,90")

        for kind, location in (
            (7, "0>>22&0x3c@0>>24&0xff"),
            (8, "0>>22&0x3c@0>>16&0xff"),
            (10, "0&0xffff"),
            (11, "0>>16&0xfc>>2"),
        ):
            with self.subTest(component=kind):
                args, = self.native(bytes([kind, 1, 32, 0x81, 46]))
                self.assertIn(f"{location}=32,46", args)

    def test_numeric_u32_union_across_matches(self):
        selected = set(range(1, 40, 2))
        nlri = bytes([11]) + bytes(
            value
            for dscp in sorted(selected)
            for value in (0x81 if dscp == max(selected) else 1, dscp)
        )
        args, = self.native(nlri)
        matches = []
        for i, arg in enumerate(args):
            if arg != "--u32":
                continue
            location, values = args[i + 1].split("=", 1)
            self.assertEqual(location, "0>>16&0xfc>>2")
            spans = [tuple(map(int, span.split(":"))) for span in values.split(",")]
            self.assertLessEqual(len(spans), 10)
            matches.append(spans)
        self.assertGreater(len(matches), 1)
        for dscp in range(64):
            matched = all(
                any(span[0] <= dscp <= span[-1] for span in spans) for spans in matches
            )
            self.assertEqual(matched, dscp in selected)

    def test_protocol_range(self):
        self.builds(num(3, 6, op=0x83) + pc(otype=2))

    def matches_native(self, nlri, packet):
        args, = self.native(nlri)
        code = [args[i + 1] for i, arg in enumerate(args) if arg == "--bytecode"]
        self.assertTrue(code)
        self.assertTrue(all(int(program.split(",")[0]) <= 64 for program in code))
        return all(eval_bpf(program, packet) for program in code)

    def test_protocol_operator_sets(self):
        # (protocol > 5 AND protocol < 8) OR protocol == 17.
        nlri = bytes([3, 2, 5, 0x44, 8, 0x81, 17])
        for proto in range(256):
            packet = bytearray(20)
            packet[9] = proto
            self.assertEqual(self.matches_native(nlri, packet), proto in (6, 7, 17))
        packet[9] = 0
        self.assertTrue(self.matches_native(num(3, 0), packet))
        packet[9] = 1
        self.assertFalse(self.matches_native(num(3, 0), packet))
        args = self.native(bytes([3, 1, 6, 0x81, 17]) + num(5, 80))
        self.assertEqual([entry[1] for entry in args], ["6", "17"])

    def test_tcp_flag_operators_and_width(self):
        # NS OR (SYN AND NOT ACK), with a TCP header after IPv4 options.
        nlri = bytes([9, 0x10, 1, 0, 0, 2, 0xc2, 16])
        packet = bytearray(44)
        packet[0], packet[9] = 0x46, 6
        packet[2:4] = len(packet).to_bytes(2, "big")
        for flags, expected in (
            (0x5000, False), (0x5002, True), (0x5012, False),
            (0x5100, True), (0x5112, True),
        ):
            packet[36:38] = flags.to_bytes(2, "big")
            self.assertEqual(self.matches_native(nlri, packet), expected)
        # A two-byte MATCH masks out the data-offset nibble, even when requested.
        self.assertFalse(self.matches_native(num(9, 0x5000, op=0x81, width=2), packet))
        self.assertFalse(self.matches_native(nlri, packet[:37]))
        with self.assertRaises(ValueError):
            self.native(num(9, 2, width=4))

    def test_tcp_flag_bitmap_stays_within_inline_limit(self):
        # Use a different selected value in every 32-value span of the TCP field.
        operands = [word * 32 + (word % 32) for word in range(128)]
        flags = bytes([9]) + b"".join(
            bytes([0x11]) + value.to_bytes(2, "big")
            + bytes([0x52 if i < len(operands) - 1 else 0xd2])
            + (0x0fff ^ value).to_bytes(2, "big")
            for i, value in enumerate(operands)
        )
        args, = self.native(flags + pc(b"X" * 255, b"\x7f" * 255, otype=3))
        programs = [args[i + 1] for i, arg in enumerate(args) if arg == "--bytecode"]
        self.assertGreater(len(programs), 22)
        self.assertTrue(all(int(program.split(",")[0]) <= 64 for program in programs))

        args, = self.native(flags)
        programs = [args[i + 1] for i, arg in enumerate(args) if arg == "--bytecode"]
        packet = bytearray(40)
        packet[0], packet[9] = 0x45, 6
        packet[2:4] = len(packet).to_bytes(2, "big")
        for value in range(4096):
            packet[32:34] = (0x5000 | value).to_bytes(2, "big")
            self.assertEqual(all(eval_bpf(code, packet) for code in programs), value in operands)

    def test_fragment_flag_operators(self):
        first_or_last = bytes([12, 0, 4, 0x80, 8])
        first_and_is_fragment = num(12, 6)
        for field, isf, either in (
            (0, False, False), (0x4000, False, False), (0x2000, False, True),
            (0x2001, True, False), (1, True, True),
        ):
            packet = bytearray(20)
            packet[6:8] = field.to_bytes(2, "big")
            self.assertEqual(self.matches_native(num(12, 2), packet), isf)
            self.assertEqual(self.matches_native(first_or_last, packet), either)
            self.assertFalse(self.matches_native(first_and_is_fragment, packet))
            # Ignore receiver-side reserved bits in both the operator and mask.
            self.assertEqual(self.matches_native(num(12, 0x14, op=0xcd), packet), field == 0x2000)
        with self.assertRaises(ValueError):
            self.native(num(12, 2, width=2))

    def test_dscp_marking(self):
        if self.lib is None:
            self.skipTest("requires native compiler")
        nlri = num(3, 17)
        for extra in (b"", action(100), bytes.fromhex("010cc63364020000")):
            communities = bytes.fromhex("8009ffffffffffe0") + extra
            plan = Plan()
            self.assertEqual(self.lib.zebra_flowspec_compile(
                nlri, len(nlri), communities, len(communities), b"test", C.byref(plan)
            ), 0)
            self.assertEqual(plan.dscp, 32)
        with self.assertRaises(ValueError):
            self.native(nlri, bytes.fromhex("80090000000000208009000000000021"))

    def test_rates(self):
        for subtype in (6, 12):
            for rate in (0, 1, 100, 100000):
                self.builds(BASE + pc(), action(rate, subtype))

    def test_hashlimit_burst_keeps_the_configured_rate(self):
        cases = (
            (9001, 6, 0.25, "1b/second", "1"),
            (9001, 6, 10.5, "11b/second", "11"),
            (9001, 6, 999999, "999999b/second", "999999"),
            (9001, 6, 1000000, "1000000b/second", "1000000"),
            (9001, 6, 1250000, "1250000b/second", None),
            (9001, 6, 4294967040, "4294967040b/second", None),
            (9002, 12, 10, "10/second", "1"),
        )
        for port, subtype, rate, expected_rate, expected_burst in cases:
            with self.subTest(port=port, rate=rate):
                nlri = bytes.fromhex("01200a140002") + num(3, 17) + num(5, port, width=2) + pc()
                (args,) = self.native(nlri, action(rate, subtype))
                self.assertEqual(args[args.index("--hashlimit-above") + 1], expected_rate)
                if expected_burst is None:
                    self.assertNotIn("--hashlimit-burst", args)
                else:
                    self.assertEqual(args[args.index("--hashlimit-burst") + 1], expected_burst)

        with self.assertRaises(ValueError):
            self.native(BASE + pc(), action(2**32))

    def test_invalid_pps(self):
        for rate in (0.5, 1.5, 16777218, float("inf"), float("nan")):
            self.rejects(BASE + pc(), action(rate, 12))

    def test_negative_rate_becomes_discard(self):
        for subtype in (6, 12):
            (args,) = self.native(BASE + pc(), action(-1, subtype))
            self.assertEqual(args[-2:], ["-j", "DROP"])
            self.assertNotIn("hashlimit", args)

    def test_missing_action(self):
        self.rejects(BASE + pc(), b"")

    def test_multiple_actions(self):
        self.rejects(BASE + pc(), action() + action(10, 12))

    def test_unknown_action(self):
        self.rejects(BASE + pc(), action() + bytes.fromhex("8007000000000002"))

    def test_terminal_action_and_redirect_rate(self):
        redirect = bytes.fromhex("010cc63364020000")
        traffic_action = bytes.fromhex("8007000000000001")
        attrs = redirect + action(10, 12) + traffic_action
        plan = Plan()
        nlri = BASE + pc()
        self.assertEqual(
            self.lib.zebra_flowspec_compile(nlri, len(nlri), attrs, len(attrs), b"test", C.byref(plan)),
            0,
        )
        self.assertTrue(plan.redirect)
        self.assertTrue(plan.continue_matching)

    def test_tcp_flags(self):
        self.builds(num(3, 6) + num(9, 2))

    def test_fragment(self):
        for flag in (1, 2, 4, 8):
            self.builds(num(12, flag))

    def test_icmp(self):
        self.builds(num(3, 1) + num(7, 8) + num(8, 0))

    def test_dscp_length(self):
        self.builds(num(10, 1000, width=2) + num(11, 32))

    def test_fuzz_bpf_parity(self):
        if helper is None or self.lib is None:
            self.skipTest("requires both archives side by side")
        rng = random.Random(42)
        for _ in range(250):
            n = rng.randrange(1, 256)
            content = rng.getrandbits(n * 8).to_bytes(n, "little")
            mask = rng.getrandbits(n * 8).to_bytes(n, "little")
            if not any(mask):
                mask = b"\xff" + mask[1:]
            otype = rng.randrange(2)
            nlri = num(3, 17) + pc(
                content, mask, otype, rng.randrange(65536)
            )
            a = self.native(nlri)[0]
            b = helper.build_spec(nlri, action(), False)
            aa = [a[i + 1] for i, v in enumerate(a) if v == "--bytecode"]
            bb = [b[i + 1] for i, v in enumerate(b) if v == "--bytecode"]
            self.assertEqual(aa, bb)
            self.assertTrue(all(int(code.split(",")[0]) <= 64 for code in aa))

    def test_bpf_packet_semantics(self):
        for otype in range(4):
            proto = 6 if otype == 3 else 17
            ip = bytearray(24)
            ip[0] = 0x46
            transport = bytearray(24 if proto == 6 else 8)
            ip[2:4] = (len(ip) + len(transport) + 100).to_bytes(2, "big")
            ip[9] = proto
            if proto == 6:
                transport[12] = 0x60
            else:
                transport[4:6] = (len(transport) + 100).to_bytes(2, "big")
            packet = ip + transport + bytearray(b"Z" * 100)
            base = [0, len(ip), len(ip) + 8, len(ip) + len(transport)][otype]
            pattern = bytes(range(40))
            offset = 7
            packet[base + offset : base + offset + 40] = pattern
            for args in self.builds(
                num(3, proto) + pc(pattern, otype=otype, offset=offset)
            ):
                codes = [args[i + 1] for i, v in enumerate(args) if v == "--bytecode"]
                self.assertTrue(all(eval_bpf(c, packet) for c in codes))
                bad = packet.copy()
                bad[base + offset + 39] ^= 1
                self.assertFalse(all(eval_bpf(c, bad) for c in codes))
                self.assertFalse(
                    all(eval_bpf(c, packet[: base + offset + 39]) for c in codes)
                )

    def test_transport_content_stays_within_protocol_lengths(self):
        if self.lib is None:
            self.skipTest("requires native compiler")
        for otype, protocol, transport_length in ((2, 17, 8), (3, 6, 24)):
            with self.subTest(otype=otype):
                ip_length = 24
                payload_start = ip_length + transport_length
                packet = bytearray(payload_start) + b"ZXY!"
                packet[0] = 0x46
                packet[2:4] = len(packet).to_bytes(2, "big")
                packet[9] = protocol
                if otype == 2:
                    packet[ip_length + 4 : ip_length + 6] = b"\x00\x0c"
                else:
                    packet[ip_length + 12] = 0x60

                args, = self.native(pc(b"XY?", b"\xff\xff\x00", otype, offset=1))
                code = args[args.index("--bytecode") + 1]
                self.assertTrue(eval_bpf(code, packet))

                # Bytes outside the declared IP length are unavailable even
                # if the packet buffer still contains them.
                short_ip = packet.copy()
                short_ip[2:4] = (len(packet) - 1).to_bytes(2, "big")
                self.assertFalse(eval_bpf(code, short_ip))
                self.assertFalse(eval_bpf(code, packet[:-1]))
                short_ip[2:4] = (ip_length - 1).to_bytes(2, "big")
                self.assertFalse(eval_bpf(code, short_ip))

                if otype == 2:
                    for udp_length in (0, 7, 8, 11, 12):
                        with self.subTest(udp_length=udp_length):
                            packet[ip_length + 4 : ip_length + 6] = udp_length.to_bytes(2, "big")
                            self.assertEqual(eval_bpf(code, packet), udp_length == 12)
                    # The first fragment may contain the complete match window
                    # even if the UDP Length includes bytes in later fragments.
                    packet.extend(b"ZZZZ")
                    packet[2:4] = len(packet).to_bytes(2, "big")
                    packet[6:8] = b"\x20\x00"
                    packet[ip_length + 4 : ip_length + 6] = b"\x00\x30"
                    self.assertTrue(eval_bpf(code, packet))
                else:
                    for offset_words in (0, 4, 5, 6, 15):
                        with self.subTest(tcp_data_offset=offset_words):
                            candidate = packet.copy()
                            candidate[ip_length + 12] = offset_words << 4
                            pos = ip_length + offset_words * 4 + 1
                            if offset_words < 6:
                                candidate[pos : pos + 3] = b"XY!"
                            self.assertEqual(
                                eval_bpf(code, candidate), offset_words in (5, 6)
                            )

    def test_transport_bpf_programs_fit_inline_instruction_limit(self):
        if self.lib is None:
            self.skipTest("requires native compiler")
        for otype in (2, 3):
            args, = self.native(pc(b"X" * 255, b"\x7f" * 255, otype))
            programs = [args[i + 1] for i, arg in enumerate(args) if arg == "--bytecode"]
            self.assertGreater(len(programs), 1)
            self.assertTrue(all(int(code.split(",")[0]) <= 64 for code in programs))

    def test_sparse_mask_chunks(self):
        self.builds(BASE + pc(b"A" * 255, b"\xff" + b"\0" * 253 + b"\xff"))

    def test_packet_must_include_masked_tail(self):
        packet = b"\x45" + b"\0" * 18 + b"X"
        for args in self.builds(pc(b"XY", b"\xff\0", otype=0, offset=19)):
            codes = [args[i + 1] for i, arg in enumerate(args) if arg == "--bytecode"]
            self.assertFalse(all(eval_bpf(code, packet) for code in codes))
            self.assertTrue(all(eval_bpf(code, packet + b"Z") for code in codes))

    def test_fragment_guard_applies_to_transport_payload(self):
        for otype in range(4):
            for args in self.builds(pc(otype=otype)):
                with self.subTest(otype=otype):
                    guarded = any("0x1fff" in arg for arg in args)
                    self.assertEqual(guarded, otype in (2, 3))

    def test_nlri_precedence(self):
        if self.lib is None:
            self.skipTest("native compiler is in the integrated archive")
        compare = self.lib.zebra_flowspec_nlri_cmp
        pairs = (
            (pc(b"ABC", otype=0), pc(b"AB", otype=3)),
            (pc(otype=3), pc(otype=2)),
            (pc(offset=256), pc(offset=255)),
            (pc(b"\x7fX"), pc(b"\x80X")),
            (pc(mask=b"\x7f\xff"), pc(mask=b"\x80\xff")),
            (bytes.fromhex("01200a140002") + pc(), bytes.fromhex("01180a1400") + pc(b"ABC")),
            (num(3, 6) + pc(), num(3, 17) + pc(b"ABC")),
            (num(3, 17) + pc(), pc(b"ABC")),
            (pc(), b""),
        )
        for higher, lower in pairs:
            self.assertLess(compare(higher, len(higher), lower, len(lower)), 0)
            self.assertGreater(compare(lower, len(lower), higher, len(higher)), 0)
            self.assertEqual(compare(higher, len(higher), higher, len(higher)), 0)

    def test_redirect_encoding(self):
        ecom = bytes.fromhex("8008fde800000064")
        if self.lib is not None:
            plan = Plan()
            self.assertEqual(
                self.lib.zebra_flowspec_compile(
                    BASE, len(BASE), ecom, len(ecom), b"test", C.byref(plan)
                ),
                0,
            )
            self.assertTrue(plan.redirect)
            self.assertEqual(plan.target, b"65000:100")
        if helper is not None:
            old = helper.vpn
            helper.vpn = lambda target: {"mark": 100, "table": 100}
            try:
                self.assertIn("MARK", helper.build_spec(BASE, ecom, False))
            finally:
                helper.vpn = old

    def test_redirect_to_explicit_ip_encoding(self):
        if self.lib is None:
            self.skipTest("requires native compiler")
        for nlri in (BASE, BASE + pc()):
            plan = Plan()
            ecom = bytes.fromhex("010cc63364020000")
            self.assertEqual(
                self.lib.zebra_flowspec_compile(nlri, len(nlri), ecom, len(ecom), b"test", C.byref(plan)),
                0,
            )
            self.assertTrue(plan.redirect)
            self.assertEqual(plan.target, b"")

            copy = bytes.fromhex("010cc63364020001")
            self.assertNotEqual(
                self.lib.zebra_flowspec_compile(nlri, len(nlri), copy, len(copy), b"test", C.byref(plan)),
                0,
            )

    def test_helper_expansion_rollback(self):
        if helper is None:
            self.skipTest("requires helper archive")
        installed = []
        oldipt = helper.iptables
        oldsave = helper.save_state

        def fake(args, ok=(0,)):
            if args[2] == "-C":
                return 0 if tuple(args[4:]) in installed else 1
            if args[2] == "-I":
                if installed:
                    raise RuntimeError("injected second installation failure")
                installed.append(tuple(args[5:]))
                return 0
            if args[2] == "-D":
                installed.remove(tuple(args[4:]))
                return 0
            raise AssertionError(args)

        helper.iptables = fake
        helper.save_state = lambda: None
        helper.installed_rules.clear()
        try:
            with self.assertRaises(RuntimeError):
                helper.apply(1, num(5, 80, width=2), action())
            self.assertFalse(installed)
            self.assertTrue(helper.installed_rules)
            helper.apply(2, num(5, 80, width=2), b"")
            self.assertFalse(helper.installed_rules)
        finally:
            helper.iptables = oldipt
            helper.save_state = oldsave

    def test_helper_install_replace_withdraw(self):
        if helper is None:
            self.skipTest("requires helper archive")
        store = set()
        save = helper.save_state
        ipt = helper.iptables

        def fake(args, ok=(0,)):
            table = args[1]
            op = args[2]
            offset = 5 if op == "-I" else 4
            key = (table, tuple(args[offset:]))
            if op == "-C":
                return 0 if key in store else 1
            if op == "-I":
                store.add(key)
                return 0
            if op == "-D":
                store.remove(key)
                return 0
            raise AssertionError(args)

        helper.iptables = fake
        helper.save_state = lambda: None
        helper.installed_rules.clear()
        try:
            nlri = BASE + pc()
            helper.apply(1, nlri, action())
            self.assertEqual(len(store), 1)
            helper.apply(1, nlri, action())
            self.assertEqual(len(store), 1)
            helper.apply(1, nlri, action(100, 12))
            self.assertEqual(len(store), 1)
            helper.apply(2, nlri, b"")
            self.assertEqual(len(store), 0)
        finally:
            helper.iptables = ipt
            helper.save_state = save
            helper.installed_rules.clear()


if __name__ == "__main__":
    unittest.main(verbosity=2)
