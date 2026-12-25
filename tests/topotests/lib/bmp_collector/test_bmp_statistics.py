# SPDX-License-Identifier: ISC

import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, CWD)

from bmp import BMPCodes, BMPMsg, BMPStatisticsReport


class TestBMPStatisticsReport(unittest.TestCase):
    def test_statistics_report_is_logged_with_peer_and_counters(self):
        peer_header = struct.pack(
            "!BB8s16sI4sII",
            BMPCodes.BMP_PEER_LOC_RIB_INSTANCE,
            0,
            b"\0" * 8,
            b"\0" * 16,
            65001,
            ipaddress.IPv4Address("192.0.2.1").packed,
            1,
            2,
        )
        statistics = struct.pack("!I", 3)
        statistics += struct.pack("!HHI", 0, 4, 7)
        statistics += struct.pack("!HHQ", 7, 8, 9)
        statistics += struct.pack("!HHI", 65531, 4, 11)
        payload = peer_header + statistics
        packet = (
            struct.pack(
                "!BIB",
                BMPCodes.VERSION,
                BMPMsg.MIN_LEN + len(payload),
                BMPCodes.BMP_MSG_TYPE_STATISTICS_REPORT,
            )
            + payload
        )

        with tempfile.TemporaryDirectory() as directory:
            log_file = os.path.join(directory, "bmp.log")
            self.assertEqual(BMPMsg.dissect(packet, log_file=log_file), b"")
            self.assertTrue(os.path.exists(log_file))
            with open(log_file) as logs:
                message = json.loads(logs.readline())

        self.assertEqual(message["bmp_log_type"], "statistics")
        self.assertEqual(message["peer_type"], "loc-rib instance")
        self.assertEqual(message["peer_asn"], 65001)
        self.assertEqual(message["counters"], {"0": 7, "7": 9, "65531": 11})

    def test_truncated_statistics_are_rejected(self):
        peer_header = struct.pack(
            "!BB8s16sI4sII",
            BMPCodes.BMP_PEER_LOC_RIB_INSTANCE,
            0,
            b"\0" * 8,
            b"\0" * 16,
            65001,
            ipaddress.IPv4Address("192.0.2.1").packed,
            1,
            2,
        )
        truncated_payloads = [
            b"\0\0",
            struct.pack("!I", 1) + b"\0",
            struct.pack("!I", 1) + struct.pack("!HH", 0, 4) + b"\0\0",
        ]
        for payload in truncated_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises((ValueError, struct.error)):
                    BMPStatisticsReport.dissect(peer_header + payload)


if __name__ == "__main__":
    unittest.main()
