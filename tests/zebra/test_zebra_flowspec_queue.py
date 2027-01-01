# SPDX-License-Identifier: GPL-2.0-or-later
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform != "linux", reason="Packet Content uses Linux iptables")
@pytest.mark.parametrize("scenario", range(1, 17))
def test_zebra_flowspec_queue(scenario):
    binary = Path.cwd() / "zebra/test_zebra_flowspec_queue"
    if not binary.is_file():
        pytest.skip("Zebra was not built")
    subprocess.run([str(binary), str(scenario)], check=True, timeout=12)


@pytest.mark.skipif(
    sys.platform != "linux", reason="Packet Content uses Linux iptables"
)
def test_zebra_flowspec_backend():
    binary = Path.cwd() / "zebra/test_zebra_flowspec_backend"
    if not binary.is_file():
        pytest.skip("Zebra was not built")
    subprocess.run([str(binary)], check=True, timeout=12)
