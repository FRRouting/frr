# SPDX-License-Identifier: GPL-2.0-or-later
import subprocess
from pathlib import Path


def test_flowspec_dispatch():
    subprocess.run([str(Path.cwd() / "bgpd/test_flowspec_dispatch")], check=True)
