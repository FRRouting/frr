#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pathd_pceps.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by
# Lincoln Thurlow
#

"""Verify PCEPS authentication before pathd can exchange PCEP messages."""

import hashlib
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.pathd]

CWD = Path(__file__).resolve().parent
CERTS = None
MOCK_PCE = CWD.parent / "pathd_pcep_steering_topo1" / "mock_pce.py"
sys.path.append(str(MOCK_PCE.parent))
from mock_pce import TCP_MD5SIG_EXT, md5_option  # noqa: E402

PCE_PORT = 14189
HELD = "PCE in use, the change applies when the session is cleared"
# A closing MD5 socket can hold its 4-tuple: each MD5 test uses its own port
MD5_PORTS = (14190, 14191, 14192)
MD5_KEY = ("--md5-key", "secret")
CA_CONFIG = """[ca]
default_ca = test
[test]
database = index.txt
new_certs_dir = .
certificate = ca.pem
private_key = ca.key
rand_serial = yes
unique_subject = no
default_md = sha256
default_days = 3650
default_crl_days = 3650
policy = any
[any]
commonName = supplied
"""
EXPIRED = ["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"]
LEAVES = {
    "pcc": ("clientAuth", "DNS:pcc.test", []),
    "pce": ("serverAuth", "DNS:pce.test,IP:127.0.0.1,IP:::1", []),
    "pce-client-only": ("clientAuth", "DNS:pce-client-only.test,IP:127.0.0.1", []),
    "pce-expired": ("serverAuth", "DNS:pce-expired.test,IP:127.0.0.1", EXPIRED),
}


def openssl(command, *extra):
    args = ["openssl", *command.split(), *extra]
    subprocess.run(args, cwd=CERTS, check=True, capture_output=True)


def make_certificates():
    ec_key = "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out"
    sign = "ca -batch -notext -config ca.cnf"

    CERTS.mkdir(mode=0o755, exist_ok=True)
    (CERTS / "ca.cnf").write_text(CA_CONFIG)
    (CERTS / "index.txt").write_text("")
    openssl(f"{ec_key} ca.key")
    openssl(
        "req -x509 -new -key ca.key -days 3650 -subj /CN=ca.test -out ca.pem",
        *["-addext", "basicConstraints=critical,CA:TRUE"],
        *["-addext", "keyUsage=critical,keyCertSign,cRLSign"],
    )
    for name, (usage, san, dates) in LEAVES.items():
        ext = f"basicConstraints=CA:FALSE\nextendedKeyUsage={usage}\n"
        (CERTS / f"{name}.ext").write_text(ext + f"subjectAltName={san}\n")
        openssl(f"{ec_key} {name}.key")
        openssl(f"req -new -key {name}.key -subj /CN={name}.test -out {name}.csr")
        openssl(f"{sign} -extfile {name}.ext -in {name}.csr -out {name}.pem", *dates)
    openssl(f"{sign} -gencrl -out clear.crl")
    openssl(f"{sign} -revoke pce.pem")
    openssl(f"{sign} -gencrl -out revoked.crl")
    for path in CERTS.iterdir():
        path.chmod(0o644)


def pcc_credentials():
    return f"cert-file {CERTS / 'pcc.pem'} key-file {CERTS / 'pcc.key'}"


def fingerprint(name):
    der = ssl.PEM_cert_to_DER_cert((CERTS / f"{name}.pem").read_text())
    return hashlib.sha256(der).hexdigest()


def ca_trust(peer_name, crl=None):
    command = (
        f"pceps ca-file {CERTS / 'ca.pem'} {pcc_credentials()} peer-name {peer_name}"
    )
    if crl:
        command += f" crl-file {CERTS / crl}"
    return command


def pin_trust(*names):
    pins = ",".join(fingerprint(name) for name in names)
    return f"pceps fingerprint {pins} {pcc_credentials()}"


def tls_args(cert="pce"):
    return [
        "--tls-ca",
        str(CERTS / "ca.pem"),
        "--tls-cert",
        str(CERTS / f"{cert}.pem"),
        "--tls-key",
        str(CERTS / f"{cert}.key"),
    ]


def build_topo(tgen):
    tgen.add_router("r1")


def trust(kind, *args):
    return ca_trust(*args) if kind == "ca" else pin_trust(*args)


def setup_module(mod):
    global CERTS

    if not shutil.which("openssl"):
        pytest.skip("openssl is required to create the test certificates")
    tgen = Topogen(build_topo, mod.__name__)
    CERTS = Path(tgen.logdir) / "certs"
    make_certificates()
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_frr_config(extra_daemons=[("pathd", " -M pathd_pcep")])
    tgen.start_router()
    assert not tgen.routers_have_failure(), tgen.errors
    status = router.vtysh_cmd("show sr-te pcep session json", isjson=True)
    if status.get("pcepsSupported") is False:
        tgen.stop_topology()
        pytest.skip("pathd was built without GnuTLS support")
    assert status.get("pcepsSupported") is True, status


def teardown_module(_mod):
    get_topogen().stop_topology()


def router():
    return get_topogen().gears["r1"]


def configure(commands):
    return router().vtysh_cmd(
        "configure terminal\nsegment-routing\ntraffic-eng\npcep\n" + commands
    )


def add_peer(name, address="127.0.0.1", trust=None, port=PCE_PORT):
    family = "ipv6" if ":" in address else "ip"
    lines = [f"pce {name}", f"address {family} {address} port {port}"]
    if trust:
        lines.append(trust)
    output = configure("\n".join([*lines, "exit", "pcc", f"peer {name}"]))
    assert "%" not in output, output


def remove_peer(name):
    configure(f"pcc\nno peer {name}\nexit\nno pce {name}")


def session(name):
    return router().vtysh_cmd(f"show sr-te pcep session {name} json", isjson=True)


def wait_session(name, up=True):
    _, result = topotest.run_and_expect(
        lambda: session(name).get("sessionStatus") == "UP", up, count=60, wait=0.5
    )
    assert result == up, session(name)


def wait_tls_failure(name):
    _, failed = topotest.run_and_expect(
        lambda: bool(session(name).get("tlsLastFailure")), True, count=60, wait=0.5
    )
    assert failed, session(name)
    return session(name)["tlsLastFailure"]


def wait_for_log(path, check):
    def read():
        return path.read_text() if path.exists() else ""

    _, result = topotest.run_and_expect(lambda: check(read()), True, count=60, wait=0.5)
    assert result, read()
    return read()


@contextmanager
def mock_pce(label, *options, address="127.0.0.1", port=PCE_PORT):
    log = Path(get_topogen().logdir) / "r1" / f"{label}-pce.log"
    args = [sys.executable, str(MOCK_PCE), "--address", address]
    args += ["--port", str(port), "--session-only", "--log", str(log)]
    with router().popen([*args, *options]) as process:
        try:
            wait_for_log(log, lambda text: "LISTENING" in text)
            yield log
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


ACCEPTED = {
    "dns": ("127.0.0.1", ("ca", "pce.test")),
    "ipv4": ("127.0.0.1", ("ca", "127.0.0.1")),
    "ipv6": ("::1", ("ca", "::1")),
    "crl-clear": ("127.0.0.1", ("ca", "pce.test", "clear.crl")),
    "pin": ("127.0.0.1", ("pin", "pcc", "pce")),
}


@pytest.mark.parametrize("label", ACCEPTED)
def test_pceps_accepts_pce(label):
    address, spec = ACCEPTED[label]
    command = trust(*spec)
    name = f"accept-{label}"
    with mock_pce(name, *tls_args(), address=address) as log:
        try:
            add_peer(name, address, command)
            assert command in router().vtysh_cmd("show running-config")
            text = wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            assert "RECV-STARTTLS" in text, text
            assert "TLS-ESTABLISHED TLSv1.3" in text, text
            wait_session(name)
            status = session(name)
            assert status["transport"] == "TLS", status
            assert status["tlsVersion"] == "TLS1.3", status
            assert status["tlsCipher"], status

            router().vtysh_cmd(f"clear sr-te pcep session {name}")
            wait_for_log(log, lambda data: data.count("TLS-ESTABLISHED") >= 2)
            wait_session(name)
        finally:
            remove_peer(name)


def test_pceps_tls12_pce_sending_starttls_first():
    with mock_pce("tls12", *tls_args(), "--tls12-only", "--starttls-first") as log:
        try:
            add_peer("tls12", trust=ca_trust("pce.test"))
            text = wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            assert "TLS-ESTABLISHED TLSv1.2" in text, text
            wait_session("tls12")
            status = session("tls12")
            assert status["tlsVersion"] == "TLS1.2", status
            assert "AES_128_GCM" in status["tlsCipher"].replace("-", "_"), status
        finally:
            remove_peer("tls12")


REFUSED = {
    "wrong-name": ("pce", ("ca", "wrong.test"), None),
    "wrong-ip": ("pce", ("ca", "192.0.2.99"), None),
    "crl-revoked": ("pce", ("ca", "pce.test", "revoked.crl"), "revoked"),
    "ca-expired": ("pce-expired", ("ca", "pce-expired.test"), "expired"),
    "ca-client-only": ("pce-client-only", ("ca", "pce-client-only.test"), None),
    "pin-mismatch": ("pce", ("pin", "pcc"), "fingerprint"),
    "pin-expired": ("pce-expired", ("pin", "pce-expired"), None),
    "pin-client-only": ("pce-client-only", ("pin", "pce-client-only"), None),
}


@pytest.mark.parametrize("label", REFUSED)
def test_pceps_refuses_pce_certificate(label):
    cert, spec, reason = REFUSED[label]
    name = f"refuse-{label}"
    with mock_pce(name, *tls_args(cert)) as log:
        try:
            add_peer(name, trust=trust(*spec))
            failure = wait_tls_failure(name)
            if reason:
                assert reason in failure.lower(), failure
            text = wait_for_log(log, lambda data: data.count("SESSION-END") >= 2)
            assert "RECV-STARTTLS" in text, text
            assert "RECV-OPEN" not in text, text
            assert session(name).get("sessionStatus") != "UP", session(name)
        finally:
            remove_peer(name)


@pytest.mark.parametrize("value", [3, 4])
def test_pceps_starttls_refused_by_pce(value):
    name = f"refusal-{value}"
    with mock_pce(name, *tls_args(), "--starttls-refusal", str(value)) as log:
        try:
            add_peer(name, trust=ca_trust("pce.test"))
            text = wait_for_log(log, lambda data: data.count("SESSION-END") >= 3)
            assert f"SENT-STARTTLS-REFUSAL {value}" in text, text
            assert "RECV-OPEN" not in text, text
            assert wait_tls_failure(name)
            assert session(name).get("sessionStatus") != "UP", session(name)
        finally:
            remove_peer(name)


def test_pceps_plain_pce_gets_pcerr():
    with mock_pce("plain-pce") as log:
        try:
            add_peer("plain-pce", trust=ca_trust("pce.test"))
            text = wait_for_log(log, lambda data: "RECV-ERROR type=1 value=1" in data)
            assert "RECV-OPEN" not in text, text
            assert wait_tls_failure("plain-pce")
            assert session("plain-pce").get("sessionStatus") != "UP"
        finally:
            remove_peer("plain-pce")


def test_pceps_late_starttls_gets_pcerr():
    with mock_pce("late", *tls_args(), "--late-starttls") as log:
        try:
            add_peer("late", trust=ca_trust("pce.test"))
            text = wait_for_log(log, lambda data: "RECV-ERROR type=25 value=1" in data)
            assert "TLS-ESTABLISHED" in text, text
            assert "RECV-OPEN" in text, text
            wait_session("late", up=False)
        finally:
            remove_peer("late")


def test_pceps_corrected_fingerprint_connects():
    with mock_pce("repin", *tls_args()) as log:
        try:
            add_peer("repin", trust=pin_trust("pcc"))
            text = wait_for_log(log, lambda data: data.count("SESSION-END") >= 3)
            assert "RECV-OPEN" not in text, text
            output = configure(f"pce repin\n{pin_trust('pcc', 'pce')}")
            assert "%" not in output, output
            wait_for_log(log, lambda data: "RECV-OPEN" in data)
            wait_session("repin")
        finally:
            remove_peer("repin")


def test_plain_pcep_without_pceps():
    with mock_pce("plain") as log:
        try:
            add_peer("plain")
            text = wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            assert "RECV-STARTTLS" not in text, text
            wait_session("plain")
            assert session("plain")["transport"] == "TCP"
        finally:
            remove_peer("plain")


def stays_up(name, log):
    def reset():
        return "SESSION-END" in log.read_text()

    _, result = topotest.run_and_expect(reset, True, count=30, wait=0.5)
    assert not result, log.read_text()
    assert session(name)["sessionStatus"] == "UP", session(name)


def test_no_pceps_returns_to_plain_pcep_once_cleared():
    try:
        with mock_pce("to-plain-tls", *tls_args()) as log:
            add_peer("to-plain", trust=ca_trust("pce.test"))
            wait_session("to-plain")
            assert HELD in configure("pce to-plain\nno pceps")
            stays_up("to-plain", log)
            assert session("to-plain")["transport"] == "TLS"
        with mock_pce("to-plain") as log:
            router().vtysh_cmd("clear sr-te pcep session to-plain")
            wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            wait_session("to-plain")
            assert session("to-plain")["transport"] == "TCP"
    finally:
        remove_peer("to-plain")


def invalid_settings():
    credentials = pcc_credentials()
    return {
        "relative ca-file": f"pceps ca-file ca.pem {credentials} peer-name pce.test",
        "relative cert-file": ca_trust("pce.test").replace(
            str(CERTS / "pcc.pem"), "p.pem"
        ),
        "relative crl-file": ca_trust("pce.test") + " crl-file clear.crl",
        "long peer-name": ca_trust("p" * 256),
        "short fingerprint": f"pceps fingerprint abcd {credentials}",
        "bad hex": f"pceps fingerprint {'g' * 64} {credentials}",
        "trailing comma": f"pceps fingerprint {fingerprint('pce')}, {credentials}",
        "nine fingerprints": pin_trust(*["pce"] * 9),
    }


def test_pceps_cli_rejects_invalid_settings():
    try:
        for label, command in invalid_settings().items():
            output = configure(f"pce cli\n{command}")
            assert "%" in output, f"{label}: {output}"
        assert "pceps" not in router().vtysh_cmd("show running-config")

        output = configure(f"pce cli\ntcp-md5-auth secret\n{ca_trust('pce.test')}")
        assert "%" not in output, output
        running = router().vtysh_cmd("show running-config")
        assert "tcp-md5-auth secret" in running, running
        assert ca_trust("pce.test") in running, running
    finally:
        configure("no pce cli")


@pytest.mark.parametrize("graceful", [False, True], ids=["crash", "graceful"])
def test_pceps_restart_during_handshake_and_after_open(graceful):
    r1 = router()
    label = f"recovery-{'graceful' if graceful else 'crash'}"

    def wait_up():
        wait_session("recovery")
        assert session("recovery")["transport"] == "TLS"

    def stop(daemon):
        assert r1.net.getDaemonPid(daemon)
        if graceful:
            assert not r1.net.stopRouterDaemons([daemon])
        else:
            r1.killDaemons([daemon])

    try:
        with mock_pce(label, *tls_args(), "--stall-first") as log:
            add_peer("recovery", trust=ca_trust("pce.test"))
            r1.vtysh_cmd("write memory")
            text = wait_for_log(log, lambda data: "TLS-HANDSHAKE-PAUSED" in data)
            assert "RECV-OPEN" not in text, text
            stop("pathd")
            wait_for_log(log, lambda data: "SESSION-END" in data)
            assert r1.startDaemons(["pathd"]) == ""
            wait_up()
            if graceful:
                count = log.read_text().count("SESSION-END")
                stop("pathd")
                wait_for_log(log, lambda data: data.count("SESSION-END") > count)
                assert r1.startDaemons(["pathd"]) == ""
                wait_up()
            stop("zebra")
            assert r1.startDaemons(["zebra"]) == ""
            wait_up()

        with mock_pce(f"{label}-restarted", *tls_args()) as log:
            wait_for_log(log, lambda data: "TLS-ESTABLISHED" in data)
            wait_up()
    finally:
        remove_peer("recovery")
        r1.vtysh_cmd("write memory")


def test_pceps_reconnect_stays_strict_as_pce_changes():
    can_offer_tls11 = ssl.HAS_TLSv1_1
    cases = [
        ("plain", [], "RECV-ERROR type=1 value=1", "TLS-ESTABLISHED"),
        (
            "server-auth-only",
            [*tls_args(), "--server-auth-only"],
            "TLS-ESTABLISHED",
            None,
        ),
    ]
    if can_offer_tls11:
        cases.append(
            (
                "legacy",
                [*tls_args(), "--tls11-only"],
                "UNSUPPORTED_PROTOCOL",
                "TLS-ESTABLISHED",
            )
        )

    def wait_tls13_up():
        wait_session("churn")
        assert session("churn").get("tlsVersion") == "TLS1.3", session("churn")

    try:
        with mock_pce("churn-initial", *tls_args()) as log:
            add_peer("churn", trust=ca_trust("pce.test"))
            wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            wait_tls13_up()

        with mock_pce("churn-interrupted", *tls_args(), "--stall-first") as log:
            text = wait_for_log(log, lambda data: "TLS-HANDSHAKE-PAUSED" in data)
            assert "RECV-OPEN" not in text, text

        for label, options, marker, forbidden in cases:
            with mock_pce(f"churn-{label}", *options) as log:
                text = wait_for_log(
                    log, lambda data: marker in data and data.count("SESSION-END") >= 2
                )
                assert "RECV-OPEN" not in text, text
                if forbidden:
                    assert forbidden not in text, text
                state = session("churn")
                assert state.get("transport") == "TLS", state
                assert state.get("sessionStatus") != "UP", state
            with mock_pce(f"churn-after-{label}", *tls_args()) as log:
                wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
                wait_tls13_up()

        with mock_pce("churn-missing-key", *tls_args()) as log:
            wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            broken = ca_trust("pce.test").replace("pcc.key", "missing.key")
            assert "%" not in configure(f"pce churn\n{broken}")
            text = wait_for_log(log, lambda data: data.count("SESSION-END") >= 3)
            assert text.count("RECV-OPEN") == 1, text
            assert session("churn").get("sessionStatus") != "UP"
            assert session("churn").get("transport") == "TLS"
            assert "%" not in configure(f"pce churn\n{ca_trust('pce.test')}")
            wait_for_log(log, lambda data: data.count("RECV-OPEN") >= 2)
            wait_tls13_up()
    finally:
        remove_peer("churn")


def reload_config(name, line, port=PCE_PORT):
    return f"""debug pathd pcep pceplib
segment-routing
 traffic-eng
  pcep
   pce {name}
    address ip 127.0.0.1 port {port}
    {line}
   exit
   pcc
    peer {name}
   exit
  exit
 exit
exit
"""


def frr_reload(config):
    tgen = get_topogen()
    script = Path(tgen.config.get(tgen.CONFIG_SECTION, "frrdir")) / "frr-reload.py"
    if not script.is_file():
        pytest.skip("frr-reload.py is required to test live configuration reload")
    logdir = Path(tgen.logdir) / "r1"
    candidate = logdir / "frr-reload.conf"
    candidate.write_text((CWD / "r1" / "frr.conf").read_text() + config)
    command = [sys.executable, str(script), "--reload"]
    command += ["--logfile", str(logdir / "reload.log"), str(candidate)]
    return router().cmd_raises(shlex.join(command))


def test_pceps_reload_changes_trust_without_plain_pcep():
    ca = ca_trust("pce.test")
    pin = pin_trust("pce")
    rotation = pin_trust("pce", "pcc")

    with mock_pce("reload", *tls_args()) as log:
        try:
            config = reload_config("reload", ca)
            router().vtysh_cmd("configure terminal\n" + config, raises=True)
            wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            for expected, trust in enumerate((pin, rotation, pin, ca), start=2):
                output = frr_reload(reload_config("reload", trust))
                assert "%" not in output.replace(f"% {HELD}", ""), output
                assert trust in router().vtysh_cmd("show running-config")
                text = wait_for_log(
                    log, lambda data: data.count("RECV-OPEN") >= expected
                )
                assert "expected a StartTLS common header" not in text, text
        finally:
            remove_peer("reload")


def md5_supported():
    with socket.socket() as probe:
        try:
            option = md5_option(socket.AF_INET, "probe")
            probe.setsockopt(socket.IPPROTO_TCP, TCP_MD5SIG_EXT, option)
        except OSError:
            return False
    return True


def test_pceps_with_md5():
    if not md5_supported():
        pytest.skip("the kernel does not support TCP MD5")
    md5 = "tcp-md5-auth secret"

    with mock_pce("md5-tls", *tls_args(), *MD5_KEY, port=MD5_PORTS[0]) as log:
        try:
            trust = f"{md5}\n{ca_trust('pce.test')}"
            add_peer("md5-tls", trust=trust, port=MD5_PORTS[0])
            wait_for_log(log, lambda data: "TLS-ESTABLISHED" in data)
            wait_session("md5-tls")
            status = session("md5-tls")
            assert status["transport"] == "TLS", status
            assert status["tcpMd5Authentication"] is True, status

            assert HELD in configure(f"pce md5-tls\nno {md5}")
            stays_up("md5-tls", log)
            router().vtysh_cmd("clear sr-te pcep session md5-tls")
            _, cleared = topotest.run_and_expect(
                lambda: session("md5-tls")["tcpMd5Authentication"],
                False,
                count=60,
                wait=0.5,
            )
            assert cleared is False, session("md5-tls")
            assert session("md5-tls").get("sessionStatus") != "UP"
        finally:
            remove_peer("md5-tls")


def wait_field(name, field, value):
    _, result = topotest.run_and_expect(
        lambda: session(name).get(field), value, count=60, wait=0.5
    )
    assert result == value, session(name)


PLAIN_AT_PCE = "expected a StartTLS common header"


def test_pceps_reload_from_md5_without_plain_pcep():
    if not md5_supported():
        pytest.skip("the kernel does not support TCP MD5")
    trust = ca_trust("pce.test")
    port = MD5_PORTS[1]

    try:
        with mock_pce("from-md5", *tls_args(), port=port) as log:
            config = reload_config("from-md5", "tcp-md5-auth secret", port)
            router().vtysh_cmd("configure terminal\n" + config, raises=True)
            frr_reload(reload_config("from-md5", trust, port))
            running = router().vtysh_cmd("show running-config")
            assert trust in running, running
            assert "tcp-md5-auth" not in running, running
            wait_field("from-md5", "transport", "TLS")
            text = log.read_text()
            assert "RECV-OPEN" not in text and PLAIN_AT_PCE not in text, text
        with mock_pce("from-md5-held", *tls_args(), *MD5_KEY, port=port) as log:
            wait_for_log(log, lambda data: "TLS-ESTABLISHED" in data)
            wait_session("from-md5")
            assert session("from-md5")["tcpMd5Authentication"] is True
            router().vtysh_cmd("clear sr-te pcep session from-md5")
            wait_field("from-md5", "tcpMd5Authentication", False)
            assert session("from-md5")["transport"] == "TLS"
    finally:
        remove_peer("from-md5")


def test_pceps_reload_to_md5_without_plain_pcep():
    if not md5_supported():
        pytest.skip("the kernel does not support TCP MD5")
    port = MD5_PORTS[2]

    try:
        with mock_pce("to-md5", *tls_args(), port=port) as log:
            config = reload_config("to-md5", ca_trust("pce.test"), port)
            router().vtysh_cmd("configure terminal\n" + config, raises=True)
            wait_session("to-md5")
            frr_reload(reload_config("to-md5", "tcp-md5-auth secret", port))
            assert "pceps" not in router().vtysh_cmd("show running-config")
            wait_field("to-md5", "tcpMd5Authentication", True)
            text = wait_for_log(log, lambda data: "SESSION-END" in data)
            assert text.count("RECV-STARTTLS") == 1, text
            assert PLAIN_AT_PCE not in text, text
        with mock_pce("to-md5-held", *tls_args(), *MD5_KEY, port=port) as log:
            wait_for_log(log, lambda data: "TLS-ESTABLISHED" in data)
            wait_session("to-md5")
            assert session("to-md5")["transport"] == "TLS"
            router().vtysh_cmd("clear sr-te pcep session to-md5")
            wait_field("to-md5", "transport", "TCP")
            assert session("to-md5")["tcpMd5Authentication"] is True
    finally:
        remove_peer("to-md5")


def test_pceps_file_adding_peer_before_pceps_stays_strict():
    path = Path(get_topogen().logdir) / "r1" / "peer-first.conf"
    path.write_text(
        f"""segment-routing
 traffic-eng
  pcep
   pce peer-first
    address ip 127.0.0.1 port {PCE_PORT}
   exit
   pcc
    peer peer-first
   exit
   pce peer-first
    {ca_trust("pce.test")}
   exit
  exit
 exit
exit
"""
    )

    try:
        with mock_pce("peer-first", *tls_args()) as log:
            router().cmd_raises(shlex.join(["vtysh", "-f", str(path)]))
            wait_for_log(log, lambda data: "TLS-ESTABLISHED" in data)
            wait_session("peer-first")
            assert session("peer-first")["transport"] == "TLS"
            assert PLAIN_AT_PCE not in log.read_text(), log.read_text()
    finally:
        remove_peer("peer-first")


def test_no_pcc_drops_held_pceps():
    try:
        with mock_pce("no-pcc-tls", *tls_args()) as log:
            add_peer("no-pcc", trust=ca_trust("pce.test"))
            wait_session("no-pcc")
            assert HELD in configure("pce no-pcc\nno pceps")
            stays_up("no-pcc", log)
        with mock_pce("no-pcc") as log:
            configure("no pcc")
            configure("pcc\npeer no-pcc")
            wait_for_log(log, lambda data: "RECV-KEEPALIVE" in data)
            wait_session("no-pcc")
            assert session("no-pcc")["transport"] == "TCP"
    finally:
        remove_peer("no-pcc")


def test_no_pceps_held_across_resets_until_restart():
    r1 = router()

    try:
        with mock_pce("held", *tls_args()) as log:
            add_peer("held", trust=ca_trust("pce.test"))
            wait_session("held")
            assert HELD in configure("pce held\nno pceps")
            configure("pce held\npce-initiated")
            text = wait_for_log(log, lambda data: data.count("RECV-OPEN") >= 2)
            assert PLAIN_AT_PCE not in text, text
            wait_session("held")
            assert session("held")["transport"] == "TLS"

            r1.vtysh_cmd("write memory")
            assert not r1.net.stopRouterDaemons(["pathd"])
            assert r1.startDaemons(["pathd"]) == ""
            wait_for_log(log, lambda data: PLAIN_AT_PCE in data)
            assert session("held")["transport"] == "TCP"
    finally:
        remove_peer("held")
        r1.vtysh_cmd("write memory")
