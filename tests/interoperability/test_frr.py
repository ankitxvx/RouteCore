import json
import os
import shutil
import socket
import subprocess

import pytest

from conftest import ROOT, eventually

BGPD = shutil.which("bgpd", path=os.environ["PATH"] + ":/usr/lib/frr")


def vty(directory, *commands):
    """Use bgpd's local VTY protocol, including its three-byte terminator."""
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(3)
        client.connect(str(directory / "bgpd.vty"))
        for cmd in ("enable", *commands):
            client.sendall(cmd.encode() + b"\0")
            data = b""
            while len(data) < 4 or data[-4:-1] != bytes(3):
                part = client.recv(65536)
                assert part, data
                data += part
            assert data[-1] == 0, (cmd, data)
    return data[:-4].decode()


@pytest.mark.skipif(not BGPD, reason="FRRouting bgpd is missing")
def test_frr(start, tmp_path):
    with subprocess.Popen([
        # Network namespaces still share the host's filesystem sockets.
        BGPD, "-S", "-Z", "-n", "-z", tmp_path / "zserv.api", "-f", ROOT / "examples/frr.conf",
        "-i", tmp_path / "bgpd.pid", "-l", "127.0.0.2", "-p", "11791",
        "-P", "0", "--vty_socket", tmp_path, "--log", "stdout"
    ]) as proc:
        try:
            cli = start((ROOT / "examples/routecore.conf").read_text())
            eventually(lambda: "Established" in cli("show bgp summary"), 12)
            eventually(lambda: "* 198.51.100.0/24" in cli("show bgp routes"))
            def routes():
                return json.loads(vty(tmp_path, "show bgp ipv4 unicast json"))["routes"]

            eventually(lambda: "203.0.113.0/24" in routes(), 10)
            table = routes()
            assert table["203.0.113.0/24"][0]["path"] == "65000"
            for network, paths in table.items():
                assert any(p.get("bestpath") for p in paths), paths
                assert "* " + network in cli("show bgp routes")
            assert "requested" in cli("refresh 127.0.0.2")
            vty(tmp_path, "configure terminal", "router bgp 65001",
                "address-family ipv4 unicast", "no network 198.51.100.0/24", "end")
            eventually(lambda: "198.51.100.0" not in cli("show bgp routes"))
        finally:
            proc.terminate()
