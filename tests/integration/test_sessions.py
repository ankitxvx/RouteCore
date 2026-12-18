import os
import socket
import struct
import subprocess
from contextlib import ExitStack

import pytest

from conftest import eventually

HOST = ("127.0.0.1", 11790)
NET = "10.44.0.0/16"
NLRI = bytes([16, 10, 44])
CONFIG = """router 65000 192.0.2.1
listen 127.0.0.1 11790
peer 127.0.0.2 65001 passive
peer 127.0.0.3 65002 passive
hold 9
retry 1
"""


def frame(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", len(body) + 19, kind) + body


def receive(sock):
    header = sock.recv(19, socket.MSG_WAITALL)
    assert len(header) == 19
    n, kind = struct.unpack("!HB", header[16:])
    return kind, sock.recv(n - 19, socket.MSG_WAITALL) if n > 19 else b""


def connect(i=2, hold=9, asn=None):
    sock = socket.create_connection(HOST, timeout=6, source_address=(f"127.0.0.{i}", 0))
    assert receive(sock)[0] == 1
    msg = frame(1, struct.pack("!BHHIB", 4, asn or 64999 + i, hold, 0xc0000200 + i, 0))
    sock.sendall(msg[:7])
    sock.sendall(msg[7:] + frame(4))
    assert receive(sock)[0] == 4
    assert receive(sock) == (2, bytes(4))
    return sock


def announce(i=2, hop=None, extra=(), origin=0):
    path = (64999 + i, *extra)
    value = bytes((2, len(path))) + struct.pack("!" + "H" * len(path), *path)
    attrs = bytes([64, 1, 1, origin, 64, 2, len(value)]) + value
    attrs += bytes([64, 3, 4]) + socket.inet_aton(hop or f"127.0.0.{i}")
    return frame(2, struct.pack("!HH", 0, len(attrs)) + attrs + NLRI)


def withdraw():
    return frame(2, struct.pack("!H", len(NLRI)) + NLRI + bytes(2))


def test_hundred_peers(start):
    addresses = range(2, 102)
    config = "router 65000 192.0.2.1\nlisten 127.0.0.1 11790\n"
    config += "".join(f"peer 127.0.0.{i} {64999 + i} passive\n" for i in addresses)
    cli = start(config)
    with ExitStack() as stack:
        peers = [stack.enter_context(connect(i, hold=0)) for i in addresses]
        eventually(lambda: cli("show bgp summary").count("Established") == len(peers))
        peers[0].sendall(announce())
        for peer in peers[1:]:
            kind, payload = receive(peer)
            assert kind == 2 and payload.endswith(NLRI)


def test_duplicate_withdraw_reconnect(start):
    cli = start(CONFIG)
    with connect() as peer:
        peer.sendall(announce() * 2)
        eventually(lambda: "updates 2 " in cli("show statistics"))
        assert cli("show bgp prefix 10.44.5.1").count(NET) == 1
        assert "changes 1 " in cli("show statistics")
        peer.sendall(withdraw())
        eventually(lambda: NET not in cli("show bgp routes"))
        peer.sendall(announce())
        eventually(lambda: NET in cli("show bgp routes"))
    eventually(lambda: NET not in cli("show bgp routes"))
    with connect():
        eventually(lambda: "Established" in cli("show bgp neighbors"))


def test_explain_tracks_best_path_and_withdrawal(start):
    cli = start(CONFIG)
    query = "show bgp explain 10.44.3.7"
    assert cli(query) == "no match\n"
    assert "No candidates" in cli("show bgp explain 10.44.3.0/24")
    with connect() as a, connect(3) as b:
        a.sendall(announce(extra=(65100,)))
        b.sendall(announce(3))
        eventually(lambda: "candidates 2" in cli(query))
        explanation = cli(query)
        assert explanation == cli(f"show bgp explain {NET}")
        assert f"{NET}  candidates 2  selected 1" in explanation
        assert "Primary  127.0.0.3" in explanation
        assert "Excluded 127.0.0.2 via 127.0.0.2  longer AS_PATH (2 vs 1)" in explanation
        b.sendall(withdraw())
        eventually(lambda: "Primary  127.0.0.2" in cli(query))
        assert "only eligible path" in cli(query)
        assert "127.0.0.3" not in cli(query)


def test_best_path_and_export(start):
    cli = start(CONFIG)
    with connect() as a, connect(3) as b:
        a.sendall(announce(extra=(65100,)))
        assert receive(b)[0] == 2
        b.sendall(announce(3))
        eventually(lambda: f"* {NET} 127.0.0.3" in cli("show bgp routes"))
        b.sendall(withdraw())
        eventually(lambda: f"* {NET} 127.0.0.2" in cli("show bgp routes"))


@pytest.mark.parametrize("bad,counter", [
    (announce(extra=(65000,)), "rejected"),
    (announce(origin=7), "treated"),
])
def test_invalid_replacement(start, bad, counter):
    cli = start(CONFIG)
    with connect() as peer:
        peer.sendall(announce() + bad)
        eventually(lambda: f"{counter} 1 " in cli("show statistics"))
        assert NET not in cli("show bgp routes")
        assert "Established" in cli("show bgp summary")


def test_bad_marker(start):
    cli = start(CONFIG)
    with connect() as peer:
        peer.sendall(bytes(19))
        assert receive(peer) == (3, bytes([1, 1]))
    eventually(lambda: "BGP error 1/1" in cli("show bgp summary"))


def test_hold_timer(start):
    cli = start(CONFIG)
    with connect(hold=3) as peer:
        peer.sendall(announce())
        while True:
            kind, data = receive(peer)
            if kind != 4:
                break
        assert (kind, data) == (3, bytes([4, 0]))
        assert NET not in cli("show bgp routes")


def test_ibgp_split_horizon(start):
    cli = start(CONFIG.replace("65001", "65000").replace("65002", "65000"))
    with connect(asn=65000) as a, connect(3, asn=65000):
        attrs = bytes([64, 1, 1, 0, 64, 2, 0, 64, 3, 4, 127, 0, 0, 2,
                       64, 5, 4, 0, 0, 0, 150])
        a.sendall(frame(2, struct.pack("!HH", 0, len(attrs)) + attrs + NLRI))
        eventually(lambda: " 150 " in cli("show bgp routes"))
        summary = cli("show bgp summary")
        assert next(row.split()[6] for row in summary.splitlines() if row.startswith("127.0.0.3")) == "0"


def test_active_retry(start):
    cli = start(CONFIG.replace("65001 passive", "65001 port 11791"))
    eventually(lambda: "Active" in cli("show bgp summary"))
    config = """router 65001 192.0.2.2
listen 127.0.0.2 11791
peer 127.0.0.1 65000 passive
network 10.44.0.0/16
"""
    other = start(config)
    eventually(lambda: NET in cli("show bgp routes"))
    other.proc.terminate()
    other.proc.wait(timeout=4)
    eventually(lambda: NET not in cli("show bgp routes"))
    start(config)
    eventually(lambda: NET in cli("show bgp routes"))


@pytest.mark.skipif(os.getenv("ROUTECORE_ISOLATED") != "1", reason="requires disposable network namespace")
def test_netlink_link_failure_ecmp(start):
    def ip(*args):
        return subprocess.check_output(["ip", *args], text=True)

    def installed():
        return ip("route", "show", "table", "all", "exact", NET)

    ip("link", "add", "rcdummy", "type", "dummy")
    try:
        ip("address", "add", "10.77.0.1/24", "dev", "rcdummy")
        ip("link", "set", "rcdummy", "up")
        cli = start(CONFIG.replace("65002", "65001") + "fib-table 200\necmp 2\n")
        with connect() as a, connect(3, asn=65001) as b:
            a.sendall(announce(hop="10.77.0.2"))
            eventually(lambda: "10.77.0.2" in installed())
            b.sendall(announce(hop="10.77.0.3"))
            eventually(lambda: installed().count("nexthop") == 2)
            assert "table 200" in installed()
            ip("link", "set", "rcdummy", "down")
            eventually(lambda: not installed())
            # Linux can remove a route before the daemon has read the link event.
            eventually(lambda: "* " + NET not in cli("show bgp routes"))
            ip("link", "set", "rcdummy", "up")
            eventually(lambda: installed().count("nexthop") == 2)
            a.sendall(withdraw())
            eventually(lambda: "10.77.0.2" not in installed())
            b.sendall(withdraw())
            eventually(lambda: not installed())
            assert NET not in cli("show fib")
    finally:
        ip("link", "delete", "rcdummy")
