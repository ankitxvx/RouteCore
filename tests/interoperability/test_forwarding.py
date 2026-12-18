"""Two network namespaces, an actual Ethernet pair and a BGP-selected ICMP path."""
import os
import shutil
import subprocess

import pytest

from conftest import eventually

BGPD = shutil.which("bgpd", path=os.environ["PATH"] + ":/usr/lib/frr")
pytestmark = pytest.mark.skipif(
    os.getenv("ROUTECORE_ISOLATED") != "1" or not BGPD,
    reason="requires FRR and a disposable network namespace",
)


def test_frr_forwarding(tmp_path, start):
    config = tmp_path / "edge.conf"
    config.write_text("""router bgp 65001
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 10.8.0.1 remote-as 65000
 neighbor 10.8.0.1 ebgp-multihop 2
 neighbor 10.8.0.1 passive
 address-family ipv4 unicast
  network 198.51.100.8/32
 exit-address-family
""")
    # unshare execs sleep in place, keeping the namespace alive for nsenter.
    with subprocess.Popen(["unshare", "--net", "sleep", "60"]) as keeper:
        try:
            def separate():
                return os.stat(f"/proc/{keeper.pid}/ns/net").st_ino != os.stat("/proc/self/ns/net").st_ino

            eventually(separate)
            edge = ["nsenter", "-t", str(keeper.pid), "-n"]
            def ip(*args, remote=False):
                return subprocess.check_output([*(edge if remote else []), "ip", *args], text=True)

            ip("link", "add", "rc0", "type", "veth", "peer", "name", "edge0")
            ip("link", "set", "edge0", "netns", str(keeper.pid))
            ip("addr", "add", "10.8.0.1/30", "dev", "rc0")
            ip("link", "set", "rc0", "up")
            ip("link", "set", "lo", "up", remote=True)
            ip("addr", "add", "198.51.100.8/32", "dev", "lo", remote=True)
            ip("addr", "add", "10.8.0.2/30", "dev", "edge0", remote=True)
            ip("link", "set", "edge0", "up", remote=True)
            ip("rule", "add", "to", "198.51.100.8/32", "lookup", "201")
            cli = start("""router 65000 192.0.2.1
listen 10.8.0.1 11790
retry 1
peer 10.8.0.2 65001 port 11791
fib-table 201
""")
            with subprocess.Popen([
                *edge, BGPD, "-S", "-Z", "-n", "-z", tmp_path / "zserv.api",
                "-f", config, "-i", tmp_path / "bgpd.pid",
                "-l", "10.8.0.2", "-p", "11791", "-P", "0", "--vty_socket", tmp_path,
                "--log", "stdout",
            ]) as frr:
                try:
                    eventually(lambda: "198.51.100.8/32 via 10.8.0.2" in cli("show fib"), 12)
                    assert "via 10.8.0.2" in ip("route", "get", "198.51.100.8")
                    subprocess.run(["ping", "-c", "2", "-W", "2", "198.51.100.8"], check=True)
                finally:
                    frr.terminate()
            eventually(lambda: "198.51.100.8" not in cli("show fib"))
            assert "198.51.100.8" not in ip("route", "show", "table", "all")
            ip("rule", "del", "to", "198.51.100.8/32", "lookup", "201")
        finally:
            keeper.terminate()
