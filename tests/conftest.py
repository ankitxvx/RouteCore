import os
import pathlib
import socket
import subprocess
import time
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = pathlib.Path(os.getenv("ROUTECORE_BIN", ROOT / "build/routecore")).resolve()


def eventually(check, timeout=6):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    assert check(), "condition did not converge"


@pytest.fixture
def start(tmp_path):
    processes = []

    def launch(config):
        env = dict(os.environ, ROUTECORE_SOCKET=uuid.uuid4().hex)
        conf = tmp_path / env["ROUTECORE_SOCKET"]
        conf.write_text(config)
        proc = subprocess.Popen([BIN, "run", conf], env=env)
        processes.append(proc)

        def cli(command):
            assert proc.poll() is None, f"daemon exited {proc.returncode}"
            return subprocess.check_output([BIN, *command.split()], env=env, text=True, timeout=4)

        def ready():
            assert proc.poll() is None
            with socket.socket(socket.AF_UNIX) as s:
                if s.connect_ex("\0" + env["ROUTECORE_SOCKET"]):
                    return False
                # The control socket binds before the TCP listener. Require a
                # response from the event loop before connecting test peers.
                s.settimeout(4)
                s.sendall(b"show statistics\n")
                return s.recv(256).startswith(b"prefixes ")

        eventually(ready)
        cli.proc = proc
        return cli

    yield launch
    for proc in processes:
        if proc.poll() is None:
            proc.terminate()
            assert proc.wait(timeout=5) == 0
