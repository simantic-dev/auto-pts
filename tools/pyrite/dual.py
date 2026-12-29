"""Exercise a NimBLE/Open Radio peripheral and Zephyr central via two BTP workers."""

import argparse
import json
import secrets
import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from threading import local

from autopts.ptsprojects.stack.common import wait_for_event
from autopts.ptsprojects.stack.stack import Stack
from autopts.pybtp import btp
from autopts.pybtp.iutctl_common import BTPSocket, BTPWorker
from autopts.pybtp.transport import SocketClientTransport
from autopts.pybtp.types import Addr


class Pair:
    """Route AutoPTS commands and incoming events to the selected radio's stack."""

    def __init__(self) -> None:
        self.active = local()  # BTPWorker selects its own radio on the receive thread.
        self.stacks: dict[str, Stack] = {}
        self.workers: dict[str, BTPWorker] = {}

    def select_iut(self, iut_name: str) -> Stack:
        """Select esp or nordic on the calling thread."""
        self.active.name = iut_name
        return self.get_stack()

    def get_stack(self) -> Stack:
        """Return the current radio's event state."""
        return self.stacks[self.active.name]

    @property
    def btp_socket(self) -> BTPWorker:
        """Return the current radio's BTP worker."""
        return self.workers[self.active.name]

    def attach(self, name: str, port: int, logs: Path, process: subprocess.Popen, resources: ExitStack) -> None:
        """Connect one UART bridge before boot completes and arrange shutdown."""
        stack = self.stacks[name] = Stack()
        stack.core_init()
        stack.gap_init()
        stack.gatt_init()
        channel = BTPSocket(SocketClientTransport("127.0.0.1", port), logs, f"{name}.btp.log")
        channel.open()
        worker = self.workers[name] = BTPWorker(channel, iut_name=name)
        resources.callback(worker.close)
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                raise RuntimeError("Simulator exited during startup. Check sim.log")
            try:
                worker.accept(timeout=1)
                return
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def exercise(pair: Pair) -> None:
    """Send fresh names to the ESP and verify them over BLE from Zephyr."""
    esp = pair.select_iut("esp").gap
    nordic = pair.select_iut("nordic").gap
    peripheral, central = esp.iut_addr_get_str(), nordic.iut_addr_get_str()
    print(f"ESP32-C3 {peripheral} / nRF52840 {central}")
    for attempt in (1, 2):
        name = f"OpenRadio-{secrets.token_hex(3)}".encode()
        pair.select_iut("esp")
        btp.gap_start_advertising(ad={9: name})
        print(f"[{attempt}] ESP started advertising {name.decode()}")
        pair.select_iut("nordic")
        btp.gap_start_discovery(discov_type="passive", mode="observe")

        def seen(expected: bytes = name) -> bool:
            field = bytes([len(expected) + 1, 9]) + expected
            return any(a.addr == peripheral and a.addr_type == Addr.le_public and field in a.eir
                       for a in nordic.found_devices.data)

        if not wait_for_event(3, seen):
            raise TimeoutError("Nordic did not see the ESP advertisement")
        btp.gap_stop_discovery()
        btp.gap_connect(peripheral, Addr.le_public)
        if not nordic.wait_for_connection(3, addr=peripheral) or not esp.wait_for_connection(3, addr=central):
            raise TimeoutError("Both radios must report the link")
        btp.gattc_read_uuid(Addr.le_public, peripheral, 1, 65535, "2A00")
        btp.gattc_read_uuid_rsp(store_val=True)
        result = btp.get_verify_values()
        if len(result) != 2 or bytes.fromhex(result[1]) != name:
            raise RuntimeError(f"Wrong GATT Device Name response: {result}")
        print(f"    Nordic connected and read {name.decode()} over GATT")
        pair.select_iut("esp")
        btp.gap_disconnect(central, esp.connections[central].addr_type)
        if not esp.wait_for_disconnection(3, addr=central) or not nordic.wait_for_disconnection(3, addr=peripheral):
            raise TimeoutError("Both radios must report disconnection")
        print("    ESP terminated the link, both radios confirmed")


def run(sim: str, zephyr: Path, esp: Path, logs: Path) -> None:
    """Launch two firmware ELFs under sim and save BTP and BLE traces in a fresh directory."""
    logs.mkdir(parents=True, exist_ok=False)
    board = logs / "esp.board"
    board.write_text('efuse:\n    MacAddress: "02:b2:00:00:00:20"\n')
    machines = {
        "esp": {"mcu": "ESP32-C3", "elf": str(esp.resolve(strict=True)), "overlay": str(board.resolve())},
        "nordic": {"mcu": "NRF52840QIAA", "elf": str(zephyr.resolve(strict=True))},
    }
    media = [{"type": "ble", "connect": ["esp.radio", "nordic.radio"]}]
    ports = {}
    with ExitStack() as reservations:
        for name, uart in (("esp", "uart1"), ("nordic", "uart0")):
            sock = reservations.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports[name] = sock.getsockname()[1]
            media.append({"type": "uart", "connect": [f"{name}.{uart}"], "bridge": f"tcp:{ports[name]}"})
    scenario = logs / "pair.yaml"
    scenario.write_text(json.dumps({"machines": machines, "media": media, "timeout": 12}, indent=2))
    pair = Pair()
    btp.init(lambda: pair)
    command = [sim, "run", "--scenario", scenario, "--frames", logs / "ble.log", "--frames-only", "ble"]
    with (logs / "sim.log").open("w") as log, subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT) as process:
        try:
            with ExitStack() as resources:
                for name, port in ports.items():
                    pair.attach(name, port, logs, process, resources)
                for name in ports:
                    stack = pair.select_iut(name)
                    if not stack.core.wait_iut_ready_ev(5):
                        raise TimeoutError(f"{name}: missing IUT_READY")
                    btp.read_supp_svcs()
                    btp.core_reg_svc_gap()
                    btp.gap_read_controller_info()
                pair.select_iut("nordic")
                btp.core_reg_svc_gatt()
                exercise(pair)
            if process.wait(timeout=25):
                raise RuntimeError("Simulator failed")
        finally:
            if process.poll() is None:
                process.kill()
    frames = (logs / "ble.log").read_text()
    for name in machines:
        if f"from={name}.radio " not in frames:
            raise RuntimeError(f"No BLE frames from {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zephyr", type=Path)
    parser.add_argument("esp", type=Path)
    parser.add_argument("logs", type=Path)
    parser.add_argument("--sim", default="sim")
    args = parser.parse_args()
    run(args.sim, args.zephyr, args.esp, args.logs)
    print(f"PASS  Two BTP endpoints, two links and two verified reads  {args.logs}")
