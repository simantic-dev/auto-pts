"""Exercise a NimBLE/Open Radio peripheral and Zephyr central via two BTP workers."""

import argparse
import json
import re
import secrets
import socket
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from threading import local

from autopts.ptsprojects.stack.common import wait_for_event
from autopts.ptsprojects.stack.stack import Stack
from autopts.pybtp import btp, defs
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


def discover_handle(peripheral: str, uuid: str) -> int:
    """Find the only value handle for a 128-bit hex UUID on the ESP public address."""
    btp.gattc_disc_chrc_uuid(Addr.le_public, peripheral, 1, 65535, uuid)
    chars = btp.gattc_disc_chrc_uuid_rsp()
    if len(chars) != 1 or chars[0].uuid != uuid or not chars[0].value_handle:
        raise RuntimeError(f"Expected one characteristic for {uuid}")
    return chars[0].value_handle


def check_read(peripheral: str, handle: int, expected: bytes | None, *, encrypted: bool = False) -> None:
    """Check the ESP handle against expected bytes or an empty security denial for None.

    On an encrypted link only insufficient authentication is a valid denial.
    """
    btp.gattc_read(Addr.le_public, peripheral, handle)
    status, (value,) = btp.gattc_read_rsp()
    print(f"    handle={handle} ATT=0x{status:02x} bytes={len(value)}")
    if expected is None:
        allowed = (0x05,) if encrypted else (0x05, 0x0F)
        if status not in allowed or value:
            raise RuntimeError(f"Expected a security denial without data on handle {handle}")
    elif status or value != expected:
        raise RuntimeError(f"Unexpected value or read error on handle {handle}")


def confirm_numbers(pair: Pair, peripheral: str, central: str) -> None:
    """Compare both fresh BTP prompts for this single link, without printing the numbers."""
    esp = pair.select_iut("esp").gap
    nordic = pair.select_iut("nordic").gap
    left, right = esp.get_passkey(timeout=10), nordic.get_passkey(timeout=10)
    if not left or left != right or not re.fullmatch(r"[0-9]{6}", left):
        raise RuntimeError("Missing or mismatched numeric comparison prompts")
    btp.gap_passkey_confirm_response(peripheral, Addr.le_public, left)
    pair.select_iut("esp")
    btp.gap_passkey_confirm_response(central, esp.connections[central].addr_type, right)
    pair.select_iut("nordic")
    print("    Numeric comparison matched on both hosts")


def check_access(pair: Pair, peripheral: str, central: str, name: bytes, attempt: int, lifecycle: bool) -> None:
    """Check GATT on both sides of level 2 or level 4 in the lifecycle test.

    peripheral and central are BTP address strings. Both values must match the fresh
    synthetic name when readable. Only attempt 1 writes the subscription. The Nordic worker sends all client commands.
    """
    esp = pair.select_iut("esp").gap
    nordic = pair.select_iut("nordic").gap
    encrypted = discover_handle(peripheral, "6F70656E626C65000000000000000002")
    authenticated = discover_handle(peripheral, "6F70656E626C65000000000000000004")
    if authenticated < encrypted + 3:
        raise RuntimeError("Expected space for a subscription descriptor between the two value handles")
    btp.gattc_disc_all_desc(Addr.le_public, peripheral, encrypted + 1, authenticated - 2)
    descriptors = btp.gattc_disc_all_desc_rsp()
    if len(descriptors) != 1 or descriptors[0].uuid != "2902":
        raise RuntimeError("Expected the encrypted characteristic's subscription descriptor")
    cccd = descriptors[0].handle
    print(f"    Before encryption (encrypted={encrypted}, authenticated={authenticated}, CCCD={cccd})")
    check_read(peripheral, encrypted, None)
    check_read(peripheral, authenticated, None)
    if nordic.connections[peripheral].sec_level >= 2 or esp.connections[central].sec_level >= 2:
        raise RuntimeError("Unexpected encryption before the security request")
    nordic.encryption_change_rcvd.data = None
    required = 4 if lifecycle else 2
    if lifecycle:
        esp.passkey.data = nordic.passkey.data = None
        btp.gap_pair_v2(peripheral, Addr.le_public, level=required)
        if attempt != 2:
            confirm_numbers(pair, peripheral, central)
    else:
        btp.gap_pair(peripheral, Addr.le_public)
    # BTP waits use wall time. A busy build host may need several seconds per simulated second.
    for side, gap, peer in (("Nordic", nordic, peripheral), ("ESP", esp, central)):
        level = gap.gap_wait_for_sec_lvl_change(min_level=2, addr=peer, timeout=20)
        if level != required:
            raise RuntimeError(f"{side} security level {level}, expected {required}")
    change = nordic.gap_wait_for_encryption_change()
    if change != (Addr.le_public, peripheral, 1, 16):
        raise RuntimeError(f"Unexpected Nordic encryption change: {change}")
    print(f"    Both peers report level {required}, Nordic reports a 16-byte key")
    check_read(peripheral, encrypted, name)
    check_read(peripheral, authenticated, name if lifecycle else None, encrypted=True)
    if attempt == 1:
        btp.gattc_write(Addr.le_public, peripheral, cccd, b"\x01\x00")
        btp.gattc_write_rsp(store_rsp=True)
        if btp.get_verify_values() != [""]:
            raise RuntimeError("Subscription write failed")
    subscription = b"\x00\x00" if attempt == 3 else b"\x01\x00"
    check_read(peripheral, cccd, subscription)
    print(f"    Subscription enabled={bool(subscription[0])}")


def verify_restoration(console: str, lifecycle: bool = False) -> None:
    """Require a new bond followed by NimBLE subscription restoration in the ESP UART0 log."""
    events = re.findall(r"^\[esp\] \[[0-9.]+s\] \(uart0\) SEC: (.+)$", console, re.MULTILINE)
    new_bond = ["known_peer=0"]
    if lifecycle:
        new_bond.append("numeric comparison")
    new_bond.append("encrypted bonded=1")
    expected = [*new_bond, "subscription written"]
    if lifecycle:
        expected.append("software restart")
    expected.extend(["known_peer=1", "encrypted bonded=1", "subscription restored"])
    if lifecycle:
        expected.extend(["bond deleted", "software restart", *new_bond])
    if events != expected:
        raise RuntimeError(f"Missing or unexpected ESP bond events: {events}")
    print("    ESP restored the subscription on link 2")
    if lifecycle:
        print("    After deletion and restart, link 3 used a fresh bond and no prior subscription")


def restart_esp(pair: Pair, peripheral: str) -> None:
    """Restart only the ESP, register GAP again and verify the public identity survived."""
    stack = pair.select_iut("esp")
    btp.gap_reset()
    if not stack.core.wait_iut_ready_ev(10):
        raise TimeoutError("ESP did not return after software reset")
    btp.core_reg_svc_gap()
    btp.gap_read_controller_info()
    if stack.gap.iut_addr_get_str() != peripheral:
        raise RuntimeError("ESP identity changed after restart")
    print("    ESP booted again with the same identity")


def exercise(pair: Pair, security: bool = False, lifecycle: bool = False) -> None:
    """Exercise both peers, optionally checking Just Works or a three-link authenticated lifecycle."""
    esp = pair.select_iut("esp").gap
    nordic = pair.select_iut("nordic").gap
    peripheral, central = esp.iut_addr_get_str(), nordic.iut_addr_get_str()
    print(f"ESP32-C3 {peripheral} / nRF52840 {central}")
    security = security or lifecycle
    if security:
        btp.gap_set_bondable_on()
    if lifecycle:
        btp.gap_set_io_capability(defs.GAP_IO_CAP_DISPLAY_YESNO)
    attempts = (1, 2, 3) if lifecycle else (1, 2)
    for attempt in attempts:
        name = f"OpenRadio-{secrets.token_hex(3)}".encode()
        pair.select_iut("esp")
        if lifecycle:
            btp.gap_set_io_capability(defs.GAP_IO_CAP_DISPLAY_YESNO)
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
        if security:
            check_access(pair, peripheral, central, name, attempt, lifecycle)
        pair.select_iut("esp")
        central_type = esp.connections[central].addr_type
        btp.gap_disconnect(central, central_type)
        if not esp.wait_for_disconnection(3, addr=central) or not nordic.wait_for_disconnection(3, addr=peripheral):
            raise TimeoutError("Both radios must report disconnection")
        print("    ESP terminated the link, both radios confirmed")
        if lifecycle and attempt < 3:
            if attempt == 2:
                btp.gap_unpair(central, central_type)
                pair.select_iut("nordic")
                btp.gap_unpair(peripheral, Addr.le_public)
                print("    Both hosts deleted their bond")
            restart_esp(pair, peripheral)


def run(sim: str, zephyr: Path, esp: Path, logs: Path, security: bool = False, lifecycle: bool = False) -> None:
    """Run the Zephyr and ESP ELFs with the sim executable and save traces in a new logs directory.

    Security checks a same-boot bond. Lifecycle also verifies restoration and deletion across resets.
    """
    security = security or lifecycle
    logs.mkdir(mode=0o700, parents=True, exist_ok=False)
    board = logs / "esp.board"
    board.write_text('cpu:\n    ResetVector: 0x40000000\nefuse:\n    MacAddress: "02:b2:00:00:00:20"\n')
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
    timeout = 21 if lifecycle else 16 if security else 12
    scenario.write_text(json.dumps({"machines": machines, "media": media, "timeout": timeout}, indent=2))
    pair = Pair()
    btp.init(lambda: pair)
    command = [sim, "run", "--scenario", scenario, "--frames", logs / "ble.log", "--frames-only", "ble"]
    if security:
        command.extend(["--ascii", "esp.uart0"])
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
                exercise(pair, security, lifecycle)
            if process.wait(timeout=60 if security else 25):
                raise RuntimeError("Simulator failed")
        finally:
            if process.poll() is None:
                process.kill()
    if security:
        verify_restoration((logs / "sim.log").read_text(), lifecycle)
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
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--lifecycle", action="store_true", help="Authenticated pairing, ESP reboot and unpair")
    cases.add_argument("--security", action="store_true", help="Check encrypted and authenticated read permissions")
    args = parser.parse_args()
    run(args.sim, args.zephyr, args.esp, args.logs, args.security, args.lifecycle)
    case = "GATT permissions" if args.security else "Device Name"
    case = "three links, authenticated lifecycle" if args.lifecycle else f"two links, {case}"
    print(f"PASS  Two BTP endpoints, {case}  {args.logs}")
