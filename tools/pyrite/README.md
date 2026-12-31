# AutoPTS on both sides of a BLE link

One Python process controls two firmware images over separate Bluetooth Tester Protocol (BTP) connections. [Pyrite](https://simantic.com) simulates the chips and the BLE link between them.

| AutoPTS endpoint | Firmware | Commands |
| --- | --- | --- |
| ESP32-C3 UART1 | ESP-IDF NimBLE on [esp-open-radio](https://github.com/simantic-dev/esp-open-radio) | Advertise a fresh name, report link security, terminate the connection |
| nRF52840 UART0 | Zephyr Bluetooth tester | Scan, connect, read the Device Name (UUID 0x2A00), request encryption and check GATT permissions |

The ESP starts idle. For each round, [dual.py](dual.py) chooses a name at runtime and sends it to the ESP. The Nordic side must find that name at the ESP address and read the same value back over GATT. Both stacks must independently report connection and disconnection. By default the pair runs two rounds without rebooting.

The [ESP tester](esp/main/main.c) implements a small BTP Core and GAP subset on top of NimBLE. It accepts one Complete Local Name field, public identity, indefinite advertising, no scan response and one connection. UART0 stays available for logs. The Open Radio controller and both Bluetooth hosts are unmodified. This is a simulated interoperability test. It runs without a Bluetooth SIG PTS workspace and produces no qualification verdict.

## Build the two firmware images

Start at this fork's root. Use a fresh output directory. In an activated Zephyr west workspace environment with the Nordic modules, Zephyr SDK and ZEPHYR_BASE set, build the standard tester. The boot delay lets the UART bridge attach before the ready event.

```sh
export OUT="$PWD/build/pyrite"
mkdir -p "$OUT"
(cd "$ZEPHYR_BASE" && west build -b nrf52840dk/nrf52840 tests/bluetooth/tester \
  -d "$OUT/nrf" -- -DCONFIG_BOOT_DELAY=500)
```

In a separate shell with ESP-IDF v5.4.4 activated, again from this fork's root, build the ESP tester and check the link map for the vendor Bluetooth controller.

```sh
export OUT="$PWD/build/pyrite"
export ESP_OPEN_RADIO="$OUT/esp-open-radio"
git clone https://github.com/simantic-dev/esp-open-radio.git "$ESP_OPEN_RADIO"
git -C "$ESP_OPEN_RADIO" checkout 66848448e180e49c69fd43c58aaafb0e7d72084d
IDF_TARGET=esp32c3 idf.py -C "$PWD/tools/pyrite/esp" -B "$OUT/esp" \
  -DSDKCONFIG="$OUT/esp.sdkconfig" build
"$ESP_OPEN_RADIO/tools/verify_no_bt_link.sh" "$OUT/esp/open-radio-btp.map"
```

## Run

Back in the first shell, use a Python environment with pyserial and psutil, and an authenticated Pyrite `sim` on PATH. Pass `--sim /path/to/sim` to select another build.

```sh
python -m pip install pyserial psutil
PYTHONPATH="$PWD" python -u tools/pyrite/dual.py \
  "$OUT/nrf/zephyr/zephyr.elf" "$OUT/esp/open-radio-btp.elf" "$OUT/run-$(date +%s)"
```

The tested setup used this fork based on `501192a`, Zephyr `ab92232cfcd1362ee481ba06197fda7d6613aff5`, Zephyr SDK 1.0.1, ESP-IDF v5.4.4 and sim 0.12.0 (`92955a8f`). The UART bridges use local TCP sockets. Packet counts and timestamps vary between runs.

## GATT permissions and bond reuse

Run the same pair with the security checks enabled.

```sh
PYTHONPATH="$PWD" python -u tools/pyrite/dual.py \
  "$OUT/nrf/zephyr/zephyr.elf" "$OUT/esp/open-radio-btp.elf" "$OUT/security-$(date +%s)" --security
```

On each link the Zephyr client discovers the two test characteristics by UUID. Both serve the current synthetic name, so a stale response fails the comparison. The name is public by design. The experiment checks the permissions on each handle.

| Read | Before encryption, including reconnect | After Just Works encryption |
| --- | --- | --- |
| Public Device Name | Exact name | Skipped |
| Encryption required (`…0002`) | ATT 0x05 or 0x0f, zero bytes | Exact name |
| Authentication required (`…0004`) | ATT 0x05 or 0x0f, zero bytes | ATT 0x05, zero bytes |

The client requests security on both links. AutoPTS requires both hosts to report level 2 and the Nordic tester to report encryption enabled with a 16-byte key for this peer. The client enables notifications on the first link only. It reads the subscription descriptor (CCCD) back as `01 00` on both links. The ESP must recognize the peer on reconnect and report a NimBLE subscription restore event. A new pairing attempt, a second write or a missing event fails the run. [Example run](security-trace.txt) includes the host verdicts and filtered ESP events.

This exercises one encryption and service access policy from [Open Radio #274](https://github.com/simantic-dev/esp-open-radio/issues/274) with an independent Zephyr client ([#164](https://github.com/simantic-dev/esp-open-radio/issues/164)). This case checks a reconnect in the same boot. The next case exercises the ESP flash store.

## Authenticated pairing across ESP restarts

Rebuild the ESP tester with a fresh SDK configuration. Earlier builds disabled NimBLE NVS persistence. Use the same Zephyr tester as above.

```sh
PYTHONPATH="$PWD" python -u tools/pyrite/dual.py \
  "$OUT/nrf/zephyr/zephyr.elf" "$OUT/esp/open-radio-btp.elf" "$OUT/lifecycle-$(date +%s)" --lifecycle
```

The tester configures both peers for DisplayYesNo. Zephyr requests level 4. AutoPTS compares the two fresh six-digit prompts before confirming either side. Both hosts must report level 4, and Zephyr must report a 16-byte key for the connected ESP. Each link starts with two protected reads denied. After authentication both must return that link's exact synthetic name.

| Link | What changed | Required observation |
| --- | --- | --- |
| 1 | Clean boot | Numeric comparison succeeds. The client enables notifications and reads back `01 00`. |
| 2 | The C3 ran `esp_restart()` | Same public identity and known peer. The ESP restores the subscription. The client reads `01 00` without another write or comparison. |
| 3 | Both hosts deleted the bond, then the C3 restarted again | The peer is unknown. Numeric comparison runs again and the client reads `00 00` after re-pairing. |

The ESP tester implements GAP Reset with a software restart. The runner waits for a new BTP ready event and checks the ESP reset reason on UART0 both times. The Nordic tester stays up throughout. [Filtered example and firmware hashes](lifecycle-trace.txt) show the sequence. Four independent local Pyrite runs passed on the same pair of firmware builds.

The test exercises a two-sided unpair. It leaves unilateral revocation, a different peer, power loss, notification delivery and minimum key size enforcement open. The automated comparison exercises the pairing protocol with two simulated endpoints. It does not assess a user's ability to verify a display. No BSAM Checker or SIG PTS case runs here.

Run `python -m pytest tools/pyrite/test_security.py` to check how the host accepts or rejects evidence without starting Pyrite. Keep raw traces local. They may contain pairing data.

## Check the evidence

Each run writes separate `esp.btp.log` and `nordic.btp.log` files. Look for the outgoing START_ADVERTISING and DISCONNECT commands on the ESP, CONNECT and READ_UUID on the Nordic, and corresponding events on both. The simulator also writes `ble.log` with radio frames, `sim.log` with diagnostics and `pair.yaml` with the topology.

[Selected BLE frames from a passing run](trace.txt) show the requested names in the advertisements and ATT Read By Type responses. Each LL_TERMINATE_IND came from the ESP. As a negative control, substituting the stock NimBLE peripheral ELF fails at the missing ESP IUT_READY event.
