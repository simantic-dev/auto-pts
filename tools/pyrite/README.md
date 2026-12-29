# AutoPTS on both sides of a BLE link

One Python process controls two firmware images over separate Bluetooth Tester Protocol (BTP) connections. [Pyrite](https://simantic.com) simulates the chips and the BLE link between them.

| AutoPTS endpoint | Firmware | Commands |
| --- | --- | --- |
| ESP32-C3 UART1 | ESP-IDF NimBLE on [esp-open-radio](https://github.com/simantic-dev/esp-open-radio) | Advertise a fresh name, terminate the connection |
| nRF52840 UART0 | Zephyr Bluetooth tester | Scan, connect, read the Device Name (UUID 0x2A00) |

The ESP starts idle. For each of two rounds, [dual.py](dual.py) chooses a name at runtime and sends it to the ESP. The Nordic side must find that name at the ESP address and read the same value back over GATT. Both stacks must independently report connection and disconnection. The second round runs without a reboot.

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
git -C "$ESP_OPEN_RADIO" checkout a32fffb8c4ae61d0322c578ffb6bdc8bc81742a9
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

The tested setup used AutoPTS `ac7b967` as the base, Zephyr `ab92232cfcd1362ee481ba06197fda7d6613aff5`, Zephyr SDK 1.0.1, ESP-IDF v5.4.4 and sim 0.11.10. The UART bridges use local TCP sockets. Packet counts and timestamps vary between runs.

## Check the evidence

Each run writes separate `esp.btp.log` and `nordic.btp.log` files. Look for the outgoing START_ADVERTISING and DISCONNECT commands on the ESP, CONNECT and READ_UUID on the Nordic, and corresponding events on both. The simulator also writes `ble.log` with radio frames, `sim.log` with diagnostics and `pair.yaml` with the topology.

[Selected BLE frames from a passing run](trace.txt) show the requested names in the advertisements and ATT Read By Type responses. Each LL_TERMINATE_IND came from the ESP. As a negative control, substituting the stock NimBLE peripheral ELF fails at the missing ESP IUT_READY event.
