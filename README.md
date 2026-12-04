# RealtekBluetoothFirmware

A self-contained macOS IOKit kernel extension (`RealtekBluetoothFirmware.kext`) that uploads firmware to Realtek **RTL8822CU** USB Bluetooth controllers (`0x1358:0xC123`) and hands the initialized device off to macOS's native Bluetooth USB transport.

## Supported Hardware

| Chipset | USB VID:PID | `Info.plist` Match | Notes |
| :--- | :---: | :--- | :--- |
| **Realtek RTL8822CU** | `0x1358:0xC123` | `IOUSBHostDevice` (`idVendor=4952`, `idProduct=49443`, `IOProbeScore=90000`) | Common on Huawei / OEM RTL8822CE M.2 Wi-Fi + BT combo modules |

> **Note:** For a broader multi-device Realtek USB Bluetooth firmware loader supporting additional VID:PIDs, see [`bennetzakaria/RTLBluetoothFirmware`](https://github.com/bennetzakaria/RTLBluetoothFirmware).

## How It Works (`btrtl.c` `RTBTCore` v2 Flow)

The initialization and firmware download sequence mirrors Linux `drivers/bluetooth/btrtl.c` (see [Realtek_HCI_Flow.md](Realtek_HCI_Flow.md) for byte-level HCI details):

1. **Probe & Handoff Guard**: Matches `IOUSBHostDevice` (`0x1358:0xC123`). Once firmware has been uploaded, the driver sets `RealtekFirmwareLoaded = true` on the USB device provider so subsequent `probe()` / `start()` calls yield cleanly to Apple's `IOBluetoothHostControllerUSBTransport`.
2. **Chip Identification & Cold-Boot Check**:
   - Reads `RTL_CHIP_SUBVER` (`0xFC61`: `10 38 04 28 80`) and `RTL_CHIP_REV` (`0xFC61`: `10 3a 04 28 80`).
   - Issues `HCI_OP_READ_LOCAL_VERSION` (`0x1001`) and checks for cold-boot RTL8822CU (`lmp_subver == 0x8822`, `hci_rev == 0x000C`, `hci_ver == 0x0A`).
   - If the controller is already running RAM firmware (version mismatch on pass 1), sends `0xFC66` (Drop Firmware), sleeps `200 ms`, and retries.
3. **ROM Version & Security Project Check**:
   - Reads silicon `rom_version` via `0xFC6D`.
   - Reads security `key_id` via `0xFC61` (`RTL_SEC_PROJ`: `10 a4 ad 00 b0`).
4. **`RTBTCore` v2 Container Parsing (`FirmwareData.h`)**:
   - Verifies the embedded `rtl8822cu_fw_bin` (`project_id == 13` / `CHIP_ID_8822C` in the `0x51 0x04 0xFD 0x77` trailer) and supports both v1 (`Realtech`) and v2 (`RTBTCore`) epatch containers.
   - For **`RTBTCore` v2**, excludes the 7-byte trailer and walks all sections, collecting subsections matching `eco == rom_version + 1` from `RTL_PATCH_SNIPPETS` (`0x01`), `RTL_PATCH_DUMMY_HEADER` (`0x02`), and (when `key_id != 0`) `RTL_PATCH_SECURITY_HEADER` (`0x03`), sorted in ascending `prio` order.
   - Appends config bytes only when `key_id == 0` and a non-empty config exists (`rtl8822cu` has `config_needed = false` in `btrtl.c`).
5. **Fragmented Download (`0xFC20`) & Handoff**:
   - Downloads the assembled payload in up to `252`-byte fragments (`RTL_FRAG_LEN`) via HCI vendor opcode `0xFC20`.
   - Increments the fragment sequence index `0x00..0x7F`, wrapping `0x7F -> 0x01` (not `0x00`), and sets bit `0x80` on the final fragment.
   - Re-reads `0x1001` to log the active RAM firmware version, issues `HCI_Reset` (`0x0C03`), sets `RealtekFirmwareLoaded = true`, and terminates with `kIOServiceTerminateWithRematch` so macOS attaches `IOBluetoothHostControllerUSBTransport`.

## Requirements (`BlueToolFixup`)

- **macOS 12 Monterey and newer (including macOS 14 / 15)**: You **must** load Acidanthera's [`BlueToolFixup.kext`](https://github.com/acidanthera/BrcmPatchRAM) (along with `Lilu.kext`) in your bootloader (e.g., OpenCore) **in addition to** `RealtekBluetoothFirmware.kext`. `RealtekBluetoothFirmware` only handles firmware upload and USB reset; `BlueToolFixup` is required by macOS's `bluetoothd` stack to initialize and operate non-Apple Bluetooth controllers.
- **Load order in OpenCore `Kernel -> Add`**: Load `Lilu.kext` and `RealtekBluetoothFirmware.kext` before `BlueToolFixup.kext`.

## Combo-Card BT-Coexistence Note (`flany-dev/RealtekRTL8822C`)

On RTL8822CE M.2 combo cards (PCIe Wi-Fi `10ec:c822` paired with USB Bluetooth `1358:c123`), both radios share the physical antenna/RF path and depend on Packet Traffic Arbitration (PTA) / LTECOEX hardware coordination.

If you use [`flany-dev/RealtekRTL8822C`](https://github.com/flany-dev/RealtekRTL8822C) for the Wi-Fi half of the card:
- Baseline `RealtekRTL8822C` (`v0.0.6`) configures the WLAN side with a Wi-Fi-only coexistence policy (forcing `GNT_WL` high and `GNT_BT` low), which can starve or disrupt Bluetooth radio time while Wi-Fi is active.
- Check [`flany-dev/RealtekRTL8822C`](https://github.com/flany-dev/RealtekRTL8822C) for BT-Coexistence status or updates if you experience Bluetooth dropouts or audio stuttering under concurrent Wi-Fi traffic on the shared card.

## Building

### Prerequisites
- macOS with Xcode / Apple Command Line Tools (`clang++`, `xcrun`, `plutil`, `nm`)

### Build Steps
```sh
git clone https://github.com/LevRa7/RealtekBluetoothFirmware.git
cd RealtekBluetoothFirmware
./build.sh
```

`./build.sh` compiles `RealtekBluetoothFirmware.cpp` against `Kernel.framework` (`-arch x86_64 -mkernel -Wall -Wextra -Werror`), validates `Info.plist`, verifies there are no forbidden userspace/libstdc++ undefined symbols, and outputs `RealtekBluetoothFirmware.kext` in the repository root.

## License

This project is licensed under the **GNU General Public License v2.0** — see [LICENSE](LICENSE) for details.
