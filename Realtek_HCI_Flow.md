# Realtek RTL8822C HCI Initialization Flow

Extracted from Linux `drivers/bluetooth/btrtl.c` (with struct/opcode definitions from `drivers/bluetooth/btrtl.h` and `include/net/bluetooth/hci.h`, plus UART caller context from `drivers/bluetooth/hci_h5.c`).

---

## 1. RTL8822C Device Matching (`ic_id_table[]`)

`btrtl.c` matches RTL8822C using `IC_INFO(...)` (`match_flags = IC_MATCH_FL_LMPSUBV | IC_MATCH_FL_HCIREV | IC_MATCH_FL_HCIVER | IC_MATCH_FL_HCIBUS`):

| Variant | `lmp_subver` | `hci_rev` | `hci_ver` | `hci_bus` | `config_needed` | Firmware File | Config File |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| **RTL8822CU (USB)** | `0x8822` | `0x000c` | `0x0a` | `HCI_USB` (`1`) | `false` (optional) | `rtl_bt/rtl8822cu_fw.bin` | `rtl_bt/rtl8822cu_config.bin` |
| **RTL8822CS (UART)** | `0x8822` | `0x000c` | `0x08` | `HCI_UART` (`3`) | `true` (mandatory) | `rtl_bt/rtl8822cs_fw.bin` | `rtl_bt/rtl8822cs_config.bin` |
| **RTL8822CS (UART)** | `0x8822` | `0x000c` | `0x0a` | `HCI_UART` (`3`) | `true` (mandatory) | `rtl_bt/rtl8822cs_fw.bin` | `rtl_bt/rtl8822cs_config.bin` |

- `has_rom_version = true` and `has_msft_ext = true` for all RTL8822C entries.
- `project_id` in firmware metadata: `13` (`CHIP_ID_8822C`, mapped to `RTL_ROM_LMP_8822B` `0x8822`).

---

## 2. High-Level Initialization Flow

```text
btrtl_setup_realtek() [USB] / h5_btrtl_setup() [UART]
  │
  ▼
[1] 0xFC61 (RTL_CHIP_SUBVER) ──► lmp_subver == 0x8822?
  │                                  │ yes
  ▼                                  ▼
[2] 0xFC61 (RTL_CHIP_REV)    ◄───────┘  (hci_rev == 0x000c != 0x000e)
  │
  ▼
[3] 0x1001 (HCI_OP_READ_LOCAL_VERSION)
  │
  ▼
Matched ic_id_table[]?
  ├── No (first pass only: firmware already loaded)
  │     └──► [3a] 0xFC66 (Drop Firmware) ──► msleep(200) ──► Loop back to [1]
  └── Yes (RTL8822C matched)
        │
        ▼
      [4] 0xFC6D (Read RTL ROM Version) ──► rom_version
        │
        ▼
      [5] 0xFC61 (RTL_SEC_PROJ) ──► key_id
        │
        ├── (Software) Load rtl8822c{u,s}_fw.bin & (if key_id == 0) config.bin
        ├── (Software) Set MSFT vendor opcode = 0xFCF0
        │
        ├── [UART only, via hci_h5.c]
        │     └──► [5a] 0xFC17 (Set UART Baudrate) ──► sleep 10–20 ms ──► Reconfigure host UART
        │
        ▼
      [6] 0xFC20 (Download Firmware Fragment) × N chunks (up to 252 bytes/chunk)
        │
        ▼
      [7] 0x1001 (HCI_OP_READ_LOCAL_VERSION) ──► Verify/log active fw_version
        │
        ▼
      btrtl_set_quirks() (no HCI commands) ──► Host core issues 0x0C03 (HCI_OP_RESET)
```

---

## 3. HCI Command Sequence (Detailed)

All multi-byte integers on the HCI wire are **little-endian**. Command headers are 3 bytes: `[opcode_lo, opcode_hi, plen]`.

| Step | Function (`btrtl.c`) | Opcode | Wire Header | Parameter Payload (Hex) | Expected Return Parameters |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **1** | `btrtl_initialize` -> `btrtl_vendor_read_reg16` (`RTL_CHIP_SUBVER`) | `0xFC61` | `61 fc 05` | `10 38 04 28 80` (5 B) | 3 B: `[status (0x00), lmp_subver_lo, lmp_subver_hi]` (`0x8822`) |
| **2** | `btrtl_initialize` -> `btrtl_vendor_read_reg16` (`RTL_CHIP_REV`) | `0xFC61` | `61 fc 05` | `10 3a 04 28 80` (5 B) | 3 B: `[status (0x00), hci_rev_lo, hci_rev_hi]` (`0x000c`) |
| **3** | `btrtl_initialize` -> `btrtl_read_local_version` (`HCI_OP_READ_LOCAL_VERSION`) | `0x1001` | `01 10 00` | *(none)* | 9 B (`hci_rp_read_local_version`): `status`, `hci_ver`, `hci_rev`, `lmp_ver`, `manufacturer`, `lmp_subver` |
| **3a** *(cond.)* | `btrtl_initialize` (`drop_fw == true`, raw `hdev->send`) | `0xFC66` | `66 fc 00` | *(none)* | Sent asynchronously without waiting for Command Complete; followed by `msleep(200)` and retry from Step 1 |
| **4** | `btrtl_initialize` -> `rtl_read_rom_version` | `0xFC6D` | `6d fc 00` | *(none)* | 2 B (`rtl_rom_version_evt`): `[status, rom_version]` |
| **5** | `btrtl_initialize` -> `btrtl_vendor_read_reg16` (`RTL_SEC_PROJ`) | `0xFC61` | `61 fc 05` | `10 a4 ad 00 b0` (5 B) | 3 B: `[status (0x00), key_id, val_hi]` |
| **5a** *(UART only)* | `hci_h5.c`: `h5_btrtl_setup` (using `btrtl_get_uart_settings`) | `0xFC17` | `17 fc 04` | `device_baudrate` (`__le32`, 4 B) | Command Complete; followed by `10–20 ms` delay and host UART baudrate/flow-control update |
| **6** *(loop)* | `btrtl_download_firmware` -> `btrtl_setup_rtl8723b` -> `rtl_download_firmware` | `0xFC20` | `20 fc <1+N>` | `index` (1 B) + `data[N]` (`0 <= N <= 252`) | 2 B (`rtl_download_response`): `[status, index]` |
| **7** | `rtl_download_firmware` -> `btrtl_read_local_version` | `0x1001` | `01 10 00` | *(none)* | 9 B (`hci_rp_read_local_version`): updated `hci_rev` and `lmp_subver` |

### Step-by-Step Notes

1. **Step 1 (`0xFC61`, `RTL_CHIP_SUBVER`)**:
   - Reads the 16-bit Realtek chip sub-version register (`{0x10, 0x38, 0x04, 0x28, 0x80}`).
   - Return length must be 3 bytes with `data[0] == 0x00`; `data[1..2]` gives `lmp_subver = 0x8822`.

2. **Step 2 (`0xFC61`, `RTL_CHIP_REV`)**:
   - Triggered specifically because `lmp_subver == RTL_ROM_LMP_8822B` (`0x8822`).
   - Reads `hci_rev` (`{0x10, 0x3a, 0x04, 0x28, 0x80}`).
   - Only `hci_rev == 0x000e` (RTL8822E) jumps past Step 3 (`goto next;`). RTL8822C (`0x000c`) proceeds to Step 3.

3. **Step 3 (`0x1001`, `HCI_OP_READ_LOCAL_VERSION`)**:
   - Standard Bluetooth HCI command reading `hci_ver`, `hci_rev`, `lmp_ver`, `manufacturer`, and `lmp_subver`.
   - `rtl_has_chip_type(0x8822)` returns `false`, so `rtl_read_chip_type` (`0xFC61` with `{0x00, 0x94, 0xa0, 0x00, 0xb0}`) is **not** issued for RTL8822C.
   - Calls `btrtl_match_ic(lmp_subver, hci_rev, hci_ver, hdev->bus, 0)`.

4. **Step 3a (`0xFC66`, Conditional Firmware Drop)**:
   - Executed only on the first pass when `btrtl_match_ic` returns `NULL` (meaning the controller already has RAM firmware loaded whose version does not match the ROM entry in `ic_id_table[]`).
   - Sends raw HCI command `66 fc 00` via `hdev->send()`, sleeps `200 ms`, and restarts at Step 1 (`check_version:`).
   - If `btrtl_match_ic` still fails on the second pass, initialization assumes no firmware upload is needed.

5. **Step 4 (`0xFC6D`, Read ROM Version)**:
   - Executed because `has_rom_version == true`.
   - Retrieves `rom_version` (`1` byte), which selects the patch matching `chip_id == rom_version + 1` (v1 firmware) or `eco == rom_version + 1` (v2 firmware).

6. **Step 5 (`0xFC61`, `RTL_SEC_PROJ`)**:
   - Reads security key ID (`{0x10, 0xa4, 0xad, 0x00, 0xb0}`); `key_id = reg_val[0]`.
   - If `key_id == 0`, the driver attempts to load the config binary (`rtl8822cu_config.bin` for USB, `rtl8822cs_config.bin` for UART; if `postfix` is set, `<cfg_name>-<postfix>.bin`). If `key_id != 0`, config loading is skipped.
   - Records Microsoft vendor extension opcode `0xFCF0` via `hci_set_msft_opcode(hdev, 0xFCF0)` (no HCI command transmitted by `btrtl.c` itself).

7. **Step 5a (`0xFC17`, UART `rtl8822cs` Only — Outside `btrtl.c`)**:
   - `btrtl_get_uart_settings` parses entry offset `0x000c` in the config blob (`RTL_CONFIG_MAGIC = 0x8723ab55`) to obtain `device_baudrate`, `controller_baudrate`, and `flow_control` (`entry->data[12] & BIT(2)` when `entry->len >= 13`).
   - `hci_h5.c` sends `0xFC17` with 4-byte little-endian `device_baudrate`, waits `10–20 ms`, and reconfigures host UART baudrate and flow control before firmware download.
   - Not used for USB (`rtl8822cu`).

8. **Step 6 (`0xFC20`, Firmware & Config Download Loop)**:
   - `btrtl_setup_rtl8723b` calls `rtlbt_parse_firmware` to extract the patch for `project_id == 13` and `rom_version + 1`:
     - **v1 (`"Realtech"`)**: copies matching patch body and appends the 4-byte `epatch_info->fw_version`.
     - **v2 (`"RTBTCore"`)**: calls `rtlbt_parse_firmware_v2`, collecting matching `RTL_PATCH_SNIPPETS` (`0x01`), `RTL_PATCH_DUMMY_HEADER` (`0x02`), and (when `key_id != 0`) `RTL_PATCH_SECURITY_HEADER` (`0x03`) subsections ordered by `prio`.
   - If `cfg_len > 0`, the config binary is appended immediately after the parsed firmware buffer.
   - `rtl_download_firmware` fragments the total buffer (`fw_len` bytes) into `frag_num = fw_len / 252 + 1` commands (`RTL_FRAG_LEN = 252`):
     - `dl_cmd->index` starts at `0x00` and increments (`0x00`..`0x7f`). After sending `index == 0x7f`, the next sequence counter wraps back to `0x01` (not `0x00`).
     - On the final fragment (`i == frag_num - 1`), `dl_cmd->index |= 0x80` (`data end` bit) and `frag_len = fw_len % 252` (so if `fw_len` is an exact multiple of 252, the final packet has `frag_len = 0` and 1-byte parameter `index | 0x80`).
     - Each command waits synchronously for a 2-byte `rtl_download_response` (`status`, `index`).

9. **Step 7 (`0x1001`, Post-Download Version Verification)**:
   - Immediately after the last `0xFC20` fragment completes, `rtl_download_firmware` issues `HCI_OP_READ_LOCAL_VERSION` (`0x1001`) again and logs `"RTL: fw version 0x%04x%04x"` (`hci_rev`, `lmp_subver`).

---

## 4. Post-Initialization, Reset, and Shutdown Behavior

- **`btrtl_set_quirks` (no HCI commands)**: For `CHIP_ID_8822C` (`project_id == 13`), enables `HCI_QUIRK_SIMULTANEOUS_DISCOVERY`, `HCI_QUIRK_WIDEBAND_SPEECH_SUPPORTED`, and `hci_set_aosp_capable(hdev)`.
- **Reset after setup (`0x0C03`, `HCI_OP_RESET`)**: `btrtl_setup_realtek` does not send `HCI_OP_RESET` itself; Linux `hci_core` sends standard `HCI_OP_RESET` (`0x0C03`, wire header `03 0c 00`) after `hdev->setup()` completes (`hci_h5.c` sleeps `10–20 ms` before returning to `hci_core` for this reset).
- **Shutdown (`btrtl_shutdown_realtek`)**: Sends `HCI_OP_RESET` (`0x0C03`, wire header `03 0c 00`) on device close to avoid firmware crash.
- **Coredump (`0xFCFF`, `RTL_VSC_OP_COREDUMP`)**: Registered via `btrtl_register_devcoredump_support` (sends `{0x00, 0x00}` only when devcoredump is triggered, not during initialization).
