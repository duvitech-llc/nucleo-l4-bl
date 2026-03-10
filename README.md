# LIFU Nucleo Bootloader

Secure DFU bootloader for the STM32L476 (Nucleo-L476RG). Validates firmware authenticity before boot, upgrades firmware over USB using the STM32 DFU protocol, and provides rollback protection via an IWDG-backed boot-attempt counter.

---

## Flash Memory Layout

| Region       | Start        | Size     | Description                        |
|--------------|-------------|----------|------------------------------------|
| Bootloader   | `0x08000000` | 126 KB   | This firmware (pages 0–62)         |
| Metadata     | `0x0801F800` | 2 KB     | `fw_metadata_t` blob (page 63)     |
| Application  | `0x08020000` | 100 KB   | Application firmware (pages 64–113)|
| (Reserved)   | `0x08035000` | 796 KB   | Unused / future                    |

Page size is 2 KB throughout. Total flash on the STM32L476RG is 1 MB (512 pages, dual-bank).

Defined in [Core/Inc/memory_map.h](Core/Inc/memory_map.h):

```c
#define BOOTLOADER_ADDRESS   0x08000000
#define METADATA_ADDRESS     0x0801F800   // 1 × 2 KB page
#define APPLICATION_ADDRESS  0x08020000
#define APPLICATION_MAX_SIZE (100U * 1024U)
```

---

## Boot Sequence

```
Power-on / Reset
      │
      ▼
Read & clear RCC reset flags (POR, PIN, SFT, IWDG, WWDG)
      │
      ▼
bl_bootstate_init()  — initialise RTC backup registers (signature check)
bl_clear_boot_state_cold()  — clear cold-boot counters on POR/PIN reset
      │
      ▼
Check application vector table sanity
  • app_sp_sane:  SP must point into SRAM  (0x20000000 range)
  • app_rv_sane:  Reset vector must point into Application flash region
      │
      ├─ FAIL ──► skip auth, meta_valid = 0
      │
      ▼
firmware_metadata_valid()  — authenticate metadata + firmware
  1. Magic / version check  (FW_META_MAGIC = 'WFM1', version = 3)
  2. Flags check            (FW_META_FLAG_SIGNATURE_REQUIRED must be set)
  3. Address / length check (fw_address == APPLICATION_ADDRESS, length ≤ 100 KB)
  4. Metadata CRC32         (STM32 hardware CRC peripheral, poly 0x04C11DB7)
  5. Firmware CRC32         (same peripheral, over application flash region)
  6. Trust-tag HMAC-SHA256  (fast path — uses key embedded in bootloader)
     └─ if trust-tag invalid or all-zero ──► fall back to ECDSA
  7. ECDSA-P256 signature   (slow path — uECC_verify, ~2–3 s on cold boot)
      │
      ├─ FAIL ──► enter DFU mode
      │
      ▼
bl_should_enter_dfu()
  • Forced DFU if:  IWDG/WWDG reset AND boot-in-progress flag was set
                    (indicates the app watchdog-reset before kicking IWDG → rollback)
  • Otherwise:      proceed to boot
      │
      ├─ DFU requested ──► enter DFU mode
      │
      ▼
bl_mark_boot_in_progress()
Start IWDG (application must refresh it or device resets back into bootloader)
jump_to_application(APPLICATION_ADDRESS)
  • Disables all IRQs, resets SysTick, calls HAL_RCC_DeInit()
  • Sets SCB->VTOR, loads MSP from app vector table, jumps to Reset_Handler
```

### DFU Mode

If the boot conditions are not satisfied the bootloader initialises USB and enters DFU mode. LED LD2 blinks at ~0.6 Hz as a heartbeat. The IWDG is also running; the DFU loop must call `HAL_IWDG_Refresh()` every iteration.

---

## Metadata Structure (`fw_metadata_t`)

Defined in [Core/Inc/memory_map.h](Core/Inc/memory_map.h):

```c
typedef struct {
    uint32_t magic;                          // 'WFM1' = 0x314D4657
    uint16_t version;                        // 3
    uint16_t flags;                          // 0x0001 = SIGNATURE_REQUIRED
    uint32_t fw_address;                     // APPLICATION_ADDRESS
    uint32_t fw_length;                      // bytes
    uint32_t fw_crc32;                       // STM32 CRC32 of firmware
    uint32_t key_id;                         // selects public key in bootloader table
    uint8_t  signature[64];                  // ECDSA-P256 raw r||s (big-endian)
    uint8_t  trust_tag[32];                  // HMAC-SHA256 fast-path cache
    uint32_t meta_crc32;                     // STM32 CRC32 of all preceding fields
} fw_metadata_t;
```

Total size: 124 bytes, written into a single 2 KB flash page at `METADATA_ADDRESS`.

---

## Authentication: Two-Tier Verification

### Fast path — HMAC-SHA256 trust tag

The `trust_tag` field is `HMAC-SHA256(bl_trust_hmac_key, metadata_bytes_before_trust_tag)`. The key is a 32-byte secret compiled into the bootloader (`g_bl_trust_hmac_key` in [Core/Inc/bl_trust.h](Core/Inc/bl_trust.h)).

When the trust tag is valid the bootloader skips ECDSA, making cold boot nearly instantaneous (< 100 ms).

### Slow path — ECDSA-P256

If the trust tag is all-zero or fails HMAC verification, the bootloader falls back to `firmware_signature_valid()`, which:
1. Computes SHA-256 over the firmware region in flash.
2. Looks up the 64-byte uncompressed public key by `key_id`.
3. Calls `uECC_verify()` (pure-software P-256).

This takes 2–3 seconds on the Cortex-M4 at 48 MHz.

### Auth cache

A CRC32-based cache in RTC backup register `BKP4R` (`bl_auth_cache_match` / `bl_auth_cache_store`) allows the bootloader to skip full ECDSA on warm/soft resets when the firmware has not changed.

---

## Watchdog Rollback Protection

1. Before jumping to the application, `bl_mark_boot_in_progress()` sets a flag in RTC backup RAM.
2. The application must call `HAL_IWDG_Refresh()` within the IWDG window. If it hangs or crashes, the IWDG fires.
3. On the next boot, `bl_should_enter_dfu()` detects `IWDG reset AND boot-in-progress flag set` → enters DFU mode instead of re-launching the broken firmware.
4. `bl_clear_boot_in_progress()` is called when DFU mode is entered normally (clean path).

---

## DFU Interface

Transport: USB Full-Speed (STM32 native USB, `VID=0x0483 PID=0xDF11`), STM32 DFuSe-style DNLOAD/UPLOAD over EP0.

Writable regions (enforced in `is_dfu_writable_addr()`):

| Region     | Start        | End (exclusive)  |
|------------|-------------|-----------------|
| Metadata   | `0x0801F800` | `0x08020000`    |
| Application| `0x08020000` | `0x08035000`    |

Write granularity: 8 bytes (double-word) — the STM32L4 flash controller requires `FLASH_TYPEPROGRAM_DOUBLEWORD` and 8-byte alignment.

The DFU descriptor string `FLASH_DESC_STR` advertises the writeable range to the host:
```
@Firmware/0x0801F800/1*2Kg,100*2Kg
```

---

## Key Management

Keys live in [test/keys/](test/keys/):

| File                      | Purpose                                          |
|---------------------------|--------------------------------------------------|
| `fw_signing_key.pem`      | ECDSA-P256 private key — signs firmware          |
| `fw_signing_pub.pem`      | Corresponding public key (PEM)                   |
| `fw_signing_pub.xy.bin`   | Raw 64-byte uncompressed public key (x\|\|y)     |
| `boot_trust_hmac_key.bin` | 32-byte HMAC key for trust-tag fast path         |

The public key and HMAC key are compiled into the bootloader binary in `bl_trust.h`. Replace these with device-unique provisioned secrets for production.

---

## Flashing an Application

### Prerequisites

```bash
cd test
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

### Program (sign + write + boot)

```bash
# Application linked at 0x08000000, relocating to run at 0x08020000
test\.venv\Scripts\python test/dfu-test.py program-signed \
    path/to/app.bin \
    test/keys/fw_signing_key.pem \
    --address      0x08020000  \
    --meta-address 0x0801F800  \
    --link-origin  0x08000000  \
    --run-origin   0x08020000  \
    --trust-keyfile test/keys/boot_trust_hmac_key.bin \
    --manifest
```

### Example — flash the bundled example application

A pre-built example binary is included at `test/example-app/nucleo-l4-app.bin`. With the device in DFU mode:

```bash
test\.venv\Scripts\python test/dfu-test.py program-signed ^
    test\example-app\nucleo-l4-app.bin ^
    test\keys\fw_signing_key.pem ^
    --address      0x08020000 ^
    --meta-address 0x0801F800 ^
    --link-origin  0x08000000 ^
    --run-origin   0x08020000 ^
    --trust-keyfile test\keys\boot_trust_hmac_key.bin ^
    --manifest
```

`--trust-keyfile` seals the HMAC trust tag — **strongly recommended** to avoid the multi-second ECDSA cold-boot delay.

`--manifest` sends the zero-length DNLOAD that triggers the device to leave DFU and boot the application.

### Verify only (no write)

```bash
test\.venv\Scripts\python test/dfu-test.py verify 0x08020000 path/to/app.bin
```

### Read back metadata

```bash
test\.venv\Scripts\python test/dfu-test.py read 0x0801F800 124 meta.bin
```

---

## Build

Requires arm-none-eabi-gcc and CMake ≥ 3.20.

```bash
cmake --preset Debug
cmake --build build/Debug --target all -j10
```

Flash the bootloader:

```bash
openocd -f interface/stlink.cfg -f target/stm32l4x.cfg \
        -c "program build/Debug/nucleo-l4-bl.hex reset exit"
```

Version information (git describe, SHA, UTC build time) is injected at build time via [version.h.in](version.h.in) and printed on the UART debug port at boot.

---

## Debug UART

USART2, connected to the ST-Link VCP on the Nucleo board. The bootloader prints progress messages at each boot stage:

```
LIFU Nucleo Bootloader
VER: <git-describe> (<sha>)
Date: <utc-build-time>
BL: boot start
BL: bootstate init
BL: app_sp_sane check
BL: app_rv_sane check
BL: metadata/auth check
BL: jumping to app          ← fast boot (trust tag valid)
```

or on failure / DFU entry:

```
BL: metadata/auth invalid
BL: entering DFU mode
BL: init USB
BL: USB ready
```
