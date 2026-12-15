# CVE-PENDING: Unauthenticated stack buffer overflow (up to 64 KB, control-flow impact) in GOLiFE CARE X (v2.02.05) BLE firmware

**Vendor**: GoYourLife Inc. (GOLiFE)
**Product**: GOLiFE CARE X smartwatch
**Component**: MCU firmware image `golife_x.bin` (v2.02.05)
**Firmware SHA-256**: `68365f298b73b6f08c92df2a6f234d78d3f399e50ea2f62504a105b495a5a69d`
**Class**: CWE-787 / CWE-120 — Out-of-bounds write (stack-based, unauthenticated, control-flow impact)
**Attack vector**: Bluetooth Low Energy, adjacent (~10–30 m), unauthenticated
**CVSS 3.1**: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.1 (High)
**Status**: vendor notified (service@goyourlife.com, 2026-12-15); CVE requested via VulDB CNA — pending
**Reporter**: [XueDugu](https://github.com/XueDugu)

## Summary
A BLE command (command ID 215) in the GOLiFE CARE X (v2.02.05) firmware takes a
**uint16 length field from the command packet** and copies that many bytes from
the packet payload into a **68-byte stack buffer** with no bounds check.
Because the length is a full uint16, a single unauthenticated BLE write can
overflow the buffer by up to ~65 KB — smashing the entire stack of the
calling chain, including every saved register and saved return address.

## Vulnerability detail
- Handler: 0x1E1EC (command dispatch; command ID byte at packet+1 = 215)
- Sink: memcpy at 0x1E566 — `memcpy(sp+4 /* 68-byte buffer */, payload_ptr,
  uint16_length)` — length read from the command packet, fully
  attacker-controlled (0..65535), no bounds check.
- Code behavior: for a command with
  `uint16 length = 65535`, the copy writes 65535 bytes starting at the stack
  buffer — overwriting the 68-byte buffer, the remaining frame, all saved
  registers/LR of the caller chain, and continuing past the stack region
  into adjacent memory.
- The payload content (source bytes) is also fully attacker-controlled.

## Impact
- Confirmed: out-of-bounds write of up to 65535 attacker-controlled bytes
  past a 68-byte stack buffer, overwriting the entire stack of the call
  chain (saved LR values included) and adjacent memory.
- The corrupted saved return addresses are fully attacker-controlled bytes;
  on this Cortex-M0 platform SRAM is executable, so a crafted payload can
  redirect control flow to attacker-planted data — code execution is a
  credible outcome of this vulnerability. Without such crafting, the
  deterministic result is device crash/unresponsiveness (denial of service)
  until reset.

## Entry point
The command packet arrives via the BLE GATT write dispatch (command ID byte
at packet+1 = 215). The GATT characteristic UUID/handle mapping was not
extracted; reachability over BLE is supported by data-flow analysis from the
event parser to the sink.

## Timeline

| Date | Event |
|---|---|
| 2026-12-15 | Vendor notified (service@goyourlife.com) |
| 2026-12-15 | Public advisory; CVE requested via VulDB CNA — pending |

No firmware update has been published for this model; no firmware images are
released in this advisory.
