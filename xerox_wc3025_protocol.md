# Xerox WorkCentre 3025 — Network Scan Protocol (Port 9400)

Reverse-engineered from live packet capture (macOS → printer via MikroTik).  
Capture: 1491 TCP frames, 548 KB total, 10.9s session.

---

## Summary

The Xerox WorkCentre 3025NI exposes **no standard scan protocol** (no eSCL, no WSD over TCP, no IPP scan). Instead it uses a **proprietary binary protocol on TCP port 9400**. This port is not listed in Xerox documentation and is not reachable via HTTP.

Open ports on the device:

| Port | Service | Notes |
|------|---------|-------|
| 80   | HTTP    | EWS web UI only, no API |
| 427  | SLP     | Discovery only |
| 515  | LPD     | Print only |
| 631  | IPP     | Print only |
| 5200 | Xerox proprietary | No response, dead end |
| 9100 | JetDirect | Raw print only |
| **9400** | **Xerox scan** | **This is the scan protocol** |

Port 5357 (WSD over TCP) is **not open**. The printer responds to WSD UDP multicast for discovery only.

---

## Protocol Overview

All communication is binary. No HTTP, no XML, no SOAP.

**Client messages** (host → printer) start with `1B A8`.  
**Printer messages** (printer → host) start with `A8`.

The session follows a strict state machine — commands must be sent in order.

---

## Client Commands

| Hex | Name | Length | Description |
|-----|------|--------|-------------|
| `1B A8 12 00` | IDENTIFY | 4 bytes | Open session, request device info |
| `1B A8 16 00` | STATUS | 4 bytes | Poll device status |
| `1B A8 24 ...` | SCAN_START | 25 bytes | Initiate scan with parameters |
| `1B A8 31 00` | READY_ACK | 4 bytes | Acknowledge scan-ready state |
| `1B A8 28 00` | REQUEST_STRIP | 4 bytes | Poll — triggers status response |
| `1B A8 29 00` | REQUEST_STRIP2 | 4 bytes | Fetch — triggers JPEG data response |
| `1B A8 06 00` | DISCONNECT | 4 bytes | End session |
| `1B A8 17 00` | DISCONNECT2 | 4 bytes | End session (variant, sent after DISCONNECT) |

---

## Printer Responses

All status responses are **32 bytes**. The identify response is **70 bytes**.

### IDENTIFY Response (70 bytes)

```
A8 00 43 10 <32 bytes ASCII name> <capability fields>
```

| Offset | Length | Content |
|--------|--------|---------|
| 0 | 2 | Magic: `A8 00` |
| 2 | 1 | Command: `43` |
| 3 | 1 | `10` |
| 4 | 32 | Device name, ASCII, space-padded: `"Xerox   WorkCentre 3025"` |
| 36+ | 34 | Capability fields (big-endian, not fully decoded) |

Full captured response:
```
a8 00 43 10 58 65 72 6f 78 20 20 20 57 6f 72 6b
43 65 6e 74 72 65 20 33 30 32 35 20 20 20 20 20
20 20 20 20 11 33 86 2b 00 00 27 e0 00 00 41 a0
00 01 51 00 00 01 00 00 00 00 41 a0 00 00 36 d8
00 00 05 05 11 00
```

### STATUS Response (32 bytes)

```
A8 <flag> 1D <subtype> <status bytes...>
```

| `flag` byte | Meaning |
|-------------|---------|
| `00` | IDLE |
| `02` | SCANNING (motor running, not ready) |
| `08` | STRIP_READY (data available) |

Key status bytes:

| Bytes | Meaning |
|-------|---------|
| `[4]=04, [5]=00` | Scanning in progress |
| `[4]=00, [5]=01` | **Scan complete, ready to transfer** ← trigger for READY_ACK |
| `[4]=00, [5]=00` | Idle, no data |

Captured status examples:
```
IDLE:         a8 00 1d 00 00 00 00 00 ...  (all zeros)
SCANNING:     a8 02 1d 20 04 00 00 00 00 00 09 b0 00 00 0d b4 00 06 ...
SCAN_READY:   a8 00 1d 00 00 01 00 00 00 00 09 b0 00 00 0d b4 00 06 ...
STRIP_READY:  a8 08 1d 80 00 00 00 10 00 18 09 b0 00 01 ...
```

---

## SCAN_START Command (25 bytes)

```
1b a8 24 13 30 00 00 26 c0 00 00 36 d0 05 05 00 00 00 00 05 06 01 02 40 00
```

Field breakdown (partial decode):

| Offset | Bytes | Value | Meaning |
|--------|-------|-------|---------|
| 0–1 | 2 | `1B A8` | Client message prefix |
| 2 | 1 | `24` | SCAN_START command |
| 3 | 1 | `13` | Subtype |
| 4–5 | 2 | `30 00` | Unknown |
| 6–8 | 3 | `00 26 C0` | Width parameter (0x26C0 = 9920 = 2480×4, for A4 300dpi) |
| 9–11 | 3 | `00 36 D0` | Height parameter (0x36D0 = 14032 = 3508×4, for A4 300dpi) |
| 12–13 | 2 | `05 05` | Color mode (both bytes; `05`=color, `01`=gray suspected) |
| 14–17 | 4 | `00 00 00 00` | Padding |
| 18–21 | 4 | `05 06 01 02` | Scan parameters (unknown) |
| 22–24 | 3 | `40 00 00` | End marker |

This command is sent **repeatedly at ~100ms intervals** until the printer returns scan-ready status (`[5]=0x01`). In the capture this took 8 repetitions (~1.2 seconds) — the time for the physical scan to complete.

---

## Strip Transfer Loop

Once scan-ready is acknowledged, strips are fetched one at a time in a two-step pattern:

```
Client → REQUEST_STRIP  (1B A8 28 00)
Printer → STATUS        (32 bytes, IDLE)
Client → REQUEST_STRIP2 (1B A8 29 00)
Printer → JPEG data     (variable length, multiple TCP segments)
```

The `REQUEST_STRIP` (0x28) acts as a **probe** — the printer returns a status packet.  
The `REQUEST_STRIP2` (0x29) acts as a **fetch** — the printer sends the actual JPEG data.

Both must be sent for each strip. Sending only `0x28` returns status but no image data.

---

## Image Format

The scanned image is delivered as **JPEG strips**:

| Property | Value |
|----------|-------|
| Strip size | 2480 × 32 pixels each |
| Strip encoding | JPEG (complete, self-contained) |
| Number of strips | 110 (for A4 at 300dpi) |
| Total image | 2480 × 3512 pixels |
| Resolution | 300 DPI |
| Color space | RGB (for color scans) |
| JPEG quality | ~medium (3400–4500 bytes per strip) |

Each strip begins with `FF D8 FF` (JPEG SOI marker) and ends with `FF D9` (JPEG EOI marker). Strips are sent in top-to-bottom order and must be stacked vertically to reconstruct the full image.

JPEG header present in each strip includes:
- JFIF APP0 marker (`FF E0`)
- Comment marker with 492 zero bytes (`FF FE 01 EC`)
- DQT quantization tables (`FF DB`)
- DRI restart interval (`FF DD 00 04 01 00`)
- SOF0 frame header (`FF C0`) — declares 2480×32 px, 3 components
- DHT Huffman tables (`FF C4`)
- SOS scan header (`FF DA`)

---

## Complete Session Flow

```
[TCP connect to port 9400]

Client → 1B A8 12 00                          IDENTIFY
Printer← A8 00 43 10 <70 bytes>               Device name + capabilities

Client → 1B A8 16 00                          STATUS
Printer← A8 00 1D 00 00 00 00 00 ...          IDLE

[Repeat until scan-ready, ~100ms interval:]
Client → 1B A8 24 13 30 00 00 26 C0 ...       SCAN_START
Printer← A8 02 1D 20 04 00 ...                SCANNING  (motor running)
...
Client → 1B A8 24 13 30 00 00 26 C0 ...       SCAN_START
Printer← A8 00 1D 00 00 01 00 ...             SCAN_READY ← stop polling

Client → 1B A8 31 00                          READY_ACK
Printer← A8 00 1D 00 00 01 00 ...             STATUS (confirmed)

[Repeat for each strip (110 total):]
Client → 1B A8 28 00                          REQUEST_STRIP
Printer← A8 00 1D 80 00 00 ...                STATUS IDLE
Client → 1B A8 29 00                          REQUEST_STRIP2
Printer← FF D8 FF ... FF D9                   JPEG strip (multiple TCP segments)

[After all strips:]
Client → 1B A8 06 00                          DISCONNECT
Printer← A8 00 1D ...                         STATUS
Client → 1B A8 17 00                          DISCONNECT2
Printer← A8 00 1D ...                         STATUS

[TCP close]
```

---

## Timing

From the capture:

| Phase | Duration |
|-------|----------|
| Connect → identify | ~0.4s |
| Scan polling (SCAN_START loop) | ~1.2s (8 iterations) |
| Strip transfer (110 strips) | ~7.5s |
| Total session | ~10.9s |

Strip transfer rate: ~14.7 strips/second, ~68ms per strip.  
Each strip request-response cycle takes ~18ms.

---

## Python Implementation

```python
#!/usr/bin/env python3
"""
Xerox WorkCentre 3025 Network Scanner
pip install Pillow
Usage: python3 xerox_scan.py --host 192.168.3.51 --output scan.pdf
"""

import socket, time, sys, argparse, io
from PIL import Image

PRINTER_PORT  = 9400
CMD_IDENTIFY  = bytes.fromhex("1ba81200")
CMD_STATUS    = bytes.fromhex("1ba81600")
CMD_SCAN      = bytes.fromhex("1ba8241330000026c0000036d0050500000000050601024000")
CMD_READY_ACK = bytes.fromhex("1ba83100")
CMD_REQ       = bytes.fromhex("1ba82800")
CMD_REQ2      = bytes.fromhex("1ba82900")
CMD_DISC      = bytes.fromhex("1ba80600")
CMD_DISC2     = bytes.fromhex("1ba81700")

def recv_all(sock, timeout=2.0):
    data = b""
    sock.settimeout(timeout)
    try:
        while True:
            chunk = sock.recv(8192)
            if not chunk: break
            data += chunk
            sock.settimeout(0.2)
    except socket.timeout:
        pass
    return data

def find_jpegs(data):
    strips, pos = [], 0
    while True:
        s = data.find(b'\xff\xd8\xff', pos)
        if s == -1: break
        e = data.find(b'\xff\xd9', s)
        if e == -1: break
        strips.append(data[s:e+2]); pos = e+2
    return strips

def scan(host, verbose=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect((host, PRINTER_PORT))

    sock.sendall(CMD_IDENTIFY)
    resp = recv_all(sock, 3.0)
    print(f"Printer: {resp[4:36].decode('ascii', errors='replace').strip()}")

    sock.sendall(CMD_STATUS)
    recv_all(sock, 2.0)

    print("Scanning", end="", flush=True)
    for _ in range(60):
        sock.sendall(CMD_SCAN)
        resp = recv_all(sock, 1.0)
        print(".", end="", flush=True)
        if len(resp) >= 6 and resp[1] == 0x00 and resp[5] == 0x01:
            print(" ready!")
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("Scan never became ready")

    sock.sendall(CMD_READY_ACK)
    recv_all(sock, 2.0)

    strips, empty = [], 0
    print("Downloading", end="", flush=True)
    while empty < 10:
        sock.sendall(CMD_REQ)
        recv_all(sock, 2.0)
        sock.sendall(CMD_REQ2)
        resp = recv_all(sock, 2.0)
        new = find_jpegs(resp)
        if new:
            strips.extend(new); print(".", end="", flush=True); empty = 0
        else:
            empty += 1; time.sleep(0.1)

    sock.sendall(CMD_DISC); recv_all(sock, 1.0)
    sock.sendall(CMD_DISC2); recv_all(sock, 1.0)
    sock.close()
    print(f"\n{len(strips)} strips received.")
    return strips

def assemble(strips):
    imgs = [Image.open(io.BytesIO(s)) for s in strips]
    h = sum(i.height for i in imgs)
    out = Image.new(imgs[0].mode, (imgs[0].width, h))
    y = 0
    for img in imgs:
        out.paste(img, (0, y)); y += img.height
    return out

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="192.168.3.51")
    p.add_argument("--output", "-o", default="scan.jpg")
    args = p.parse_args()

    strips = scan(args.host)
    image  = assemble(strips)
    print(f"Image: {image.width}x{image.height}")

    if args.output.endswith(".pdf"):
        image.convert("RGB").save(args.output, "PDF", resolution=300)
    else:
        image.save(args.output, "JPEG", quality=95)
    print(f"Saved: {args.output}")
```

---

## Strip Loop — Verified Behaviour

The strip download loop was confirmed working against the live printer (110 strips, A4 colour):

**Phase A — poll until ready:**
Send `0x28` repeatedly. The printer responds with status:
- `flag=0x08` (STRIP_READY): strip not yet prepared, keep polling
- `flag=0x00` (IDLE) with `byte[3]=0x80`: strip ready, proceed to fetch
- `flag=0x00` (IDLE) with `byte[3]=0x81`: **last strip**, fetch then stop

**Phase B — fetch:**
Send `0x29` once. The printer responds with the JPEG strip data across multiple TCP segments. Reassemble by concatenating all segments until no more data arrives within a short timeout.

**End of session:**
After the last strip, send `READY_ACK` (`0x31`) again. The printer responds with `SCANNING` then returns to idle. Then send `DISCONNECT` + `DISCONNECT2`.

---

## Known Unknowns

- **Color mode byte**: `05 05` = color assumed. `01 01` = grayscale suspected but not verified.
- **SCAN_START parameters**: Width/height fields appear to be `pixels × 4` but the exact encoding is guessed from a single capture. Different DPI settings have not been tested.
- **Capability fields in IDENTIFY response**: Bytes 36–70 contain numeric fields (big-endian) that likely encode max resolution, max scan area, supported modes — not fully decoded.
- **Strip count variability**: 110 strips for A4 at 300 DPI confirmed. Whether this varies with resolution or page size settings is unknown.

---

## Environment

- **Printer**: Xerox WorkCentre 3025NI
- **MAC**: `9C:93:4E:DF:57:D5` (Xerox)
- **Firmware**: Unknown version
- **Client used for capture**: macOS (Image Capture app)
- **Capture tool**: MikroTik packet sniffer → pcap → tshark
- **Assembled scan**: 2480×3512 px JPEG, ~465 KB raw strip data
