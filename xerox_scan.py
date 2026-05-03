#!/usr/bin/env python3
"""
Xerox WorkCentre 3025 Network Scanner
Reverse-engineered from port 9400 protocol capture.

Protocol flow:
  1. Connect to port 9400
  2. Send IDENTIFY, receive device name
  3. Send STATUS, receive idle status
  4. Send SCAN_START repeatedly (~100ms) until status = IDLE s=00,01 (scan ready)
  5. Send READY_ACK
  6. Loop: send REQUEST_STRIP -> get STATUS -> send REQUEST_STRIP2 -> receive JPEG strip
  7. Repeat until no more strips
  8. Disconnect

Usage:
    pip install Pillow
    python3 xerox_scan.py --host 192.168.3.51 --output scan.jpg
    python3 xerox_scan.py --host 192.168.3.51 --output scan.pdf
"""

import socket
import time
import sys
import argparse
from PIL import Image
import io

PRINTER_PORT = 9400

CMD_IDENTIFY      = bytes.fromhex("1ba81200")
CMD_STATUS        = bytes.fromhex("1ba81600")
CMD_SCAN_START    = bytes.fromhex("1ba8241330000026c0000036d0050500000000050601024000")
CMD_READY_ACK     = bytes.fromhex("1ba83100")
CMD_REQUEST_STRIP  = bytes.fromhex("1ba82800")
CMD_REQUEST_STRIP2 = bytes.fromhex("1ba82900")
CMD_DISCONNECT    = bytes.fromhex("1ba80600")
CMD_DISCONNECT2   = bytes.fromhex("1ba81700")


def recv_all(sock, timeout=2.0, stop_on_jpeg=False):
    """Receive all available data with a short timeout.
    If stop_on_jpeg=True, return as soon as a complete JPEG is received."""
    data = b""
    sock.settimeout(timeout)
    try:
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
            sock.settimeout(0.05)  # 50ms timeout for subsequent chunks
            # Early exit: if we have a complete JPEG, no need to wait further
            if stop_on_jpeg and b'\xff\xd8\xff' in data and b'\xff\xd9' in data:
                last_eoi = data.rfind(b'\xff\xd9')
                if last_eoi == len(data) - 2:
                    break
    except socket.timeout:
        pass
    return data


def find_jpegs(data):
    """Extract all complete JPEG images from binary data."""
    strips = []
    pos = 0
    while True:
        start = data.find(b'\xff\xd8\xff', pos)
        if start == -1:
            break
        end = data.find(b'\xff\xd9', start)
        if end == -1:
            break
        end += 2
        strips.append(data[start:end])
        pos = end
    return strips


def assemble_image(strips):
    """Stack JPEG strips vertically into a full image."""
    images = []
    for i, s in enumerate(strips):
        try:
            img = Image.open(io.BytesIO(s))
            img.load()
            images.append(img)
        except Exception as e:
            print(f"  Warning: strip {i+1} unreadable ({e})", file=sys.stderr)

    if not images:
        return None

    total_h = sum(img.height for img in images)
    full = Image.new(images[0].mode, (images[0].width, total_h))
    y = 0
    for img in images:
        full.paste(img, (0, y))
        y += img.height
    return full


def scan(host, verbose=False):
    print(f"Connecting to {host}:{PRINTER_PORT} ...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect((host, PRINTER_PORT))
    print("Connected.")

    strips = []

    try:
        # --- Step 1: Identify ---
        sock.sendall(CMD_IDENTIFY)
        resp = recv_all(sock, timeout=3.0)
        if not resp:
            raise RuntimeError("No response to IDENTIFY")
        name = resp[4:36].decode("ascii", errors="replace").strip()
        print(f"Printer: {name}")

        # --- Step 2: Status ---
        sock.sendall(CMD_STATUS)
        resp = recv_all(sock, timeout=2.0)
        if verbose:
            print(f"Initial status: {resp.hex()}")

        # --- Step 3: Send SCAN_START repeatedly until scan-ready ---
        # Status IDLE with bytes[4]=0x00, bytes[5]=0x01 means "scan complete, ready to transfer"
        print("Sending scan command", end="", flush=True)
        scan_ready = False
        for attempt in range(60):  # up to ~6 seconds
            sock.sendall(CMD_SCAN_START)
            resp = recv_all(sock, timeout=1.0)
            if verbose:
                print(f"\n  Attempt {attempt+1}: {resp.hex()}")
            else:
                print(".", end="", flush=True)

            # Check for scan-ready: status byte[1]=0x00 (IDLE), byte[5]=0x01
            if len(resp) >= 6 and resp[1] == 0x00 and resp[5] == 0x01:
                scan_ready = True
                print(" ready!")
                break
            time.sleep(0.1)

        if not scan_ready:
            raise RuntimeError("Scan never became ready — is paper loaded?")

        # --- Step 4: Acknowledge ready ---
        sock.sendall(CMD_READY_ACK)
        resp = recv_all(sock, timeout=2.0)
        if verbose:
            print(f"Ready ACK response: {resp.hex()}")

        # --- Step 5: Request strips ---
        print("Downloading strips", end="", flush=True)
        last_strip = False
        strip_num = 0

        while not last_strip:
            strip_num += 1

            # Phase A: poll 0x28 until IDLE
            last_28_resp = b""
            poll_count = 0
            for _ in range(30):
                sock.sendall(CMD_REQUEST_STRIP)
                last_28_resp = recv_all(sock, timeout=2.0)
                poll_count += 1
                if not last_28_resp:
                    if verbose:
                        print(f"\n  Strip {strip_num}: 0x28 got no response after {poll_count} polls")
                    break
                flag = last_28_resp[1] if len(last_28_resp) > 1 else 0
                b3   = last_28_resp[3] if len(last_28_resp) > 3 else 0
                if verbose:
                    print(f"\n  Strip {strip_num} poll {poll_count}: 0x28 -> flag={flag:02x} b3={b3:02x} [{last_28_resp[:8].hex()}]")
                if flag == 0x00:  # IDLE — ready to fetch
                    break
                time.sleep(0.01)

            # Check end-of-scan: byte[3] == 0x81
            b3 = last_28_resp[3] if len(last_28_resp) > 3 else 0
            if b3 == 0x81:
                last_strip = True
                if verbose:
                    print(f"\n  End-of-scan signal (byte[3]=0x81)")

            # Phase B: fetch with 0x29
            sock.sendall(CMD_REQUEST_STRIP2)
            resp2 = recv_all(sock, timeout=2.0, stop_on_jpeg=True)

            new_strips = find_jpegs(resp2)
            if verbose:
                print(f"\n  Strip {strip_num}: 0x29 -> {len(resp2)} bytes, {len(new_strips)} JPEGs found, b3={b3:02x}")
            if new_strips:
                strips.extend(new_strips)
                print(".", end="", flush=True)
            else:
                print(f"\n  Strip {strip_num}: no JPEG. resp2[:32]={resp2[:32].hex() if resp2 else 'none'}")

        print(f"\nDownloaded {len(strips)} strips.")

        # --- Step 5b: Send final READY_ACK to release printer ---
        sock.sendall(CMD_READY_ACK)
        recv_all(sock, timeout=2.0)

        print(f"\nDownloaded {len(strips)} strips.")

        # --- Step 6: Disconnect ---
        sock.sendall(CMD_DISCONNECT)
        recv_all(sock, timeout=1.0)
        sock.sendall(CMD_DISCONNECT2)
        recv_all(sock, timeout=1.0)

    finally:
        sock.close()

    return strips


def main():
    parser = argparse.ArgumentParser(description="Scan from Xerox WorkCentre 3025 over network")
    parser.add_argument("--host", default="192.168.3.51", help="Printer IP address")
    parser.add_argument("--output", "-o", default="scan.jpg", help="Output file (.jpg or .pdf)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show protocol details")
    args = parser.parse_args()

    strips = scan(args.host, verbose=args.verbose)

    if not strips:
        print("ERROR: No image strips received.", file=sys.stderr)
        sys.exit(1)

    print(f"Assembling image from {len(strips)} strips...")
    image = assemble_image(strips)
    if not image:
        print("ERROR: Could not assemble image.", file=sys.stderr)
        sys.exit(1)

    print(f"Image: {image.width} x {image.height} pixels")

    if args.output.lower().endswith(".pdf"):
        rgb = image.convert("RGB") if image.mode == "RGBA" else image
        rgb.save(args.output, "PDF", resolution=300)
    else:
        image.save(args.output, "JPEG", quality=95)

    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
