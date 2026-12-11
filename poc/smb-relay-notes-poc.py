#!/usr/bin/env python3
# LAB-ONLY: SMB2 signing-posture prober. Sends ONE anonymous SMB2 NEGOTIATE to
# each host you list and reads back the negotiated dialect plus whether the
# server REQUIRES signing. Never authenticates, never relays, never touches
# LLMNR/NBT-NS -- it builds the honest relay target list, and stops exactly
# where the relay would begin. Run it only against hosts you are authorized
# to probe (your lab, or an estate with written sign-off).
# Expected output: one line per host: dialect + signing required/enabled/off,
# and on --selftest byte-level checks of the packet build and a canned response.
import argparse
import socket
import struct
import sys

# SMB2 packet construction. NetBIOS session header (4 bytes) + SMB2 header
# (64 bytes) + NEGOTIATE struct. We offer 0x0202/0x0210/0x0300 only, so no
# 3.1.1 negotiate contexts are required and old lab targets still answer.
SMB2_NEGOTIATE_CMD = 0x0000
DIALECTS = [0x0202, 0x0210, 0x0300]


def build_negotiate(message_id=1):
    dialect_bytes = b"".join(struct.pack("<H", d) for d in DIALECTS)
    body = struct.pack(
        "<HHHHI16sQ", 36, len(DIALECTS), 0x0001, 0, 0x00000001,
        bytes(range(16)),  # client GUID: constant, no fingerprint value
        0,                 # client start time (2.x layout keeps struct at 36)
    ) + dialect_bytes
    hdr = b"\xfeSMB"
    hdr += struct.pack("<H", 64)          # structure size
    hdr += struct.pack("<H", 0)           # credit charge
    hdr += struct.pack("<I", 0)           # status
    hdr += struct.pack("<H", SMB2_NEGOTIATE_CMD)
    hdr += struct.pack("<H", 1)           # credits requested
    hdr += struct.pack("<I", 0)           # flags
    hdr += struct.pack("<I", 0)           # next command
    hdr += struct.pack("<Q", message_id)
    hdr += struct.pack("<I", 0)           # reserved/pid
    hdr += struct.pack("<I", 0)           # tree id
    hdr += struct.pack("<Q", 0)           # session id: anonymous, pre-auth
    hdr += b"\x00" * 16                   # signature (unsigned request)
    msg = hdr + body
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def parse_response(data):
    # returns (dialect, signing_mode) where mode bit0=enabled bit1=required
    if len(data) < 4 + 64 + 8:
        raise ValueError("short response")
    assert data[0] == 0, "expected NBSS continuation frame"
    assert data[4:8] == b"\xfeSMB", "not an SMB2 response"
    status = struct.unpack("<I", data[12:16])[0]
    if status != 0:
        raise ValueError("negotiate rejected, status=0x%08x" % status)
    body = data[4 + 64:]
    structure, mode, dialect = struct.unpack("<HHH", body[:6])
    if structure != 65:
        raise ValueError("unexpected negotiate structure size %d" % structure)
    return dialect, mode


def describe(mode):
    if mode & 0x02:
        return "signing REQUIRED (relay dead here)"
    if mode & 0x01:
        return "signing enabled but NOT required (relay viable target)"
    return "signing OFF (relay viable target)"


def probe(host, port=445, timeout=3):
    pkt = build_negotiate()
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(pkt)
        # NBSS: first byte type, next 3 bytes big-endian length
        head = b""
        while len(head) < 4:
            chunk = s.recv(4 - len(head))
            if not chunk:
                raise ValueError("connection closed during NBSS header")
            head += chunk
        length = int.from_bytes(head[1:4], "big")
        data = head + b""
        while len(data) < 4 + length:
            chunk = s.recv(4 + length - len(data))
            if not chunk:
                break
            data += chunk
    dialect, mode = parse_response(data)
    print("%-15s dialect=0x%04x  %s" % (host, dialect, describe(mode)))
    return mode


def selftest():
    pkt = build_negotiate()
    assert len(pkt) == 4 + 64 + 36 + 2 * len(DIALECTS), len(pkt)
    assert pkt[4:8] == b"\xfeSMB"
    assert struct.unpack("<H", pkt[8:10])[0] == 64
    assert struct.unpack("<H", pkt[68:70])[0] == 36
    assert struct.unpack("<H", pkt[70:72])[0] == len(DIALECTS)
    # canned response: signing required on dialect 0x0210 -- the posture the
    # whole README says to MEASURE rather than assume
    body = struct.pack("<HHH", 65, 0x0003, 0x0210) + b"\x00" * 30
    hdr = b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0)
    hdr += struct.pack("<I", 0) + struct.pack("<H", 0) + struct.pack("<H", 1)
    hdr += struct.pack("<I", 0) * 2 + struct.pack("<Q", 1)
    hdr += struct.pack("<I", 0) * 2 + struct.pack("<Q", 0) + b"\x00" * 16
    frame = b"\x00" + (len(hdr) + len(body)).to_bytes(3, "big") + hdr + body
    dialect, mode = parse_response(frame)
    assert dialect == 0x0210 and mode == 0x0003
    print("selftest OK: request %d bytes, canned response parses as "
          "dialect 0x0210, signing required" % len(pkt))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts", nargs="*", help="lab hosts to probe (authorized only)")
    ap.add_argument("--port", type=int, default=445)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    if not args.hosts:
        print("no hosts given -- this is the posture prober's whole point: "
              "measure signing per host, never assume it (run --selftest first)")
        return
    for h in args.hosts:
        try:
            probe(h, args.port)
        except Exception as e:
            print("%-15s probe failed: %s" % (h, e))


if __name__ == "__main__":
    sys.exit(main())
