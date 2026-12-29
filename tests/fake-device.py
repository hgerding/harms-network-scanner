#!/usr/bin/env python3
"""A device for tests on a Mac, on the far end of a pair of feth adapters, or on FreeBSD with epair. Run as root:

    ifconfig feth0 create; ifconfig feth1 create; ifconfig feth0 peer feth1
    ifconfig feth0 inet 10.77.0.1/24 up; ifconfig feth1 up
    python3 -I fake-device.py feth1 [arp] [10]

10.77.0.9, or the one with the given last number, answers ARP and ping, port 80 is open and the other TCP ports are closed. With "arp" it
answers nothing but ARP, like a device behind a strict firewall."""

import fcntl
import os
import struct
import sys

ADAPTER = sys.argv[1]
ONLY_ARP = "arp" in sys.argv[2:]
NUMBER = next((int(word) for word in sys.argv[2:] if word.isdigit()), 9)
IP = bytes([10, 77, 0, NUMBER])
MAC = bytes.fromhex("b827eb0000") + bytes([NUMBER])

FREEBSD = sys.platform.startswith("freebsd")
# The time before each frame is longer on FreeBSD.
TIME, ALIGN = (16, 8) if FREEBSD else (8, 4)

for number in range(256):
    try:
        bpf = os.open("/dev/bpf" if FREEBSD else f"/dev/bpf{number}", os.O_RDWR)
        break
    except OSError:
        continue
fcntl.ioctl(bpf, 0x8020426C, ADAPTER.encode().ljust(32, b"\0"))  # BIOCSETIF
fcntl.ioctl(bpf, 0x80044270, struct.pack("I", 1))  # BIOCIMMEDIATE
fcntl.ioctl(bpf, 0x80044275, struct.pack("I", 1))  # BIOCSHDRCMPLT
fcntl.ioctl(bpf, 0x20004269)  # BIOCPROMISC
size = struct.unpack("I", fcntl.ioctl(bpf, 0x40044266, b"\0" * 4))[0]  # BIOCGBLEN


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack("!H", ~total & 0xFFFF)


def answer(frame):
    sender, kind, body = frame[6:12], frame[12:14], frame[14:]
    if sender == MAC:
        return None
    if kind == b"\x08\x06" and body[6:8] == b"\0\x01" and body[24:28] == IP:
        return sender + MAC + kind + body[:6] + b"\0\x02" + MAC + IP + body[8:18]
    if ONLY_ARP or kind != b"\x08\0" or body[16:20] != IP:
        return None
    start, length = (body[0] & 15) * 4, struct.unpack("!H", body[2:4])[0]
    peer, data = body[12:16], body[start:length]
    if body[9] == 1 and data[0] == 8:
        reply = b"\0\0\0\0" + data[4:]
        reply = reply[:2] + checksum(reply) + reply[4:]
    elif body[9] == 6 and data[13] & 0x02:
        opened = struct.unpack("!H", data[2:4])[0] == 80
        number = struct.pack("!I", (struct.unpack("!I", data[4:8])[0] + 1) & 0xFFFFFFFF)
        reply = data[2:4] + data[:2] + b"\0\0\x10\0" + number + bytes([0x50, 0x12 if opened else 0x14]) + b"\xff\xff\0\0\0\0"
        reply = reply[:16] + checksum(IP + peer + b"\0\x06" + struct.pack("!H", len(reply)) + reply) + reply[18:]
    else:
        return None
    head = b"\x45\0" + struct.pack("!H", 20 + len(reply)) + b"\0\0\0\0\x40" + body[9:10] + b"\0\0" + IP + peer
    head = head[:10] + checksum(head) + head[12:]
    return sender + MAC + kind + head + reply


print("ready", flush=True)
while True:
    delivered, at = os.read(bpf, size), 0
    while at + TIME + 10 <= len(delivered):
        captured, _, header = struct.unpack("=IIH", delivered[at + TIME : at + TIME + 10])
        reply = answer(delivered[at + header : at + header + captured])
        if reply:
            os.write(bpf, reply)
        at += (header + captured + ALIGN - 1) & -ALIGN
