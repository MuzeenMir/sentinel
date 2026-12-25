#!/usr/bin/env python3
"""Write a 32-bit program that does nothing but start the given command."""

import os
import struct
import sys

out, *argv = sys.argv[1:]
BASE, START = 0x08048000, 84  # headers: 52 + 32 bytes
CODE = 26
strings, places = b"", []
for word in argv:
    places.append(BASE + START + CODE + len(strings))
    strings += word.encode() + b"\0"
table = BASE + START + CODE + len(strings)
code = (
    b"\xb8"
    + struct.pack("<I", 11)  # execve, as 32-bit programs number it
    + b"\xbb"
    + struct.pack("<I", places[0])
    + b"\xb9"
    + struct.pack("<I", table)
    + b"\x31\xd2\xcd\x80"
    + b"\xb8"
    + struct.pack("<I", 1)
    + b"\xcd\x80"  # exit
)
assert len(code) == CODE
body = code + strings + struct.pack(f"<{len(places) + 1}I", *places, 0)
size = START + len(body)
header = b"\x7fELF\x01\x01\x01" + bytes(9)
header += struct.pack(
    "<HHIIIIIHHHHHH", 2, 3, 1, BASE + START, 52, 0, 0, 52, 32, 1, 0, 0, 0
)
header += struct.pack("<IIIIIIII", 1, 0, BASE, BASE, size, size, 5, 0x1000)
with open(out, "wb") as f:
    f.write(header + body)
os.chmod(out, 0o700)
