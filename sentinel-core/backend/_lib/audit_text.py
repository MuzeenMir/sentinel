"""The audit records of an event, packed small.

They are kept with an alert, as evidence of where it came from. Few events become one,
but all wait in memory for the detector and the chain worker, and there the records took
three quarters of the room. They all look alike, so most of a record is in a dictionary
known to both sides and need not be stored.

Standard library only: the images that use this install little else.
"""

from __future__ import annotations

import base64
import zlib

# Long enough for any record we keep. Nothing that was packed can unfold to more.
_LONGEST = 65_536
# What is most common stands last. Changing this makes stored records unreadable, so a
# change needs a new mark, and the old dictionary has to stay for as long as streams do.
_MARK = "a1:"
_DICTIONARY = (
    "type=PROCTITLE msg=audit(: proctitle=2F7573722F62696E2F002F62696E2F7368002D63002D"
    "20646F636B65722D696E6974 type=BPRM_FCAPS msg=audit(: fver=0 fp=0 fi=0 fe=0 "
    "old_pp=0 old_pi=0 old_pe=0 old_pa=0 pp=000001ffffffffff pi=0 pe=000001ffffffffff "
    "pa=0 frootid=0 exit=-2 success=no syscall=322 syscall=221 syscall=11 "
    'arch=40000003 arch=c00000b7 SYSCALL=execveat AUID="root" tty=pts0 '
    "subj=docker-default subj==unconfined subj=? auid=0 auid=1000 uid=1000 gid=1000 "
    "euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 "
    'mode=0104755 inode= dev=fd:00 dev=08:01 dev=ca:01 comm="sh" exe="/usr/bin/dash" '
    'comm="bash" exe="/usr/bin/bash" argc=3 a0="sh" a1="-c" a2= argc=1 argc=2 '
    "type=SYSCALL msg=audit(1798860286.133:1899536): arch=c000003e syscall=59 success=yes "
    "exit=0 a0=5d16a131b448 a1=5d16a131b408 a2=7ffd9793c1d0 a3=8 items=2 ppid= pid= "
    "auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) "
    'ses=4294967295 comm="" exe="/usr/bin/" subj=unconfined key="sentinel_exec"\x1d'
    'ARCH=x86_64 SYSCALL=execve AUID="unset" UID="root" GID="root" EUID="root" '
    'SUID="root" FSUID="root" EGID="root" SGID="root" FSGID="root"\n'
    'type=EXECVE msg=audit(17: argc=4 a0="" a1="-" a2="" a3=""\n'
    'type=CWD msg=audit(17: cwd="/"\n'
    'type=PATH msg=audit(17: item=0 name="/usr/bin/" inode=17 dev=00:00 mode=0100755 '
    "ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 "
    'cap_frootid=0\x1dOUID="root" OGID="root"\n'
    'type=PATH msg=audit(17: item=1 name="/lib64/ld-linux-x86-64.so.2" inode=36 '
    "dev=00:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 "
    'cap_fe=0 cap_fver=0 cap_frootid=0\x1dOUID="root" OGID="root"\n'
    "type=PROCTITLE msg=audit(17: proctitle="
).encode()


def pack(text: str) -> str:
    """``text`` as few printable characters."""
    data = text.encode("utf-8", "surrogateescape")
    packer = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zdict=_DICTIONARY)
    return _MARK + base64.b85encode(packer.compress(data) + packer.flush()).decode()


def unpack(packed: str) -> str:
    """What was given to ``pack``. Raises ``ValueError`` for anything else."""
    if not packed.startswith(_MARK):
        raise ValueError("not packed records")
    opener = zlib.decompressobj(-15, zdict=_DICTIONARY)
    try:
        data = opener.decompress(base64.b85decode(packed[len(_MARK) :]), _LONGEST)
    except zlib.error as exc:
        raise ValueError("damaged records") from exc
    if not opener.eof:
        raise ValueError("damaged records")
    return data.decode("utf-8", "surrogateescape")
