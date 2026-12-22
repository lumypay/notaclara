"""Stack a per-process Linux seccomp filter after opening the listener.

Single-threaded x86-64 storage only. Existing Docker restrictions remain in force.
Published objects are mode 0400. New files use anonymous O_TMPFILE + linkat.
"""
import ctypes as c
import errno
from pathlib import Path
import platform


def restrict():
    if platform.system()!="Linux" or platform.machine()!="x86_64" or c.sizeof(c.c_void_p)!=8:
        raise RuntimeError("unsupported_storage_platform")
    status = dict(row.split(":",1) for row in Path("/proc/self/status").read_text().splitlines() if ":" in row)
    if int(status["CapEff"],16) or int(status["CapBnd"],16) or int(status["Threads"])!=1:
        raise RuntimeError("storage_requires_cap_drop_all")

    class Instruction(c.Structure):
        _fields_ = [("code",c.c_ushort),("jt",c.c_ubyte),("jf",c.c_ubyte),("k",c.c_uint)]

    class Program(c.Structure):
        _fields_ = [("length",c.c_ushort),("instructions",c.POINTER(Instruction))]

    # Linux UAPI asm/unistd_64.h. Refuse other ABIs and never loosen the parent policy.
    denied = (
        59,322,                         # execve, execveat
        76,77,                          # truncate, ftruncate
        82,264,316,                     # rename, renameat, renameat2
        84,87,263,                      # rmdir, unlink, unlinkat
        90,91,268,452,                  # chmod family
        92,93,94,260,                   # chown family
        188,189,190,197,198,199,463,466, # changing file attributes and ACLs
        425,426,427,                    # asynchronous I/O rings
    )
    deny = Instruction(0x06,0,0,0x00050000 | errno.EPERM)
    instructions = [
        Instruction(0x20,0,0,4),                 # seccomp_data.arch
        Instruction(0x15,1,0,0xc000003e),deny,   # AUDIT_ARCH_X86_64
        Instruction(0x20,0,0,0),                 # seccomp_data.nr
        Instruction(0x35,0,1,0x40000000),deny,   # disallow x32
    ]
    for nr in denied:
        instructions.extend((Instruction(0x15,0,1,nr),deny))
    instructions.append(Instruction(0x06,0,0,0x7fff0000))
    array = (Instruction*len(instructions))(*instructions)
    program = Program(len(array),array)
    libc = c.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0) or libc.prctl(22,2,c.byref(program),0,0):
        raise OSError(c.get_errno(),"storage_filter_failed")
