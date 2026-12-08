# SPDX-License-Identifier: Apache-2.0

"""Assembly checks for AIA top-interrupt CSRs and traps."""


def detect_topi_encoding(iid: int, actual: str, expected: str, full: str) -> list[str]:
    """Use a default-priority interrupt below SEI or MEI to detect the encoding.

    On entry, full is nonzero if any iprio byte is writable. On success,
    full is zero for simplified encoding or one for complete encoding.
    Leave the comparison operands ready for the caller's failure check.
    """
    return [
        f"LI({expected}, {(iid << 16) | 255:#x})",
        f"bne {actual}, {expected}, 1f",
        f"LI({full}, 1)",
        "j 2f",
        "1:",
        f"bnez {full}, 2f",
        f"LI({expected}, {(iid << 16) | 1:#x})",
        "2:",
    ]


def expect_default_topi(iid: int, expected: str, full: str) -> list[str]:
    """Select the expected TOPI value for default priority below SEI or MEI."""
    return [
        f"LI({expected}, {(iid << 16) | 255:#x})",
        f"bnez {full}, 1f",
        f"LI({expected}, {(iid << 16) | 1:#x})",
        "1:",
    ]


def check_topi_trap(
    topi: str, addr: str, actual: str, trap_mode: str, status_mask: str, status: str, mismatch: str
) -> list[str]:
    return [
        f"LA({addr}, rvtest_aia_trap_topi)",
        f"LREG {actual}, 0({addr})",
        f"bne {actual}, {topi}, {mismatch}",
        f"LA({addr}, trap_sigptr)",
        f"LREG {actual}, 0({addr})",
        f"LI({addr}, ({status_mask}) | 3)",
        f"and {actual}, {actual}, {addr}",
        f"LI({addr}, ({status}) | {trap_mode})",
        f"bne {actual}, {addr}, {mismatch}",
        f"LA({addr}, trap_sigptr)",
        f"LREG {actual}, REGWIDTH({addr})",
        f"srli {topi}, {topi}, 16",
        f"LI({addr}, 0xfff)",
        f"and {topi}, {topi}, {addr}",
        f"LI({addr}, 1 << (__riscv_xlen - 1))",
        f"or {topi}, {topi}, {addr}",
        f"bne {actual}, {topi}, {mismatch}",
    ]
