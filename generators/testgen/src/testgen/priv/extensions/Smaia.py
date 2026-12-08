# SPDX-License-Identifier: Apache-2.0

"""Generate self-checking Smaia tests for machine-level AIA state."""

from testgen.asm.aia import check_topi_trap, detect_topi_encoding, expect_default_topi
from testgen.data.state import TestData
from testgen.data.test_chunk import TestChunk, trap_sigupd_count
from testgen.priv.registry import add_priv_test_generator

_CG = "Smaia_cg"


def _record_failure(failure: str, message: str) -> list[str]:
    """Keep the first failure while running the remaining independent cases."""
    return [f"bnez {failure}, 9f", f"LA({failure}, {message})", "9:"]


def _finish(failure: str) -> list[str]:
    return [
        f"beqz {failure}, 9f",
        f"mv a0, {failure}",
        "call rvmodel_io_write_str",
        "j rvtest_fail_summary",
        "9:",
    ]


def _probe_iprio(iprio_ok: str, write: str, actual: str) -> list[str]:
    """Probe whether any byte of the machine iprio array is writable."""
    lines = ["# Probe whether any byte of the machine iprio array is writable."]
    for xlen, selectors in (("32", range(0x30, 0x40)), ("64", range(0x30, 0x40, 2))):
        lines.append(f"#if __riscv_xlen == {xlen}")
        for sel in selectors:
            lines.extend(
                [
                    f"LI({write}, {sel:#x})",
                    f"csrw CSR_MISELECT, {write}",
                    f"LI({write}, -1)",
                    f"csrw CSR_MIREG, {write}",
                    f"csrr {actual}, CSR_MIREG",
                    f"or {iprio_ok}, {iprio_ok}, {actual}",
                    "csrw CSR_MIREG, x0",
                ]
            )
        lines.append("#endif")
    lines.append("csrw CSR_MISELECT, x0")
    return lines


def _m_topi(test_data: TestData) -> TestChunk:
    cp = "cp_m_topi"
    chunk = test_data.begin_test_chunk(split_name="m_topi")
    regs = test_data.int_regs.get_registers(6)
    saved_mie, failure, write, actual, full, pending = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    code = chunk.code
    code.extend(
        [
            f"csrr {saved_mie}, CSR_MIE",
            "csrw CSR_MIE, x0",
            "csrc mstatus, 8",
            f"mv {failure}, x0",
            f"mv {full}, x0",
            *_probe_iprio(full, write, actual),
        ]
    )

    def check(label: str) -> list[str]:
        return [
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, f"{label}_str"),
            "2:",
        ]

    # Machine software interrupt.
    code.append(test_data.add_testcase("msi", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "RVTEST_SET_MSW_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 3)",
            f"LI({write}, {1 << 3:#x})",
            f"csrw CSR_MIE, {write}",
            f"csrr {actual}, CSR_MTOPI",
            *detect_topi_encoding(3, actual, write, full),
            *check(label),
            "RVTEST_CLR_MSW_INT_M",
            "csrw CSR_MIE, x0",
        ]
    )

    # Machine timer interrupt.
    code.append(test_data.add_testcase("mti", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "RVTEST_SET_MTIME_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 7)",
            f"LI({write}, {1 << 7:#x})",
            f"csrw CSR_MIE, {write}",
            f"csrr {actual}, CSR_MTOPI",
            *expect_default_topi(7, write, full),
            *check(label),
            "RVTEST_CLR_MTIME_INT_M",
            "csrw CSR_MIE, x0",
        ]
    )

    # MSI and MTI together: MSI wins by default order.
    code.append(test_data.add_testcase("msi_mti", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "RVTEST_SET_MSW_INT_M",
            "RVTEST_SET_MTIME_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 3)",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 7)",
            f"LI({write}, {(1 << 3) | (1 << 7):#x})",
            f"csrw CSR_MIE, {write}",
            f"csrr {actual}, CSR_MTOPI",
            *expect_default_topi(3, write, full),
            *check(label),
            "RVTEST_CLR_MSW_INT_M",
            "RVTEST_CLR_MTIME_INT_M",
            "csrw CSR_MIE, x0",
        ]
    )

    # Machine external interrupt, when the platform can assert it.
    code.append(test_data.add_testcase("mei", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "RVTEST_SET_MEXT_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 11)",
            f"LI({write}, {1 << 11:#x})",
            f"csrw CSR_MIE, {write}",
            f"csrr {actual}, CSR_MTOPI",
            # Sail's simple interrupt generator bypasses the interrupt file.
            "#if defined(UDB_MSTATEEN_IMSIC_TYPE_RW) && !defined(RVTEST_SAIL_MACROS)",
            "# mtopei describes the M interrupt file even when direct delivery bypasses it.",
            f"LI({write}, 0x70)",  # eidelivery
            f"csrrw {write}, CSR_MISELECT, {write}",
            f"csrr {pending}, CSR_MIREG",
            f"csrw CSR_MISELECT, {write}",
            f"LI({write}, 1)",
            f"bne {pending}, {write}, .Lmei_unknown_priority",
            f"csrr {pending}, CSR_MTOPEI",
            f"andi {pending}, {pending}, 0x7ff",
            f"beqz {pending}, .Lmei_fail",
            f"LI({write}, 255)",
            f"bleu {pending}, {write}, 1f",
            f"mv {pending}, {write}",
            "1:",
            f"LI({write}, {11 << 16:#x})",
            f"or {write}, {write}, {pending}",
            f"bnez {full}, .Lmei_compare",
            "j .Lmei_simplified",
            ".Lmei_unknown_priority:",
            "#endif",
            "# Check IID and reserved bits when the fixture cannot report controller priority.",
            f"beqz {full}, .Lmei_simplified",
            f"LI({write}, {11 << 16:#x})",
            f"andi {actual}, {actual}, -256",
            "j .Lmei_compare",
            ".Lmei_simplified:",
            f"LI({write}, {(11 << 16) | 1:#x})",
            ".Lmei_compare:",
            f"beq {actual}, {write}, .Lmei_done",
            ".Lmei_fail:",
            *_record_failure(failure, f"{label}_str"),
            ".Lmei_done:",
            "RVTEST_CLR_MEXT_INT_M",
            "csrw CSR_MIE, x0",
        ]
    )

    # Numeric priorities when the ID 3 and ID 7 bytes are writable.
    code.extend(
        [
            f"beqz {full}, numeric_done",
            f"mv {pending}, x0",
            f"LI({write}, 0x30)",
            f"csrw CSR_MISELECT, {write}",
            f"LI({write}, -1)",
            f"csrw CSR_MIREG, {write}",
            f"csrr {actual}, CSR_MIREG",
            "csrw CSR_MIREG, x0",
            f"srli {write}, {actual}, 24",
            f"andi {write}, {write}, 0xff",
            f"beqz {write}, 1f",
            f"ori {pending}, {pending}, 1",
            "1:",
            "#if __riscv_xlen == 32",
            f"LI({write}, 0x31)",
            f"csrw CSR_MISELECT, {write}",
            f"LI({write}, -1)",
            f"csrw CSR_MIREG, {write}",
            f"csrr {actual}, CSR_MIREG",
            "csrw CSR_MIREG, x0",
            f"srli {write}, {actual}, 24",
            "#else",
            f"srli {write}, {actual}, 56",
            "#endif",
            f"andi {write}, {write}, 0xff",
            f"beqz {write}, 1f",
            f"ori {pending}, {pending}, 2",
            "1:",
            f"LI({write}, 3)",
            f"beq {pending}, {write}, 1f",
            "j numeric_done",
            "1:",
            "RVTEST_SET_MSW_INT_M",
            "RVTEST_SET_MTIME_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 3)",
            f"RVTEST_WAIT_MIP_PENDING_M({pending}, {actual}, 7)",
            f"LI({write}, {(1 << 3) | (1 << 7):#x})",
            f"csrw CSR_MIE, {write}",
            f"LI({write}, 0x30)",
            f"csrw CSR_MISELECT, {write}",
            "#if __riscv_xlen == 32",
            f"LI({write}, {7 << 24:#x})",
            "#else",
            f"LI({write}, {(3 << 56) | (7 << 24):#x})",
            "#endif",
            f"csrw CSR_MIREG, {write}",
            "#if __riscv_xlen == 32",
            f"LI({write}, 0x31)",
            f"csrw CSR_MISELECT, {write}",
            f"LI({write}, {3 << 24:#x})",
            f"csrw CSR_MIREG, {write}",
            "#endif",
            f"csrr {actual}, CSR_MTOPI",
            f"LI({write}, {(7 << 16) | 3:#x})",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_m_topi_numeric_str"),
            "2:",
            f"LI({write}, 0x30)",
            f"csrw CSR_MISELECT, {write}",
            "csrw CSR_MIREG, x0",
            "#if __riscv_xlen == 32",
            f"LI({write}, 0x31)",
            f"csrw CSR_MISELECT, {write}",
            "csrw CSR_MIREG, x0",
            "#endif",
            "RVTEST_CLR_MSW_INT_M",
            "RVTEST_CLR_MTIME_INT_M",
            "csrw CSR_MIE, x0",
            "numeric_done:",
        ]
    )

    # mtopi is read-only.
    code.extend(
        [
            "csrw CSR_MIE, x0",
            f"LA({write}, rvtest_trap_count)",
            f"LREG {write}, 0({write})",
            "csrw CSR_MTOPI, x0",
            f"LA({actual}, rvtest_trap_count)",
            f"LREG {actual}, 0({actual})",
            f"addi {write}, {write}, 1",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_m_topi_ro_str"),
            "2:",
        ]
    )

    code.extend(
        [
            f"csrw CSR_MIE, {saved_mie}",
            "csrw CSR_MISELECT, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            'ssaia_m_topi_numeric_str: .string "cg: Smaia_cg; cp: cp_m_topi; numeric priority mismatch"',
            'ssaia_m_topi_ro_str: .string "cg: Smaia_cg; cp: cp_m_topi; write did not trap"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_M_FORCED_ZERO = frozenset((10, 11, 12))


def _m_iprio(test_data: TestData) -> TestChunk:
    cp = "cp_m_iprio"
    chunk = test_data.begin_test_chunk(split_name="m_iprio")
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, value, mie_w = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(8)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
            "# Probe which mie bits are writable.",
            f"LI({write}, -1)",
            f"csrw CSR_MIE, {write}",
            f"csrr {mie_w}, CSR_MIE",
            "csrw CSR_MIE, x0",
        ]
    )

    for xlen, selectors, nbytes in (("32", range(0x30, 0x40), 4), ("64", range(0x30, 0x40, 2), 8)):
        code.append(f"#if __riscv_xlen == {xlen}")
        for sel in selectors:
            base = 4 * (sel - 0x30)
            code.extend(
                [
                    test_data.add_testcase(f"sel_{xlen}_{sel:02x}", cp, _CG),
                    f"LI({write}, {sel:#x})",
                    f"csrw CSR_MISELECT, {write}",
                    "csrw CSR_MIREG, x0",
                    f"LI({write}, -1)",
                    f"csrw CSR_MIREG, {write}",
                    f"csrr {actual}, CSR_MIREG",
                ]
            )
            for byte in range(nbytes):
                ident = base + byte
                code.extend(
                    [
                        f"srli {value}, {actual}, {8 * byte}",
                        f"andi {value}, {value}, 0xff",
                    ]
                )
                if ident in _M_FORCED_ZERO:
                    code.extend(
                        [
                            f"beqz {value}, 1f",
                            *_record_failure(failure, "ssaia_m_iprio_reserved_str"),
                            "1:",
                        ]
                    )
                elif xlen == "32" and ident >= 32:
                    # mie_w holds only the low half on RV32.
                    pass
                else:
                    code.extend(
                        [
                            f"srli {write}, {mie_w}, {ident}",
                            f"andi {write}, {write}, 1",
                            f"bnez {write}, 1f",
                            f"beqz {value}, 1f",
                            *_record_failure(failure, "ssaia_m_iprio_reserved_str"),
                            "1:",
                        ]
                    )
            code.append("csrw CSR_MIREG, x0")
        code.append("#endif")
    code.append("csrw CSR_MISELECT, x0")

    code.append("#if __riscv_xlen == 64")
    for sel in range(0x31, 0x40, 2):
        code.append(test_data.add_testcase(f"odd_sel_{sel:02x}", cp, _CG))
        code.extend(
            [
                f"LI({write}, {sel:#x})",
                f"csrw CSR_MISELECT, {write}",
                f"LA({value}, rvtest_trap_count)",
                f"LREG {value}, 0({value})",
                f"csrr {actual}, CSR_MIREG",
                f"LA({actual}, rvtest_trap_count)",
                f"LREG {actual}, 0({actual})",
                f"addi {value}, {value}, 1",
                f"beq {actual}, {value}, 1f",
                *_record_failure(failure, "ssaia_m_iprio_odd_str"),
                "1:",
            ]
        )
    code.append("#endif")

    code.extend(
        [
            "csrw CSR_MISELECT, x0",
            "csrw CSR_MIE, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_iprio_reserved_str: .string "cg: {_CG}; cp: {cp}; reserved priority byte nonzero"',
            f'ssaia_m_iprio_odd_str: .string "cg: {_CG}; cp: {cp}; odd iprio selector did not trap"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_M_HIGH_HALF_PAIRS = (
    ("CSR_MIEH", "CSR_MIE"),
    ("CSR_MIPH", "CSR_MIP"),
    ("CSR_MIDELEGH", "CSR_MIDELEG"),
    ("CSR_MVIENH", "CSR_MVIEN"),
    ("CSR_MVIPH", "CSR_MVIP"),
)


def _m_high_half(test_data: TestData) -> TestChunk:
    cp = "cp_m_high_half"
    chunk = test_data.begin_test_chunk(split_name="m_high_half")
    regs = test_data.int_regs.get_registers(4)
    failure, write, before, after = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(len(_M_HIGH_HALF_PAIRS))
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])

    code.append("#if __riscv_xlen == 64")
    for high, _low in _M_HIGH_HALF_PAIRS:
        code.append(test_data.add_testcase(f"absent_{high}", cp, _CG))
        code.extend(
            [
                f"LA({before}, rvtest_trap_count)",
                f"LREG {before}, 0({before})",
                f"csrr {after}, {high}",
                f"LA({after}, rvtest_trap_count)",
                f"LREG {after}, 0({after})",
                f"addi {before}, {before}, 1",
                f"beq {after}, {before}, 1f",
                *_record_failure(failure, "ssaia_m_high_half_absent_str"),
                "1:",
            ]
        )
    code.append("#else")
    for high, low in _M_HIGH_HALF_PAIRS:
        code.append(test_data.add_testcase(f"isolated_{high}", cp, _CG))
        code.extend(
            [
                f"csrr {before}, {low}",
                f"LI({write}, -1)",
                f"csrw {high}, {write}",
                f"csrr {after}, {low}",
                f"beq {after}, {before}, 1f",
                *_record_failure(failure, "ssaia_m_high_half_low_str"),
                "1:",
                f"csrw {high}, x0",
            ]
        )
    code.append("#endif")
    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_m_high_half_absent_str: .string "cg: {_CG}; cp: {cp}; high-half address did not trap"',
            f'ssaia_m_high_half_low_str: .string "cg: {_CG}; cp: {cp}; high-half write changed the low half"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_virtual_capabilities(test_data: TestData) -> TestChunk:
    cp = "cp_m_virtual_capabilities"
    chunk = test_data.begin_test_chunk(split_name="m_virtual_capabilities")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, mvien_set, mvien_clr, bit = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])

    # mvien bits 1 and 9 are writable or read-only zero; the other low bits are zero.
    code.append(test_data.add_testcase("mvien_low", cp, _CG))
    code.extend(
        [
            f"LI({write}, -1)",
            f"csrw CSR_MVIEN, {write}",
            f"csrr {actual}, CSR_MVIEN",
            f"LI({write}, 0x1dfd)",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_m_mvien_low_str"),
            "1:",
            "csrw CSR_MVIEN, x0",
            f"csrr {mvien_clr}, CSR_MVIEN",
            f"LI({write}, -1)",
            f"csrw CSR_MVIEN, {write}",
            f"csrr {mvien_set}, CSR_MVIEN",
            "csrw CSR_MVIEN, x0",
        ]
    )

    # Only bits 1, 5, and 9 of mvip may be nonzero below bit 13.
    code.append(test_data.add_testcase("mvip_low", cp, _CG))
    code.extend(
        [
            f"LI({write}, -1)",
            f"csrw CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"LI({write}, 0x1ddd)",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_m_mvip_low_str"),
            "1:",
            "csrw CSR_MVIP, x0",
        ]
    )

    # For IDs 13-63, an mvip bit is writable unless its mvien bit is fixed zero.
    code.append(test_data.add_testcase("mvip_local", cp, _CG))
    for index in range(13, 64):
        code.extend(
            [
                f"LI({bit}, {1 << index:#x})",
                f"and {actual}, {mvien_set}, {bit}",
                f"bnez {actual}, mvip_id{index}_not_fixed0",
                f"and {actual}, {mvien_clr}, {bit}",
                f"bnez {actual}, mvip_id{index}_not_fixed0",
                f"csrw CSR_MVIP, {bit}",
                f"csrr {actual}, CSR_MVIP",
                f"and {actual}, {actual}, {bit}",
                f"beqz {actual}, mvip_id{index}_done",
                *_record_failure(failure, "ssaia_m_mvip_local_str"),
                f"j mvip_id{index}_done",
                f"mvip_id{index}_not_fixed0:",
                f"csrw CSR_MVIP, {bit}",
                f"csrr {actual}, CSR_MVIP",
                f"and {actual}, {actual}, {bit}",
                f"beq {actual}, {bit}, mvip_id{index}_done",
                *_record_failure(failure, "ssaia_m_mvip_local_str"),
                f"mvip_id{index}_done:",
                "csrw CSR_MVIP, x0",
            ]
        )

    code.extend(
        [
            "csrw CSR_MVIEN, x0",
            "csrw CSR_MVIP, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_mvien_low_str: .string "cg: {_CG}; cp: {cp}; reserved mvien bit nonzero"',
            f'ssaia_m_mvip_low_str: .string "cg: {_CG}; cp: {cp}; reserved mvip bit nonzero"',
            f'ssaia_m_mvip_local_str: .string "cg: {_CG}; cp: {cp}; mvip bit writability mismatch"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_virtual_ssip_stip(test_data: TestData) -> TestChunk:
    cp = "cp_m_virtual_ssip_stip"
    chunk = test_data.begin_test_chunk(split_name="m_virtual_ssip_stip")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, saved_mvien = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
            f"csrr {saved_mvien}, CSR_MVIEN",
        ]
    )

    # mvien[1]=0: mvip[1] aliases mip.SSIP in both directions.
    code.append(test_data.add_testcase("ssip_alias", cp, _CG))
    code.extend(
        [
            f"LI({write}, 0x2)",
            f"csrc CSR_MVIEN, {write}",
            "csrw CSR_MIP, x0",
            f"LI({write}, 0x2)",
            f"csrs CSR_MIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_vssip_alias_str"),
            "1:",
            f"LI({write}, 0x2)",
            f"csrc CSR_MIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 2f",
            *_record_failure(failure, "ssaia_m_vssip_alias_str"),
            "2:",
        ]
    )

    # mvien[1]=1: mvip[1] is independent of mip.SSIP.
    code.append(test_data.add_testcase("ssip_independent", cp, _CG))
    code.extend(
        [
            f"LI({write}, 0x2)",
            f"csrs CSR_MVIEN, {write}",
            f"csrr {actual}, CSR_MVIEN",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, ssip_done",
            f"LI({write}, 0x2)",
            f"csrc CSR_MIP, {write}",
            "csrw CSR_MVIP, x0",
            f"LI({write}, 0x2)",
            f"csrs CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_vssip_ind_str"),
            "1:",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 2f",
            *_record_failure(failure, "ssaia_m_vssip_ind_str"),
            "2:",
            "ssip_done:",
        ]
    )

    # mvip[5] aliases mip.STIP when the timer pending bit is writable.
    code.append(test_data.add_testcase("stip_alias", cp, _CG))
    code.extend(
        [
            f"LI({write}, 0x20)",
            f"csrc CSR_MIP, {write}",
            f"csrs CSR_MIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            "csrw CSR_MVIP, x0",
            f"beqz {actual}, stip_readonly",
            f"LI({write}, 0x20)",
            f"csrs CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_vstip_str"),
            "1:",
            "j stip_done",
            "stip_readonly:",
            f"LI({write}, 0x20)",
            f"csrs CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, stip_done",
            *_record_failure(failure, "ssaia_m_vstip_str"),
            "stip_done:",
        ]
    )

    code.extend(
        [
            "csrw CSR_MIP, x0",
            "csrw CSR_MVIP, x0",
            f"csrw CSR_MVIEN, {saved_mvien}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_vssip_alias_str: .string "cg: {_CG}; cp: {cp}; mvip[1]/mip.SSIP alias mismatch"',
            f'ssaia_m_vssip_ind_str: .string "cg: {_CG}; cp: {cp}; mvip[1] is not independent"',
            f'ssaia_m_vstip_str: .string "cg: {_CG}; cp: {cp}; mvip[5]/mip.STIP alias mismatch"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_virtual_seip(test_data: TestData) -> TestChunk:
    cp = "cp_m_virtual_seip"
    chunk = test_data.begin_test_chunk(split_name="m_virtual_seip")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, saved_mvien = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
            f"csrr {saved_mvien}, CSR_MVIEN",
        ]
    )

    # mvien[9]=0: the software pending bit is visible in mip.SEIP.
    code.append(test_data.add_testcase("seip_alias", cp, _CG))
    code.extend(
        [
            f"LI({write}, 0x200)",
            f"csrc CSR_MVIEN, {write}",
            "csrw CSR_MVIP, x0",
            f"LI({write}, 0x200)",
            f"csrs CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_seip_alias_str"),
            "1:",
            f"LI({write}, 0x200)",
            f"csrc CSR_MIP, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 2f",
            *_record_failure(failure, "ssaia_m_seip_alias_str"),
            "2:",
        ]
    )

    # mvien[9]=1: mvip[9] is separate from the physical mip.SEIP input.
    code.append(test_data.add_testcase("seip_independent", cp, _CG))
    code.extend(
        [
            f"LI({write}, 0x200)",
            f"csrs CSR_MVIEN, {write}",
            f"csrr {actual}, CSR_MVIEN",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, seip_done",
            "csrw CSR_MIP, x0",
            "csrw CSR_MVIP, x0",
            f"LI({write}, 0x200)",
            f"csrs CSR_MVIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_m_seip_ind_str"),
            "1:",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_m_seip_ind_str"),
            "2:",
            # mvip.SEIP is preserved across a change of mvien.SEIP.
            f"LI({write}, 0x200)",
            f"csrc CSR_MVIEN, {write}",
            f"csrr {actual}, CSR_MVIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 3f",
            *_record_failure(failure, "ssaia_m_seip_ind_str"),
            "3:",
            "seip_done:",
        ]
    )

    code.extend(
        [
            "csrw CSR_MIP, x0",
            "csrw CSR_MVIP, x0",
            f"csrw CSR_MVIEN, {saved_mvien}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_seip_alias_str: .string "cg: {_CG}; cp: {cp}; mvip[9]/mip.SEIP alias mismatch"',
            f'ssaia_m_seip_ind_str: .string "cg: {_CG}; cp: {cp}; mvip[9] is not independent"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_external_pending(test_data: TestData) -> TestChunk:
    cp = "cp_m_external_pending"
    chunk = test_data.begin_test_chunk(split_name="m_external_pending")
    regs = test_data.int_regs.get_registers(3)
    failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])
    code.append("#ifdef RVMODEL_SET_MEXT_INT")
    code.append(test_data.add_testcase("asserted", cp, _CG))
    code.extend(
        [
            "RVTEST_SET_MEXT_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({write}, {actual}, 11)",
            f"csrr {actual}, CSR_MIP",
            f"LI({write}, {1 << 11:#x})",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_meip_assert_str"),
            "1:",
        ]
    )
    code.append(test_data.add_testcase("withdrawn", cp, _CG))
    code.extend(
        [
            "RVTEST_CLR_MEXT_INT_M",
            f"LI_FIXED_LEN({write}, RVMODEL_INTERRUPT_LATENCY)",
            "2:",
            f"csrr {actual}, CSR_MIP",
            f"srli {actual}, {actual}, 11",
            f"andi {actual}, {actual}, 1",
            f"beqz {actual}, 1f",
            f"addi {write}, {write}, -1",
            f"bnez {write}, 2b",
            "1:",
            f"csrr {actual}, CSR_MIP",
            f"LI({write}, {1 << 11:#x})",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_m_meip_clear_str"),
            "1:",
        ]
    )
    code.append("#endif")
    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_m_meip_assert_str: .string "cg: {_CG}; cp: {cp}; mip.MEIP did not assert"',
            f'ssaia_m_meip_clear_str: .string "cg: {_CG}; cp: {cp}; mip.MEIP did not clear"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_virtual_route(test_data: TestData) -> TestChunk:
    cp = "cp_m_virtual_route"
    chunk = test_data.begin_test_chunk(split_name="m_virtual_route")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, saved_mideleg, saved_mvien, saved_mvip = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
            f"csrr {saved_mvien}, CSR_MVIEN",
            f"csrr {saved_mvip}, CSR_MVIP",
        ]
    )

    for name, ident in (("ssi", 1), ("sei", 9)):
        bit = 1 << ident
        # (mideleg,mvien)=(0,0): sip and sie are read-only zero.
        code.append(test_data.add_testcase(f"{name}_route_00", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrc CSR_MIDELEG, {write}",
                f"csrc CSR_MVIEN, {write}",
                "csrw CSR_SIP, x0",
                "csrw CSR_SIE, x0",
                f"csrr {actual}, CSR_SIP",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 1f",
                *_record_failure(failure, "ssaia_m_route_00_str"),
                "1:",
                f"csrr {actual}, CSR_SIE",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 2f",
                *_record_failure(failure, "ssaia_m_route_00_str"),
                "2:",
            ]
        )

        # (mideleg,mvien)=(0,1): sip aliases mvip and sie is independent.
        code.append(test_data.add_testcase(f"{name}_route_01", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrc CSR_MIDELEG, {write}",
                f"csrs CSR_MVIEN, {write}",
                f"csrr {actual}, CSR_MVIEN",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, {name}_route_01_done",
                "csrw CSR_MVIP, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_MVIP, {write}",
                f"csrr {actual}, CSR_SIP",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 1f",
                *_record_failure(failure, "ssaia_m_route_01_str"),
                "1:",
                # sie is independent of mie in this route.
                "csrw CSR_SIE, x0",
                "csrw CSR_MIE, x0",
                f"LI({write}, {bit:#x})",
                f"csrw CSR_SIE, {write}",
                f"csrr {actual}, CSR_SIE",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, "ssaia_m_route_01_str"),
                "2:",
                f"csrw CSR_MIE, {write}",
                "csrw CSR_SIE, x0",
                f"csrr {actual}, CSR_SIE",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 3f",
                *_record_failure(failure, "ssaia_m_route_01_str"),
                "3:",
                f"{name}_route_01_done:",
            ]
        )

        # mideleg=1: sip aliases mip and sie aliases mie.
        code.append(test_data.add_testcase(f"{name}_route_1x", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrs CSR_MIDELEG, {write}",
                f"csrc CSR_MVIEN, {write}",
                f"csrr {actual}, CSR_MIDELEG",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, {name}_route_1x_done",
                "csrw CSR_MVIP, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_MIP, {write}",
                f"csrr {actual}, CSR_SIP",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 1f",
                *_record_failure(failure, "ssaia_m_route_1x_str"),
                "1:",
                "csrw CSR_MIE, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_MIE, {write}",
                f"csrr {actual}, CSR_SIE",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, "ssaia_m_route_1x_str"),
                "2:",
                f"{name}_route_1x_done:",
                f"csrc CSR_MIP, {write}",
            ]
        )

    code.extend(
        [
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            f"csrw CSR_MVIEN, {saved_mvien}",
            f"csrw CSR_MVIP, {saved_mvip}",
            "csrw CSR_MIE, x0",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_route_00_str: .string "cg: {_CG}; cp: {cp}; (0,0) route not read-only zero"',
            f'ssaia_m_route_01_str: .string "cg: {_CG}; cp: {cp}; (0,1) route mismatch"',
            f'ssaia_m_route_1x_str: .string "cg: {_CG}; cp: {cp}; mideleg route mismatch"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_local_pending(test_data: TestData) -> TestChunk:
    cp = "cp_m_local_pending"
    chunk = test_data.begin_test_chunk(split_name="m_local_pending")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, saved_mideleg = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
        ]
    )
    code.append("#ifdef SSCOFPMF_SUPPORTED")
    bit = 1 << 13
    code.append(test_data.add_testcase("lcofip_set_clear", cp, _CG))
    code.extend(
        [
            f"LI({write}, {bit:#x})",
            f"csrc CSR_MIP, {write}",
            f"csrs CSR_MIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_lcofip_set_str"),
            "1:",
            # The pending bit stays set until software clears it.
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_m_lcofip_set_str"),
            "2:",
            f"LI({write}, {bit:#x})",
            f"csrc CSR_MIP, {write}",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 3f",
            *_record_failure(failure, "ssaia_m_lcofip_clear_str"),
            "3:",
        ]
    )
    code.append(test_data.add_testcase("lcofip_mie", cp, _CG))
    code.extend(
        [
            f"LI({write}, {bit:#x})",
            f"csrw CSR_MIE, {write}",
            f"csrr {actual}, CSR_MIE",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_m_lcofip_mie_str"),
            "1:",
            "csrw CSR_MIE, x0",
        ]
    )
    code.append(test_data.add_testcase("lcofip_mideleg", cp, _CG))
    code.extend(
        [
            f"LI({write}, {bit:#x})",
            f"csrs CSR_MIDELEG, {write}",
            f"csrr {actual}, CSR_MIDELEG",
            f"and {actual}, {actual}, {write}",
            # Writable or read-only zero are both allowed; saving the state is enough.
            f"csrc CSR_MIDELEG, {write}",
        ]
    )
    code.append("#endif")
    code.extend(
        [
            "csrw CSR_MIE, x0",
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_m_lcofip_set_str: .string "cg: {_CG}; cp: {cp}; LCOFIP did not stay pending"',
            f'ssaia_m_lcofip_clear_str: .string "cg: {_CG}; cp: {cp}; LCOFIP did not clear"',
            f'ssaia_m_lcofip_mie_str: .string "cg: {_CG}; cp: {cp}; mie.LCOFIP not writable"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_aia_wfi(test_data: TestData) -> TestChunk:
    cp = "cp_m_aia_wfi"
    chunk = test_data.begin_test_chunk(split_name="m_aia_wfi")
    regs = test_data.int_regs.get_registers(3)
    failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])

    def wfi_case(name: str, set_int: str, clr_int: str, bit_index: int) -> list[str]:
        bit = 1 << bit_index
        return [
            test_data.add_testcase(name, cp, _CG),
            set_int,
            f"RVTEST_WAIT_MIP_PENDING_M({write}, {actual}, {bit_index})",
            f"LI({write}, {bit:#x})",
            f"csrw CSR_MIE, {write}",
            "csrc mstatus, 8",
            "wfi",
            # WFI must resume with the candidate still pending.
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, 1f",
            *_record_failure(failure, "ssaia_m_wfi_str"),
            "1:",
            clr_int,
            "csrw CSR_MIE, x0",
        ]

    code.append("#if defined(RVMODEL_MSIP_ADDRESS) || defined(RVMODEL_SET_MSW_INT)")
    code.extend(wfi_case("msw", "RVTEST_SET_MSW_INT_M", "RVTEST_CLR_MSW_INT_M", 3))
    code.append("#endif")
    code.append("#ifdef RVMODEL_SET_MEXT_INT")
    code.extend(wfi_case("mext", "RVTEST_SET_MEXT_INT_M", "RVTEST_CLR_MEXT_INT_M", 11))
    code.append("#endif")
    code.extend(_finish(failure))
    chunk.data_strings.append(f'ssaia_m_wfi_str: .string "cg: {_CG}; cp: {cp}; WFI lost the candidate"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_filter_s_file_access(test_data: TestData) -> TestChunk:
    cp = "cp_m_filter_s_file_access"
    chunk = test_data.begin_test_chunk(split_name="m_filter_s_file")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, before, after, saved_mvien = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(4)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_guest_select: .zero 2 * REGWIDTH"])
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc mstatus, 8",
        ]
    )
    code.append("#ifdef UDB_MSTATEEN_IMSIC_TYPE_RW")
    code.extend(
        [
            f"csrr {saved_mvien}, CSR_MVIEN",
            f"LI({write}, 0x200)",
            f"csrs CSR_MVIEN, {write}",
            f"csrr {before}, CSR_MVIEN",
            f"and {before}, {before}, {write}",
            f"beqz {before}, filter_done",
            "RVTEST_TSBI_GOTO_SMODE",
        ]
    )

    def trap_case(name: str, setup: list[str], insn: str, expect_trap: bool) -> list[str]:
        body = [
            test_data.add_testcase(name, cp, _CG),
            *setup,
            f"LA({before}, rvtest_trap_count)",
            f"LREG {before}, 0({before})",
            insn,
            f"LA({after}, rvtest_trap_count)",
            f"LREG {after}, 0({after})",
        ]
        if expect_trap:
            body.extend(
                [
                    f"addi {before}, {before}, 1",
                    f"bne {after}, {before}, 1f",
                    f"LA({after}, saved_xcause)",
                    f"LREG {after}, 0({after})",
                    f"LI({before}, CAUSE_ILLEGAL_INSTRUCTION)",
                ]
            )
        body.extend(
            [
                f"beq {after}, {before}, 2f",
                "1:",
                *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
                "2:",
            ]
        )
        return body

    def guest_control(name: str) -> list[str]:
        return [
            "#ifdef RVTEST_SGEI_INTR_IMPL",
            f"LA({before}, rvtest_aia_guest_select)",
            f"csrr {after}, CSR_HSTATUS",
            f"SREG {after}, 0({before})",
            f"csrr {after}, CSR_VSISELECT",
            f"SREG {after}, REGWIDTH({before})",
            f"LI({write}, HSTATUS_VGEIN)",
            f"csrc CSR_HSTATUS, {write}",
            f"LI({write}, 0x1000)",
            f"csrs CSR_HSTATUS, {write}",
            *trap_case(f"{name}_vstopei", [], f"csrr {actual}, CSR_VSTOPEI", False),
            *trap_case(
                f"{name}_vsireg",
                [f"LI({write}, 0x70)", f"csrw CSR_VSISELECT, {write}"],
                f"csrr {actual}, CSR_VSIREG",
                False,
            ),
            f"LA({before}, rvtest_aia_guest_select)",
            f"LREG {after}, REGWIDTH({before})",
            f"csrw CSR_VSISELECT, {after}",
            f"LREG {after}, 0({before})",
            f"csrw CSR_HSTATUS, {after}",
            "#endif",
        ]

    # With mvien.SEIP=1, the S file external window is filtered.
    code.extend(trap_case("filtered_stopei", [], f"csrr {actual}, CSR_STOPEI", True))
    code.extend(
        trap_case(
            "filtered_sireg_ext",
            [f"LI({write}, 0x70)", f"csrw CSR_SISELECT, {write}"],
            f"csrr {actual}, CSR_SIREG",
            True,
        )
    )
    code.extend(
        trap_case(
            "filtered_priority_control",
            [f"LI({write}, 0x30)", f"csrw CSR_SISELECT, {write}"],
            f"csrr {actual}, CSR_SIREG",
            False,
        )
    )
    code.extend(guest_control("filtered_guest_control"))
    code.extend(["csrw CSR_SISELECT, x0", "RVTEST_TSBI_GOTO_MMODE"])

    # With mvien.SEIP=0 the same accesses are legal.
    code.extend(
        [
            f"LI({write}, 0x200)",
            f"csrc CSR_MVIEN, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
        ]
    )
    code.extend(trap_case("open_stopei", [], f"csrr {actual}, CSR_STOPEI", False))
    code.extend(
        trap_case(
            "open_sireg_ext",
            [f"LI({write}, 0x70)", f"csrw CSR_SISELECT, {write}"],
            f"csrr {actual}, CSR_SIREG",
            False,
        )
    )
    code.extend(guest_control("open_guest_control"))
    code.extend(["csrw CSR_SISELECT, x0", "RVTEST_TSBI_GOTO_MMODE"])
    code.extend(
        [
            "filter_done:",
            f"csrw CSR_MVIEN, {saved_mvien}",
        ]
    )
    code.append("#endif")
    code.extend(_finish(failure))
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_indirect_select(test_data: TestData) -> TestChunk:
    cp = "cp_m_indirect_select"
    chunk = test_data.begin_test_chunk(split_name="m_indirect_select")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, value = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(22)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])

    def select_range(name: str, top: int) -> None:
        code.append(test_data.add_testcase(name, cp, _CG))
        for sel in range(top):
            code.extend(
                [
                    f"LI({write}, {sel:#x})",
                    f"csrw CSR_MISELECT, {write}",
                    f"csrr {actual}, CSR_MISELECT",
                    f"beq {actual}, {write}, 1f",
                    *_record_failure(failure, "ssaia_m_select_range_str"),
                    "1:",
                ]
            )

    def expect_trap(name: str, csr: str, sel: int | None) -> None:
        code.append(test_data.add_testcase(name, cp, _CG))
        if sel is not None:
            code.extend([f"LI({write}, {sel:#x})", f"csrw CSR_MISELECT, {write}"])
        code.extend(
            [
                f"LA({value}, rvtest_trap_count)",
                f"LREG {value}, 0({value})",
                f"csrr {actual}, {csr}",
                f"LA({actual}, rvtest_trap_count)",
                f"LREG {actual}, 0({actual})",
                f"addi {value}, {value}, 1",
                f"beq {actual}, {value}, 1f",
                *_record_failure(failure, "ssaia_m_select_trap_str"),
                "1:",
            ]
        )

    code.append("#ifdef UDB_MSTATEEN_IMSIC_TYPE_RW")
    # With an IMSIC, miselect holds all 8 bits.
    select_range("miselect_range_imsic", 0x100)
    code.append(test_data.add_testcase("mtopei_present", cp, _CG))
    code.append(f"csrr {actual}, CSR_MTOPEI")
    code.append("#else")
    select_range("miselect_range_noimsic", 0x40)
    expect_trap("mtopei_absent", "CSR_MTOPEI", None)
    expect_trap("external_window_absent", "CSR_MIREG", 0x70)
    code.append("#endif")

    code.append("#ifdef SMCSRIND_SUPPORTED")
    for sel in (0x30, 0x3F, 0x70, 0xFF):
        for alias in range(2, 7):
            expect_trap(f"alias{alias}_{sel:02x}", f"CSR_MIREG{alias}", sel)
    code.append("#endif")

    code.extend(["csrw CSR_MISELECT, x0", *_finish(failure)])
    chunk.data_strings.extend(
        [
            f'ssaia_m_select_range_str: .string "cg: {_CG}; cp: {cp}; miselect did not hold the value"',
            f'ssaia_m_select_trap_str: .string "cg: {_CG}; cp: {cp}; expected trap did not occur"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_aia_stateen(test_data: TestData) -> TestChunk:
    cp = "cp_m_aia_stateen"
    chunk = test_data.begin_test_chunk(split_name="m_aia_stateen")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, before, after, saved_hgeie = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(4)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8"])
    code.append("#ifdef SMSTATEEN_SUPPORTED")
    code.extend(
        [
            "#if __riscv_xlen == 64",
            f"csrr {actual}, CSR_MSTATEEN0",
            "#else",
            f"csrr {actual}, CSR_MSTATEEN0H",
            "#endif",
            f"mv {before}, {actual}",
        ]
    )

    def gate(mask64: int, mask32: int, enable: bool) -> list[str]:
        op = "csrs" if enable else "csrc"
        return [
            "#if __riscv_xlen == 64",
            f"LI({write}, {mask64:#x})",
            f"{op} CSR_MSTATEEN0, {write}",
            "#else",
            f"LI({write}, {mask32:#x})",
            f"{op} CSR_MSTATEEN0H, {write}",
            "#endif",
        ]

    def trap_case(name: str, insn: str, expect_trap: bool) -> list[str]:
        body = [
            test_data.add_testcase(name, cp, _CG),
            f"LA({write}, rvtest_trap_count)",
            f"LREG {write}, 0({write})",
            insn,
            f"LA({after}, rvtest_trap_count)",
            f"LREG {after}, 0({after})",
        ]
        if expect_trap:
            body.extend(
                [
                    f"addi {write}, {write}, 1",
                    f"bne {after}, {write}, 1f",
                    f"LA({after}, saved_xcause)",
                    f"LREG {after}, 0({after})",
                    f"LI({write}, CAUSE_ILLEGAL_INSTRUCTION)",
                    f"beq {after}, {write}, 2f",
                    "1:",
                ]
            )
        else:
            body.append(f"beq {after}, {write}, 2f")
        body.extend([*_record_failure(failure, f"{test_data.current_testcase_label}_str"), "2:"])
        return body

    cases = [
        ("csrind", 0x1000000000000000, 1 << 28, "CSR_SISELECT"),
        ("aia", 0x0800000000000000, 1 << 27, "CSR_STOPI"),
    ]
    for name, mask64, mask32, csr in cases:
        # The gates start open; check the open path, then close the gate.
        code.extend(gate(mask64, mask32, True))
        code.append("RVTEST_TSBI_GOTO_SMODE")
        code.extend([f"LI({write}, 0x30)", f"csrw CSR_SISELECT, {write}"])
        code.extend(trap_case(f"{name}_open", f"csrr {actual}, {csr}", False))
        if name == "csrind":
            code.extend(trap_case("csrind_indirect_open", f"csrr {actual}, CSR_SIREG", False))
        code.append("RVTEST_TSBI_GOTO_MMODE")
        code.extend(gate(mask64, mask32, False))
        code.append("RVTEST_TSBI_GOTO_SMODE")
        code.extend(trap_case(f"{name}_closed", f"csrr {actual}, {csr}", True))
        if name == "csrind":
            code.extend(trap_case("csrind_indirect_closed", f"csrr {actual}, CSR_SIREG", True))
        code.append("RVTEST_TSBI_GOTO_MMODE")
        code.extend(gate(mask64, mask32, True))

    code.append("#ifdef UDB_MSTATEEN_IMSIC_TYPE_RW")
    code.extend(gate(0x0400000000000000, 1 << 26, True))
    code.append("RVTEST_TSBI_GOTO_SMODE")
    code.extend([f"LI({write}, 0x70)", f"csrw CSR_SISELECT, {write}"])
    code.extend(trap_case("imsic_open", f"csrr {actual}, CSR_STOPEI", False))
    code.append("RVTEST_TSBI_GOTO_MMODE")
    code.extend(["#ifdef RVTEST_SGEI_INTR_IMPL", "RVTEST_SET_GUEST_EXT_INT_M(1)", "#endif"])
    code.extend(gate(0x0400000000000000, 1 << 26, False))
    code.append("RVTEST_TSBI_GOTO_SMODE")
    code.extend(trap_case("imsic_closed", f"csrr {actual}, CSR_STOPEI", True))
    code.extend(
        [
            "#ifdef RVTEST_SGEI_INTR_IMPL",
            test_data.add_testcase("imsic_closed_guest_inputs", cp, _CG),
            "csrc CSR_SSTATUS, 2",
            f"csrr {saved_hgeie}, CSR_HGEIE",
            "csrsi CSR_HGEIE, 2",
            f"csrr {actual}, CSR_HGEIE",
            f"andi {actual}, {actual}, 2",
            f"csrw CSR_HGEIE, {saved_hgeie}",
            f"beqz {actual}, 1f",
            f"csrr {after}, CSR_HSTATUS",
            f"LI({write}, HSTATUS_VGEIN)",
            f"csrc CSR_HSTATUS, {write}",
            f"LI({write}, 0x1000)",
            f"csrs CSR_HSTATUS, {write}",
            f"csrr {actual}, CSR_HSTATUS",
            f"csrw CSR_HSTATUS, {after}",
            f"srli {actual}, {actual}, 12",
            f"andi {actual}, {actual}, 63",
            f"addi {actual}, {actual}, -1",
            f"bnez {actual}, 1f",
            f"LI_FIXED_LEN({write}, RVMODEL_INTERRUPT_LATENCY)",
            "3:",
            f"csrr {actual}, CSR_HGEIP",
            f"andi {actual}, {actual}, 2",
            f"bnez {actual}, 2f",
            f"addi {write}, {write}, -1",
            f"bnez {write}, 3b",
            "1:",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
            "#endif",
        ]
    )
    code.append("csrw CSR_SISELECT, x0")
    code.append("RVTEST_TSBI_GOTO_MMODE")
    code.extend(gate(0x0400000000000000, 1 << 26, True))
    code.extend(["#ifdef RVTEST_SGEI_INTR_IMPL", "RVTEST_CLR_GUEST_EXT_INT_M(1)", "#endif"])
    code.append("#endif")

    code.extend(
        [
            "#if __riscv_xlen == 64",
            f"csrw CSR_MSTATEEN0, {before}",
            "#else",
            f"csrw CSR_MSTATEEN0H, {before}",
            "#endif",
        ]
    )
    code.append("#endif")
    code.extend(_finish(failure))
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_aia_stateen_indirect(test_data: TestData, field: str, selector: int) -> TestChunk:
    cp = "cp_m_aia_stateen"
    chunk = test_data.begin_test_chunk(split_name=f"m_aia_stateen_{field.lower()}")
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, saved, before = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    chunk.code.extend(
        [
            "#if defined(SMSTATEEN_SUPPORTED) && defined(UDB_MSTATEEN_IMSIC_TYPE_RW)"
            if field == "IMSIC"
            else "#ifdef SMSTATEEN_SUPPORTED",
            test_data.add_testcase(f"{field.lower()}_indirect_closed", cp, _CG),
            f"mv {failure}, x0",
            "csrc CSR_MSTATUS, 8",
            "#if __riscv_xlen == 64",
            "#define STATEEN_AIA_CSR CSR_MSTATEEN0",
            f"#define STATEEN_AIA_MASK MSTATEEN0_{field}",
            "#else",
            "#define STATEEN_AIA_CSR CSR_MSTATEEN0H",
            f"#define STATEEN_AIA_MASK MSTATEEN0H_{field}",
            "#endif",
            f"LI({write}, STATEEN_AIA_MASK)",
            f"csrrc {saved}, STATEEN_AIA_CSR, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
            f"LI({write}, {selector:#x})",
            f"csrw CSR_SISELECT, {write}",
            f"LA({before}, rvtest_trap_count)",
            f"LREG {actual}, 0({before})",
            f"csrr {write}, CSR_SIREG",
            f"LREG {before}, 0({before})",
            f"addi {actual}, {actual}, 1",
            f"bne {actual}, {before}, 1f",
            f"LA({before}, saved_xcause)",
            f"LREG {actual}, 0({before})",
            f"LI({write}, CAUSE_ILLEGAL_INSTRUCTION)",
            f"beq {actual}, {write}, 2f",
            "1:",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
            "csrw CSR_SISELECT, x0",
            "RVTEST_TSBI_GOTO_MMODE",
            f"csrw STATEEN_AIA_CSR, {saved}",
            *_finish(failure),
            "#undef STATEEN_AIA_CSR",
            "#undef STATEEN_AIA_MASK",
            "#endif",
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_topi_trap(test_data: TestData) -> TestChunk:
    cp = "cp_m_topi_trap"
    chunk = test_data.begin_test_chunk(split_name="m_topi_trap")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, expected = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc mstatus, 8", "csrw CSR_MIE, x0"])

    # M-mode with MIE=1: mcause must match the sampled mtopi IID.
    code.append(test_data.add_testcase("m_mie1", cp, _CG))
    code.extend(
        [
            "RVTEST_SET_MSW_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({write}, {actual}, 3)",
            f"LI({write}, {1 << 3:#x})",
            f"csrw CSR_MIE, {write}",
            "csrc mstatus, 8",
            f"csrr {expected}, CSR_MTOPI",
            f"srli {expected}, {expected}, 16",
            f"LI({write}, 0xfff)",
            f"and {expected}, {expected}, {write}",
            "csrs mstatus, 8",
            "nop",
            "csrc mstatus, 8",
            f"csrr {actual}, CSR_MCAUSE",
            # Interrupt bit must be set.
            f"bltz {actual}, 1f",
            *_record_failure(failure, "ssaia_m_topi_trap_int_str"),
            "1:",
            f"LI({write}, 0xfff)",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {expected}, 2f",
            *_record_failure(failure, "ssaia_m_topi_trap_iid_str"),
            "2:",
            "csrw CSR_MIE, x0",
        ]
    )

    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_m_topi_trap_int_str: .string "cg: {_CG}; cp: {cp}; mcause is not an interrupt"',
            f'ssaia_m_topi_trap_iid_str: .string "cg: {_CG}; cp: {cp}; mcause does not match mtopi"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


@add_priv_test_generator(
    "Smaia",
    required_extensions=["Sm", "S", "Smaia"],
    march_extensions=["Sm", "S", "Zicsr"],
    extra_defines=["#define BOOT_TO_MMODE"],
    needs_signature=False,
)
def make_smaia(test_data: TestData) -> list[TestChunk]:
    """Check architectural results directly until Sail implements these CSRs."""
    return [
        _m_topi(test_data),
        _m_iprio(test_data),
        _m_high_half(test_data),
        _m_virtual_capabilities(test_data),
        _m_virtual_ssip_stip(test_data),
        _m_virtual_seip(test_data),
        _m_external_pending(test_data),
        _m_virtual_route(test_data),
        _m_local_pending(test_data),
        _m_aia_wfi(test_data),
        _m_filter_s_file_access(test_data),
        _m_indirect_select(test_data),
        _m_aia_stateen(test_data),
        _m_aia_stateen_indirect(test_data, "AIA", 0x30),
        _m_aia_stateen_indirect(test_data, "IMSIC", 0x70),
        _m_topi_trap(test_data),
        _m_aia_wfi_lower(test_data),
    ]


def _m_aia_wfi_lower(test_data: TestData) -> TestChunk:
    cp = "cp_m_aia_wfi"
    chunk = test_data.begin_test_chunk(split_name="m_wfi_lower")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, saved_mideleg, saved_mvien, saved_mvip = (f"x{reg}" for reg in regs)
    chunk.code.extend(
        [
            "#ifdef SSAIA_SUPPORTED",
            f"mv {failure}, x0",
            "csrc CSR_MSTATUS, 8",
            "csrc CSR_MSTATUS, 2",
            "csrw CSR_MIE, x0",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
            f"csrr {saved_mvien}, CSR_MVIEN",
            f"csrr {saved_mvip}, CSR_MVIP",
            f"LI({write}, 0x200)",
            f"csrc CSR_MIDELEG, {write}",
            f"csrs CSR_MVIEN, {write}",
            f"csrr {actual}, CSR_MVIEN",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 2f",
            f"csrr {actual}, CSR_MIDELEG",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, 2f",
            test_data.add_testcase("m_with_injected_sei", cp, _CG),
            f"csrs CSR_MVIP, {write}",
            f"csrw CSR_SIE, {write}",
            f"csrr {actual}, CSR_STOPI",
            f"srli {actual}, {actual}, 16",
            f"LI({write}, 9)",
            f"bne {actual}, {write}, 1f",
            "wfi",
            f"csrr {actual}, CSR_STOPI",
            f"srli {actual}, {actual}, 16",
            f"beq {actual}, {write}, 2f",
            "1:",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
            "csrw CSR_SIE, x0",
            f"csrw CSR_MVIP, {saved_mvip}",
            f"csrw CSR_MVIEN, {saved_mvien}",
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            "#ifdef H_SUPPORTED",
            test_data.add_testcase("m_with_hvictl_candidate", cp, _CG),
            "csrw CSR_VSIE, x0",
            f"LI({write}, 0x40030107)",
            f"csrw CSR_HVICTL, {write}",
            f"csrr {actual}, CSR_VSTOPI",
            f"LI({write}, 0x30007)",
            f"bne {actual}, {write}, 1f",
            "wfi",
            f"csrr {actual}, CSR_VSTOPI",
            f"beq {actual}, {write}, 2f",
            "1:",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
            "csrw CSR_HVICTL, x0",
            "#endif",
            *_finish(failure),
            "#endif",
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _m_topi_trap_from_s(test_data: TestData, competing: bool) -> TestChunk:
    cp = "cp_m_topi_trap"
    split = "m_trap_competing" if competing else "m_trap_from_s"
    chunk = test_data.begin_test_chunk(split_name=split)
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, topi, saved_mideleg = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2 if competing else 1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_trap_topi: .zero REGWIDTH"])
    chunk.code.extend(
        [
            test_data.add_testcase(split, cp, _CG),
            f"mv {failure}, x0",
            "csrc CSR_MSTATUS, 8",
            "csrc CSR_MSTATUS, 2",
            "csrw CSR_MIE, x0",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
        ]
    )
    if competing:
        chunk.code.extend(
            [
                "csrs CSR_MIDELEG, 2",
                "csrs CSR_MIP, 2",
                f"csrr {actual}, CSR_MIDELEG",
                f"csrr {write}, CSR_MIP",
                f"and {actual}, {actual}, {write}",
                f"andi {actual}, {actual}, 2",
                f"beqz {actual}, .Lm_topi_done",
                "csrs CSR_MSTATUS, 2",
                "csrs CSR_MIE, 2",
            ]
        )
    prior_status = "MPP_SMODE | MSTATUS_SIE" if competing else "MPP_SMODE"
    chunk.code.extend(
        [
            "RVTEST_SET_MSW_INT_M",
            f"RVTEST_WAIT_MIP_PENDING_M({write}, {actual}, 3)",
            "csrs CSR_MIE, 8",
            f"csrr {topi}, CSR_MTOPI",
            "RVTEST_TSBI_GOTO_SMODE",
            "RVTEST_TSBI_GOTO_MMODE",
            *check_topi_trap(
                topi,
                write,
                actual,
                "MMODE_SIG",
                "(MSTATUS_MPP | MSTATUS_MPIE | MSTATUS_SIE) << 13",
                f"({prior_status}) << 13",
                ".Lm_topi_mismatch",
            ),
            "j .Lm_topi_done",
            ".Lm_topi_mismatch:",
            f"LA({failure}, ssaia_m_topi_from_s_str)",
            ".Lm_topi_done:",
            "csrw CSR_MIE, x0",
            "csrc CSR_MSTATUS, 2",
            "csrc CSR_MIP, 2",
            "RVTEST_CLR_MSW_INT_M",
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(f'ssaia_m_topi_from_s_str: .string "cg: {_CG}; cp: {cp}; incorrect M trap from S-mode"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


@add_priv_test_generator(
    "Smaia",
    required_extensions=["Sm", "S", "Smaia"],
    march_extensions=["Sm", "S", "Zicsr"],
    extra_defines=["#define BOOT_TO_MMODE", "#define RVTEST_CAPTURE_AIA_TOPI M"],
    needs_signature=False,
)
def make_smaia_trap_from_s(test_data: TestData) -> list[TestChunk]:
    return [_m_topi_trap_from_s(test_data, False), _m_topi_trap_from_s(test_data, True)]
