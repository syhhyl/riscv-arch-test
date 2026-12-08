# SPDX-License-Identifier: Apache-2.0

"""Generate self-checking Ssaia tests for hvictl and vstopi."""

from testgen.asm.aia import check_topi_trap, detect_topi_encoding, expect_default_topi
from testgen.asm.tsbi import tsbi_call
from testgen.data.state import TestData
from testgen.data.test_chunk import TestChunk, trap_sigupd_count
from testgen.priv.registry import add_priv_test_generator

_CG = "Ssaia_cg"
_FIELDS = (
    ("vti", 0x40550055),
    ("dpr", 0x0A9602AA),
    ("ipriom", 0x05A901FF),
)
_CANDIDATES = (
    ("iid0_ipriom0", 0x40000007, 0x00000001),
    ("iid0_ipriom1", 0x40000107, 0x00000007),
    ("iid5_ipriom0", 0x40050007, 0x00050001),
    ("iid5_ipriom1", 0x40050107, 0x00050007),
    ("vti_clear", 0x00050107, 0x00000000),
    ("iid9", 0x40090107, 0x00000000),
    ("iid3_prio0_dpr0", 0x40030100, 0x00030000),
    ("iid3_prio0_dpr1", 0x40030300, 0x000300FF),
)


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
    """Set every supervisor iprio byte to all ones and OR the readback.

    A nonzero result means at least one byte is writable, so stopi must use
    the full priority encoding.
    """
    lines = ["# Probe whether any byte of the supervisor iprio array is writable."]
    for xlen, selectors in (("32", range(0x30, 0x40)), ("64", range(0x30, 0x40, 2))):
        lines.append(f"#if __riscv_xlen == {xlen}")
        for sel in selectors:
            lines.extend(
                [
                    f"LI({write}, {sel:#x})",
                    f"csrw CSR_SISELECT, {write}",
                    f"LI({write}, -1)",
                    f"csrw CSR_SIREG, {write}",
                    f"csrr {actual}, CSR_SIREG",
                    f"or {iprio_ok}, {iprio_ok}, {actual}",
                    "csrw CSR_SIREG, x0",
                ]
            )
        lines.append("#endif")
    lines.append("csrw CSR_SISELECT, x0")
    return lines


def _check_aia_access(chunk: TestChunk, scratch: str) -> None:
    message = "ssaia_aia_access_str"
    chunk.data_strings.append(f'{message}: .string "mstateen0.AIA is clear after HS boot\\n"')
    chunk.code.extend(
        [
            "#ifdef SMSTATEEN_SUPPORTED",
            "#if __riscv_xlen == 32",
            tsbi_call(f"csrr {scratch}, mstateen0h"),
            f"srli {scratch}, {scratch}, 27",
            "#else",
            tsbi_call(f"csrr {scratch}, mstateen0"),
            f"srli {scratch}, {scratch}, 59",
            "#endif",
            f"andi {scratch}, {scratch}, 1",
            f"bnez {scratch}, 9f",
            f"LA(a0, {message})",
            "call rvmodel_io_write_str",
            "j rvtest_fail_summary",
            "9:",
            "#endif",
        ]
    )


def _hvictl_fields(test_data: TestData) -> TestChunk:
    cp = "cp_hvictl_fields"
    chunk = test_data.begin_test_chunk(split_name="hvictl")
    regs = test_data.int_regs.get_registers(6)
    saved, failure, write, actual, iid_mask, scratch = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, scratch)
    code.extend([f"csrr {saved}, CSR_HVICTL", f"mv {failure}, x0"])
    code.extend(
        [
            test_data.add_testcase("zero", cp, _CG),
            "csrw CSR_HVICTL, x0",
            f"csrr {actual}, CSR_HVICTL",
            f"beqz {actual}, 1f",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "1:",
            test_data.add_testcase("iid_mask", cp, _CG),
            f"LI({write}, 0x0fff0000)",
            f"csrw CSR_HVICTL, {write}",
            f"csrr {actual}, CSR_HVICTL",
            f"srli {iid_mask}, {actual}, 16",
            f"LI({scratch}, 0x3f)",
            f"bltu {iid_mask}, {scratch}, .Lbad_iid_mask",
            f"LI({scratch}, 0xfff)",
            f"bgtu {iid_mask}, {scratch}, .Lbad_iid_mask",
            f"addi {scratch}, {iid_mask}, 1",
            f"and {scratch}, {scratch}, {iid_mask}",
            f"bnez {scratch}, .Lbad_iid_mask",
            f"slli {iid_mask}, {iid_mask}, 16",
            f"bne {actual}, {iid_mask}, .Lbad_iid_mask",
            f"LI({scratch}, 0x400003ff)",
            f"or {iid_mask}, {iid_mask}, {scratch}",
        ]
    )
    mask_message = f"{test_data.current_testcase_label}_str"
    for name, value in _FIELDS:
        code.extend(
            [
                test_data.add_testcase(name, cp, _CG),
                f"LI({write}, {value:#010x})",
                f"and {scratch}, {write}, {iid_mask}",
                f"csrw CSR_HVICTL, {write}",
                f"csrr {actual}, CSR_HVICTL",
                f"beq {actual}, {scratch}, 1f",
                *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
                "1:",
            ]
        )
    code.append(test_data.add_testcase("iid_value_patterns", cp, _CG))
    iid_message = f"{test_data.current_testcase_label}_str"
    for iid in range(1, 0x1000):
        code.extend(
            [
                f"LI({write}, {iid << 16:#x})",
                f"and {scratch}, {write}, {iid_mask}",
                f"csrw CSR_HVICTL, {write}",
                f"csrr {actual}, CSR_HVICTL",
                f"beq {actual}, {scratch}, 1f",
                "j .Lbad_iid_value",
                "1:",
            ]
        )
    code.extend(
        [
            "j .Lrestore_hvictl",
            ".Lbad_iid_value:",
            *_record_failure(failure, iid_message),
            "j .Lrestore_hvictl",
            ".Lbad_iid_mask:",
            *_record_failure(failure, mask_message),
            ".Lrestore_hvictl:",
            f"csrw CSR_HVICTL, {saved}",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_PENDING_ISOLATION = (
    ("all_clear", 0x00000000),
    ("vti_iid0_iprio7", 0x40000107),
    ("vti_iid3_ipriom", 0x40030100),
    ("vti_iid9_dpr", 0x40090200),
    ("vti_clear_iid3_dpr", 0x00030200),
    ("vti_clear_dpr_ipriom", 0x00000300),
)


def _hvictl_pending_isolation(test_data: TestData) -> TestChunk:
    cp = "cp_hvictl_pending_isolation"
    chunk = test_data.begin_test_chunk(split_name="hvictl_pending")
    regs = test_data.int_regs.get_registers(6)
    saved_hvictl, saved_hvip, saved_hideleg, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"csrr {saved_hvip}, CSR_HVIP",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"mv {failure}, x0",
            "# Set pending bits in mip, sip, hip, and vsip with all enables clear.",
            f"LI({write}, 0x444)",
            f"csrs CSR_HIDELEG, {write}",
            f"csrs CSR_HVIP, {write}",
            f"LI({write}, 0x2)",
            f"csrs CSR_SIP, {write}",
            tsbi_call(f"csrs mip, {write}"),
        ]
    )
    setup_str = "ssaia_pending_setup_str"
    chunk.data_strings.append(f'{setup_str}: .string "cg: {_CG}; cp: {cp}; pending setup failed"')
    code.extend(
        [
            tsbi_call(f"csrr {actual}, mip"),
            f"LI({write}, 0x446)",
            f"and {actual}, {actual}, {write}",
            f"bne {actual}, {write}, 8f",
            f"csrr {actual}, CSR_SIP",
            f"LI({write}, 0x2)",
            f"and {actual}, {actual}, {write}",
            f"bne {actual}, {write}, 8f",
            f"csrr {actual}, CSR_HIP",
            f"LI({write}, 0x444)",
            f"and {actual}, {actual}, {write}",
            f"bne {actual}, {write}, 8f",
            f"csrr {actual}, CSR_VSIP",
            f"LI({write}, 0x222)",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 9f",
            "8:",
            *_record_failure(failure, setup_str),
            "9:",
        ]
    )
    for name, value in _PENDING_ISOLATION:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                f"LI({write}, {value:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"csrr {actual}, CSR_HVICTL",
                tsbi_call(f"csrr {actual}, mip"),
                f"LI({write}, 0x446)",
                f"and {actual}, {actual}, {write}",
                f"bne {actual}, {write}, 1f",
                f"csrr {actual}, CSR_SIP",
                f"LI({write}, 0x2)",
                f"and {actual}, {actual}, {write}",
                f"bne {actual}, {write}, 1f",
                f"csrr {actual}, CSR_HIP",
                f"LI({write}, 0x444)",
                f"and {actual}, {actual}, {write}",
                f"bne {actual}, {write}, 1f",
                f"csrr {actual}, CSR_VSIP",
                f"LI({write}, 0x222)",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 2f",
                "1:",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.extend(
        [
            f"LI({write}, 0x2)",
            f"csrc CSR_SIP, {write}",
            tsbi_call(f"csrc mip, {write}"),
            f"csrw CSR_HVIP, {saved_hvip}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            f"csrw CSR_HVICTL, {saved_hvictl}",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vstopi_injection(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_hvictl_injection"
    chunk = test_data.begin_test_chunk(split_name="vstopi")
    regs = test_data.int_regs.get_registers(6)
    saved, vsie, vsieh, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved}, CSR_HVICTL",
            f"csrrw {vsie}, CSR_VSIE, x0",
            "#if __riscv_xlen == 32",
            f"csrrw {vsieh}, CSR_VSIEH, x0",
            "#endif",
            f"mv {failure}, x0",
        ]
    )
    for name, value, expected in _CANDIDATES:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        chunk.data_strings.append(
            f'{label}_setup_str: .string "cg: {_CG}; cp: {cp}; bin: {name}; setup readback failed"'
        )
        code.extend(
            [
                f"LI({write}, {value:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"csrr {actual}, CSR_HVICTL",
                f"bne {actual}, {write}, 1f",
                f"csrr {actual}, CSR_VSIE",
                f"bnez {actual}, 1f",
                "#if __riscv_xlen == 32",
                f"csrr {actual}, CSR_VSIEH",
                f"bnez {actual}, 1f",
                "#endif",
                f"csrr {actual}, CSR_VSTOPI",
                f"LI({write}, {expected:#010x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "j 2f",
                "1:",
                *_record_failure(failure, f"{label}_setup_str"),
                "2:",
            ]
        )
    code.append(test_data.add_testcase("max_iid", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            f"LI({write}, 0x4fff0107)",
            f"csrw CSR_HVICTL, {write}",
            f"csrr {actual}, CSR_HVICTL",
            f"LI({write}, 0x0fff0000)",
            f"and {actual}, {actual}, {write}",
            f"ori {actual}, {actual}, 0x7",
            f"csrr {write}, CSR_VSTOPI",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, f"{label}_str"),
            "2:",
        ]
    )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved}",
            f"csrw CSR_VSIE, {vsie}",
            "#if __riscv_xlen == 32",
            f"csrw CSR_VSIEH, {vsieh}",
            "#endif",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_VSTOPI_REGULAR = (
    ("vssi_ipriom0", 0x00000000, 0x004, 0x002, 0x00010001),
    ("vssi_ipriom1", 0x00000100, 0x004, 0x002, 0x000100FF),
    ("vsti_ipriom1", 0x00000100, 0x040, 0x020, 0x000500FF),
    ("vssi_vsti_ipriom1", 0x00000100, 0x044, 0x022, 0x000100FF),
    ("vssi_vsei_ipriom1", 0x00000100, 0x404, 0x202, 0x000900FF),
    ("vssi_disabled_ipriom1", 0x00000100, 0x004, 0x000, 0x00000000),
    ("vti_iid9_regular_suppressed", 0x40090100, 0x004, 0x002, 0x00000000),
)


def _vstopi_regular(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_regular"
    chunk = test_data.begin_test_chunk(split_name="vstopi_regular")
    regs = test_data.int_regs.get_registers(6)
    saved_hvictl, saved_hvip, saved_hideleg, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"csrr {saved_hvip}, CSR_HVIP",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"mv {failure}, x0",
            f"LI({write}, 0x444)",
            f"csrs CSR_HIDELEG, {write}",
        ]
    )
    for name, hvictl, hvip, vsie, expected in _VSTOPI_REGULAR:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                f"LI({write}, {hvictl:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"LI({write}, {hvip:#010x})",
                f"csrw CSR_HVIP, {write}",
                f"LI({write}, {vsie:#010x})",
                f"csrw CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSTOPI",
                f"LI({write}, {expected:#010x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved_hvictl}",
            f"csrw CSR_HVIP, {saved_hvip}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            "csrw CSR_VSIE, x0",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_VSTOPI_EXTERNAL = (
    ("ext_iprio", 0x00090120, 0x400, 0x200, 0x00090020),
    ("ext_iprio_zero", 0x00090100, 0x400, 0x200, 0x000900FF),
    ("ext_ipriom0", 0x00090000, 0x400, 0x200, 0x00090001),
    ("ext_iid_not9", 0x00050120, 0x400, 0x200, 0x000900FF),
    ("ext_disabled", 0x00090120, 0x400, 0x000, 0x00000000),
    ("ext_vti_iid9", 0x40090120, 0x400, 0x200, 0x00090020),
    ("ext_vti_iid9_prio0", 0x40090100, 0x400, 0x200, 0x000900FF),
)


def _vstopi_external(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_external"
    chunk = test_data.begin_test_chunk(split_name="vstopi_external")
    regs = test_data.int_regs.get_registers(6)
    saved_hvictl, saved_hvip, saved_hideleg, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"csrr {saved_hvip}, CSR_HVIP",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"mv {failure}, x0",
            f"LI({write}, 0x444)",
            f"csrs CSR_HIDELEG, {write}",
        ]
    )
    for name, hvictl, hvip, vsie, expected in _VSTOPI_EXTERNAL:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                f"LI({write}, {hvictl:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"LI({write}, {hvip:#010x})",
                f"csrw CSR_HVIP, {write}",
                f"LI({write}, {vsie:#010x})",
                f"csrw CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSTOPI",
                f"LI({write}, {expected:#010x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved_hvictl}",
            f"csrw CSR_HVIP, {saved_hvip}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            "csrw CSR_VSIE, x0",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vstopi_external_guest(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_external"
    chunk = test_data.begin_test_chunk(split_name="vs_guest_priority")
    regs = test_data.int_regs.get_registers(6)
    saved_hstatus, saved_hideleg, failure, write, actual, topei = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_guest_eie: .zero REGWIDTH"])
    code = chunk.code
    code.extend(["#ifdef RVTEST_SGEI_INTR_IMPL", f"mv {failure}, x0"])
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hstatus}, CSR_HSTATUS",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            "csrw CSR_HVIP, x0",
            f"LI({write}, 0x400)",
            f"csrs CSR_HIDELEG, {write}",
            *_select_guest_file(1, write),
            "RVTEST_CLR_GUEST_EXT_INT_S(1)",
        ]
    )

    def set_file_pending(pending: bool) -> list[str]:
        name = "assert" if pending else "withdraw"
        message = f"ssaia_vstopi_guest_{name}_str"
        return [
            *_check_guest_pending(0x2, 0x2 if pending else 0, write, actual, topei),
            f"beq {actual}, {topei}, 1f",
            *_record_failure(failure, message),
            "1:",
        ]

    def check(
        name: str, hvictl: int, vsie: int, file_pending: bool, expected: int | None, priority: int | None = None
    ) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        label = test_data.current_testcase_label
        lines = [
            testcase,
            f"LI({write}, {hvictl:#x})",
            f"csrw CSR_HVICTL, {write}",
            f"LI({write}, {vsie:#x})",
            f"csrw CSR_VSIE, {write}",
            f"LI({topei}, {0 if file_pending else -1})",
            f"LI({actual}, -1)",
            f"csrr {topei}, CSR_VSTOPEI",
            f"csrr {actual}, CSR_VSTOPI",
        ]
        if priority is not None:
            lines.extend([f"andi {topei}, {topei}, 0x7ff", f"LI({write}, {priority})", f"bne {topei}, {write}, 3f"])
        elif file_pending:
            lines.extend([f"andi {topei}, {topei}, 0x7ff", f"beqz {topei}, 3f"])
        else:
            lines.append(f"bnez {topei}, 3f")
        if expected is None:
            lines.extend(
                [
                    f"LI({write}, 0xff)",
                    f"bleu {topei}, {write}, 1f",
                    f"mv {topei}, {write}",
                    "1:",
                    f"LI({write}, 0x90000)",
                    f"or {write}, {write}, {topei}",
                ]
            )
        else:
            lines.append(f"LI({write}, {expected:#x})")
        lines.extend([f"beq {actual}, {write}, 4f", "3:", *_record_failure(failure, f"{label}_str"), "4:"])
        return lines

    code.extend(
        [
            *set_file_pending(False),
            *check("file_no_pending", 0x90120, 0x200, False, 0),
            f"LI({write}, 0x400)",
            f"csrw CSR_HVIP, {write}",
            *check("file_fallback", 0x90120, 0x200, False, 0x900FF),
            "csrw CSR_HVIP, x0",
            "RVTEST_SET_GUEST_EXT_INT_S(1)",
            *set_file_pending(True),
            *check("file_external_disabled", 0x90120, 0, True, 0),
            *check("file_ipriom0", 0x90020, 0x200, True, 0x90001),
            *check("file_priority", 0x90120, 0x200, True, None),
            *check("file_vti_dpr0", 0x40090120, 0x200, True, None),
            *check("file_vti_dpr1", 0x40090321, 0x200, True, None),
            "RVTEST_CLR_GUEST_EXT_INT_S(1)",
            *set_file_pending(False),
            # Identity 257 uses bit 1 of EIE/EIP selector 0xc8/0x88 on both XLENs.
            f"LI({write}, 0xc8)",
            f"csrw CSR_VSISELECT, {write}",
            f"LA({write}, rvtest_trap_count)",
            f"LREG {actual}, 0({write})",
            f"csrrsi {topei}, CSR_VSIREG, 2",
            f"LREG {write}, 0({write})",
            f"bne {actual}, {write}, .Lguest_priority_done",
            f"csrr {actual}, CSR_VSIREG",
            f"andi {actual}, {actual}, 2",
            f"beqz {actual}, .Lguest_priority_done",
            f"LA({write}, rvtest_aia_guest_eie)",
            f"SREG {topei}, 0({write})",
            f"LI({write}, 0x88)",
            f"csrw CSR_VSISELECT, {write}",
            "csrsi CSR_VSIREG, 2",
            *set_file_pending(True),
            *check("file_priority_above_255", 0x90120, 0x200, True, 0x900FF, 257),
            *check("file_priority_above_255_ipriom0", 0x90020, 0x200, True, 0x90001, 257),
            "csrci CSR_VSIREG, 2",
            f"LI({write}, 0xc8)",
            f"csrw CSR_VSISELECT, {write}",
            f"LA({write}, rvtest_aia_guest_eie)",
            f"LREG {topei}, 0({write})",
            f"csrw CSR_VSIREG, {topei}",
            ".Lguest_priority_done:",
            "csrw CSR_VSISELECT, x0",
            "csrw CSR_VSIE, x0",
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            "csrw CSR_HVICTL, x0",
            *_finish(failure),
            "#endif",
        ]
    )
    for state in ("assert", "withdraw"):
        chunk.data_strings.append(
            f'ssaia_vstopi_guest_{state}_str: .string "cg: {_CG}; cp: {cp}; guest file {state} failed"'
        )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_VSTOPI_ENCODING = (
    ("inj_iid3_prio1", 0x40030101, 0x000, 0x000, 0x00030001),
    ("inj_iid3_prio255", 0x400301FF, 0x000, 0x000, 0x000300FF),
    ("inj_iid3_prio0_dpr0", 0x40030100, 0x000, 0x000, 0x00030000),
    ("inj_iid3_prio0_dpr1", 0x40030300, 0x000, 0x000, 0x000300FF),
    ("inj_iid3_ipriom0", 0x40030000, 0x000, 0x000, 0x00030001),
    ("ext_prio256", 0x00090100, 0x400, 0x200, 0x000900FF),
    ("no_candidate", 0x00000000, 0x000, 0x000, 0x00000000),
)


def _vstopi_encoding(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_encoding"
    chunk = test_data.begin_test_chunk(split_name="vstopi_encoding")
    regs = test_data.int_regs.get_registers(6)
    saved_hvictl, saved_vsstatus, saved_hideleg, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"csrr {saved_vsstatus}, CSR_VSSTATUS",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"mv {failure}, x0",
            f"LI({write}, 0x444)",
            f"csrs CSR_HIDELEG, {write}",
            "csrw CSR_HVIP, x0",
            "csrw CSR_VSIE, x0",
        ]
    )
    for name, hvictl, hvip, vsie, expected in _VSTOPI_ENCODING:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                f"LI({write}, {hvictl:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"LI({write}, {hvip:#010x})",
                f"csrw CSR_HVIP, {write}",
                f"LI({write}, {vsie:#010x})",
                f"csrw CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSTOPI",
                f"LI({write}, {expected:#010x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.append(test_data.add_testcase("vsstatus_sie_ignored", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            f"LI({write}, 0x40030101)",
            f"csrw CSR_HVICTL, {write}",
            f"LI({write}, 0x2)",
            f"csrs CSR_VSSTATUS, {write}",
            f"csrr {actual}, CSR_VSTOPI",
            f"LI({write}, 0x00030001)",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, f"{label}_str"),
            "2:",
        ]
    )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved_hvictl}",
            f"csrw CSR_VSSTATUS, {saved_vsstatus}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            "csrw CSR_HVIP, x0",
            "csrw CSR_VSIE, x0",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_VSTOPI_ARBITRATION = (
    ("ext_vssi", 0x00000100, 0x404, 0x202, 0x000900FF),
    ("ext_vsti", 0x00000100, 0x440, 0x220, 0x000900FF),
    ("inj_prio7", 0x40030107, 0x400, 0x200, 0x00030007),
    ("inj_prio0_dpr0", 0x40030100, 0x400, 0x200, 0x00030000),
    ("inj_prio0_dpr1", 0x40030300, 0x400, 0x200, 0x000900FF),
    ("inj_prio255", 0x400301FF, 0x400, 0x200, 0x000300FF),
    ("ext_iid9_iprio", 0x40090120, 0x400, 0x200, 0x00090020),
)


def _vstopi_arbitration(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_arbitration"
    chunk = test_data.begin_test_chunk(split_name="vstopi_arbitration")
    regs = test_data.int_regs.get_registers(6)
    saved_hvictl, saved_hvip, saved_hideleg, failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"csrr {saved_hvip}, CSR_HVIP",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"mv {failure}, x0",
            f"LI({write}, 0x444)",
            f"csrs CSR_HIDELEG, {write}",
        ]
    )
    for name, hvictl, hvip, vsie, expected in _VSTOPI_ARBITRATION:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                f"LI({write}, {hvictl:#010x})",
                f"csrw CSR_HVICTL, {write}",
                f"LI({write}, {hvip:#010x})",
                f"csrw CSR_HVIP, {write}",
                f"LI({write}, {vsie:#010x})",
                f"csrw CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSTOPI",
                f"LI({write}, {expected:#010x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved_hvictl}",
            f"csrw CSR_HVIP, {saved_hvip}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            "csrw CSR_VSIE, x0",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vti_cases(vti_on: bool) -> list[tuple[str, str, int, bool]]:
    """CSR accesses from VS-mode, the expected trap-count increment, and whether the case is RV32-only."""
    delta = 1 if vti_on else 0
    prefix = "vti_on_" if vti_on else "vti_off_"
    return [
        (prefix + "sip_read", "csrr {reg}, CSR_SIP", delta, False),
        (prefix + "sip_write", "csrw CSR_SIP, x0", delta, False),
        (prefix + "sie_read", "csrr {reg}, CSR_SIE", delta, False),
        (prefix + "sie_write", "csrw CSR_SIE, x0", delta, False),
        (prefix + "siph_read", "csrr {reg}, CSR_SIPH", delta, True),
        (prefix + "siph_write", "csrw CSR_SIPH, x0", delta, True),
        (prefix + "sieh_read", "csrr {reg}, CSR_SIEH", delta, True),
        (prefix + "sieh_write", "csrw CSR_SIEH, x0", delta, True),
        (prefix + "sstatus_read", "csrr {reg}, CSR_SSTATUS", 0, False),
        (prefix + "sstatus_write", "csrw CSR_SSTATUS, {reg}", 0, False),
    ]


def _hvictl_vti_access(test_data: TestData) -> TestChunk:
    cp = "cp_hvictl_vti_access"
    chunk = test_data.begin_test_chunk(split_name="hvictl_vti")
    regs = test_data.int_regs.get_registers(5)
    saved_hvictl, failure, before, after, value = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(8)
    code = chunk.code
    _check_aia_access(chunk, value)
    code.extend(
        [
            f"csrr {saved_hvictl}, CSR_HVICTL",
            f"mv {failure}, x0",
            f"mv {value}, x0",
        ]
    )
    for vti_on in (True, False):
        code.extend(
            [
                f"LI({value}, {0x40000000 if vti_on else 0:#x})",
                f"csrw CSR_HVICTL, {value}",
                "RVTEST_TSBI_GOTO_VSMODE",
            ]
        )
        for name, insn, delta, rv32_only in _vti_cases(vti_on):
            body = [
                test_data.add_testcase(name, cp, _CG),
                f"LA({before}, rvtest_trap_count)",
                f"LREG {before}, 0({before})",
                "  " + insn.format(reg=value),
                f"LA({after}, rvtest_trap_count)",
                f"LREG {after}, 0({after})",
            ]
            if delta:
                body.extend(
                    [
                        f"addi {before}, {before}, 1",
                        f"bne {after}, {before}, 1f",
                        f"LA({after}, saved_xcause)",
                        f"LREG {after}, 0({after})",
                        f"LI({before}, CAUSE_VIRTUAL_INSTRUCTION)",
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
            if rv32_only:
                code.extend(["#if __riscv_xlen == 32", *body, "#endif"])
            else:
                code.extend(body)
        code.extend(
            [
                "RVTEST_TSBI_GOTO_SMODE",
                f"mv {value}, x0",
            ]
        )
    code.extend(
        [
            f"csrw CSR_HVICTL, {saved_hvictl}",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_topi(test_data: TestData) -> TestChunk:
    cp = "cp_s_topi"
    chunk = test_data.begin_test_chunk(split_name="s_topi")
    regs = test_data.int_regs.get_registers(6)
    saved_sip, saved_sie, failure, write, actual, full = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            f"csrr {saved_sip}, CSR_SIP",
            f"csrr {saved_sie}, CSR_SIE",
            f"mv {failure}, x0",
            f"mv {full}, x0",
            *_probe_iprio(full, write, actual),
        ]
    )

    cases = (
        ("ssi", 0x2, 0x0, 0x2, 1),
        ("sti", 0x0, 0x20, 0x20, 5),
        ("ssi_sti", 0x2, 0x20, 0x22, 1),
    )
    for name, sip, mip, sie, iid in cases:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                "# Clear the pending sources, then raise the ones for this case.",
                "csrw CSR_SIP, x0",
                f"LI({write}, 0x20)",
                tsbi_call(f"csrc mip, {write}"),
            ]
        )
        if sip:
            code.extend([f"LI({write}, {sip:#x})", f"csrw CSR_SIP, {write}"])
        if mip:
            code.extend([f"LI({write}, {mip:#x})", tsbi_call(f"csrs mip, {write}")])
        encoding = (
            detect_topi_encoding(iid, actual, write, full) if name == "ssi" else expect_default_topi(iid, write, full)
        )
        code.extend(
            [
                f"LI({write}, {sie:#x})",
                f"csrw CSR_SIE, {write}",
                f"csrr {actual}, CSR_STOPI",
                *encoding,
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    code.extend(
        [
            "# Numeric priorities need writable ID 1 and ID 5 bytes.",
            f"LI({write}, 0x30)",
            f"csrw CSR_SISELECT, {write}",
            f"LI({write}, 0xFF)",
            f"csrw CSR_SIREG, {write}",
            f"csrr {actual}, CSR_SIREG",
            "csrw CSR_SIREG, x0",
            f"srli {actual}, {actual}, 8",
            f"andi {actual}, {actual}, 0xFF",
            f"beqz {actual}, numeric_done",
        ]
    )
    code.extend(
        [
            "#if __riscv_xlen == 32",
            f"LI({write}, 0x31)",
            "#else",
            f"LI({write}, 0x30)",
            "#endif",
            f"csrw CSR_SISELECT, {write}",
            f"LI({write}, 0xFF)",
            f"csrw CSR_SIREG, {write}",
            f"csrr {actual}, CSR_SIREG",
            "csrw CSR_SIREG, x0",
            "#if __riscv_xlen == 32",
            f"srli {actual}, {actual}, 8",
            "#else",
            f"srli {actual}, {actual}, 32",
            "#endif",
            f"andi {actual}, {actual}, 0xFF",
            f"beqz {actual}, numeric_done",
        ]
    )
    numeric = (
        ("iprio_id1_7_id5_3", 7, 3, 0x00050003),
        ("iprio_tie_7", 7, 7, 0x00010007),
    )
    for name, p1, p5, expected in numeric:
        code.append(test_data.add_testcase(name, cp, _CG))
        label = test_data.current_testcase_label
        code.extend(
            [
                "csrw CSR_SIP, x0",
                f"LI({write}, 0x20)",
                tsbi_call(f"csrc mip, {write}"),
                f"LI({write}, 0x2)",
                f"csrw CSR_SIP, {write}",
                f"LI({write}, 0x20)",
                tsbi_call(f"csrs mip, {write}"),
                f"LI({write}, 0x22)",
                f"csrw CSR_SIE, {write}",
                f"LI({write}, 0x30)",
                f"csrw CSR_SISELECT, {write}",
                "#if __riscv_xlen == 32",
                f"LI({write}, {p1 << 8:#x})",
                "#else",
                f"LI({write}, {(p5 << 32) | (p1 << 8):#x})",
                "#endif",
                f"csrw CSR_SIREG, {write}",
                "#if __riscv_xlen == 32",
                f"LI({write}, 0x31)",
                f"csrw CSR_SISELECT, {write}",
                f"LI({write}, {p5 << 8:#x})",
                f"csrw CSR_SIREG, {write}",
                "#endif",
                f"csrr {actual}, CSR_STOPI",
                f"LI({write}, {expected:#x})",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"{label}_str"),
                "2:",
            ]
        )
    code.extend(
        [
            "# Clear the priority bytes used above.",
            f"LI({write}, 0x30)",
            f"csrw CSR_SISELECT, {write}",
            "csrw CSR_SIREG, x0",
            "#if __riscv_xlen == 32",
            f"LI({write}, 0x31)",
            f"csrw CSR_SISELECT, {write}",
            "csrw CSR_SIREG, x0",
            "#endif",
            "numeric_done:",
            "# stopi is read-only.",
            f"LA({write}, rvtest_trap_count)",
            f"LREG {write}, 0({write})",
            "csrw CSR_STOPI, x0",
            f"LA({actual}, rvtest_trap_count)",
            f"LREG {actual}, 0({actual})",
            f"addi {write}, {write}, 1",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_s_topi_ro_str"),
            "2:",
        ]
    )
    chunk.data_strings.append('ssaia_s_topi_ro_str: .string "cg: ' + _CG + '; cp: cp_s_topi; write did not trap"')
    code.append(test_data.add_testcase("none", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "csrw CSR_SIP, x0",
            f"LI({write}, 0x20)",
            tsbi_call(f"csrc mip, {write}"),
            "csrw CSR_SIE, x0",
            f"csrr {actual}, CSR_STOPI",
            f"beqz {actual}, 2f",
            *_record_failure(failure, f"{label}_str"),
            "2:",
        ]
    )
    code.extend(
        [
            f"csrw CSR_SIP, {saved_sip}",
            f"csrw CSR_SIE, {saved_sie}",
            "csrw CSR_SISELECT, x0",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_topi_virtual_sei(test_data: TestData) -> TestChunk:
    cp = "cp_s_topi_virtual_sei"
    chunk = test_data.begin_test_chunk(split_name="s_topi_virtual_sei")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, full = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend(
        [
            "# Software-only SEI is visible through mvip when mideleg.SEIP=0 and mvien.SEIP=1.",
            f"mv {failure}, x0",
            "RVTEST_TSBI_GOTO_MMODE",
            f"LA({write}, ssaia_virtual_sei_saved)",
            f"csrr {actual}, CSR_MIDELEG",
            f"SREG {actual}, 0({write})",
            f"csrr {actual}, CSR_MVIEN",
            f"SREG {actual}, 8({write})",
            f"csrr {actual}, CSR_MVIP",
            f"SREG {actual}, 16({write})",
            f"LI({write}, 0x200)",
            f"csrc CSR_MIDELEG, {write}",
            f"csrs CSR_MVIEN, {write}",
        ]
    )
    # Skip the cases if the implementation cannot present a software-only SEI.
    code.extend(
        [
            f"csrr {actual}, CSR_MVIEN",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, ssaia_virtual_sei_skip",
            f"csrr {actual}, CSR_MIDELEG",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, ssaia_virtual_sei_skip",
            "# With mvien.SEIP=1, mip.SEIP is the physical controller input only.",
            f"csrr {actual}, CSR_MIP",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, ssaia_virtual_sei_skip",
            f"csrs CSR_MVIP, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
            "csrc sstatus, 2",
            f"mv {full}, x0",
            *_probe_iprio(full, write, actual),
        ]
    )

    # Use SSI to determine the encoding before checking the software-only SEI.
    code.append(test_data.add_testcase("ssi_encoding", "cp_s_topi", _CG))
    code.extend(
        [
            "# With only SSI enabled, the pending software-only SEI cannot win.",
            f"LI({write}, 2)",
            f"csrw CSR_SIP, {write}",
            f"csrw CSR_SIE, {write}",
            f"csrr {actual}, CSR_STOPI",
            *detect_topi_encoding(1, actual, write, full),
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
        ]
    )

    # SEI alone: priority number 256 saturates to 255, or 1 under the simplified encoding.
    code.append(test_data.add_testcase("sw_sei", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "csrw CSR_SIP, x0",
            f"LI({write}, 0x20)",
            tsbi_call(f"csrc mip, {write}"),
            f"LI({write}, 0x200)",
            f"csrw CSR_SIE, {write}",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, 1f",
            *_record_failure(failure, "ssaia_virtual_sei_sip_str"),
            "1:",
            f"csrr {actual}, CSR_STOPI",
            *expect_default_topi(9, write, full),
            f"beq {actual}, {write}, 3f",
            *_record_failure(failure, f"{label}_str"),
            "j 4f",
            "3:",
            test_data.add_testcase("hs_with_injected_sei", "cp_s_aia_wfi", _CG),
            "wfi",
            f"csrr {actual}, CSR_STOPI",
            f"beq {actual}, {write}, 4f",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "4:",
        ]
    )

    # SEI competes with SSI: the software-only SEI still wins at default priorities.
    code.append(test_data.add_testcase("sw_sei_over_ssi", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            f"LI({write}, 0x2)",
            f"csrw CSR_SIP, {write}",
            f"LI({write}, 0x202)",
            f"csrw CSR_SIE, {write}",
            f"csrr {actual}, CSR_STOPI",
            *expect_default_topi(9, write, full),
            f"beq {actual}, {write}, 3f",
            *_record_failure(failure, f"{label}_str"),
            "3:",
        ]
    )

    # Clear the software-only SEI; nothing else stays pending.
    code.append(test_data.add_testcase("none", cp, _CG))
    label = test_data.current_testcase_label
    code.extend(
        [
            "csrw CSR_SIP, x0",
            f"LI({write}, 0x20)",
            tsbi_call(f"csrc mip, {write}"),
            "csrw CSR_SIE, x0",
            "RVTEST_TSBI_GOTO_MMODE",
            f"LI({write}, 0x200)",
            f"csrc CSR_MVIP, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
            f"csrr {actual}, CSR_STOPI",
            f"beqz {actual}, 2f",
            *_record_failure(failure, f"{label}_str"),
            "2:",
        ]
    )

    code.extend(
        [
            "ssaia_virtual_sei_skip:",
            "# Restore the machine-level routing state.",
            "RVTEST_TSBI_GOTO_MMODE",
            f"LA({write}, ssaia_virtual_sei_saved)",
            f"LREG {actual}, 0({write})",
            f"csrw CSR_MIDELEG, {actual}",
            f"LREG {actual}, 8({write})",
            f"csrw CSR_MVIEN, {actual}",
            f"LREG {actual}, 16({write})",
            f"csrw CSR_MVIP, {actual}",
            "RVTEST_TSBI_GOTO_SMODE",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(f'ssaia_virtual_sei_sip_str: .string "cg: {_CG}; cp: {cp}; sip.SEIP not visible"')
    chunk.data_strings.append("ssaia_virtual_sei_saved: .dword 0, 0, 0")
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_virtual_capabilities(test_data: TestData) -> TestChunk:
    cp = "cp_vs_virtual_capabilities"
    chunk = test_data.begin_test_chunk(split_name="vs_virtual_capabilities")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, hvien_set, hvien_clr, bit = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.append(f"mv {failure}, x0")

    # The three H software pending inputs in hvip are writable.
    for name, index in (("vssip", 2), ("vstip", 6), ("vseip", 10)):
        code.append(test_data.add_testcase(name, cp, _CG))
        code.extend(
            [
                f"LI({write}, {1 << index:#x})",
                f"csrw CSR_HVIP, {write}",
                f"csrr {actual}, CSR_HVIP",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 1f",
                *_record_failure(failure, f"ssaia_vs_{name}_str"),
                "1:",
                "csrw CSR_HVIP, x0",
                f"csrr {actual}, CSR_HVIP",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 2f",
                *_record_failure(failure, f"ssaia_vs_{name}_str"),
                "2:",
            ]
        )

    # hvien[12:0] is read-only zero.
    code.append(test_data.add_testcase("hvien_low_ro0", cp, _CG))
    code.extend(
        [
            f"LI({write}, -1)",
            f"csrw CSR_HVIEN, {write}",
            f"csrr {actual}, CSR_HVIEN",
            f"LI({write}, 0x1FFF)",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_vs_hvien_low_str"),
            "1:",
            "csrw CSR_HVIEN, x0",
            f"csrr {hvien_clr}, CSR_HVIEN",
        ]
    )
    # Re-read the all-ones value so a fixed-one bit is distinguishable from a writable bit.
    code.extend(
        [
            f"LI({write}, -1)",
            f"csrw CSR_HVIEN, {write}",
            f"csrr {hvien_set}, CSR_HVIEN",
            "csrw CSR_HVIEN, x0",
        ]
    )

    # For IDs 13-63, an hvip bit is writable unless its hvien bit is fixed zero.
    code.append(test_data.add_testcase("hvip_local_custom", cp, _CG))
    for index in range(13, 64):
        code.extend(
            [
                f"LI({bit}, {1 << index:#x})",
                f"and {actual}, {hvien_set}, {bit}",
                f"bnez {actual}, hvip_id{index}_not_fixed0",
                f"and {actual}, {hvien_clr}, {bit}",
                f"bnez {actual}, hvip_id{index}_not_fixed0",
                f"csrw CSR_HVIP, {bit}",
                f"csrr {actual}, CSR_HVIP",
                f"and {actual}, {actual}, {bit}",
                f"beqz {actual}, hvip_id{index}_done",
                *_record_failure(failure, "ssaia_vs_hvip_local_str"),
                f"j hvip_id{index}_done",
                f"hvip_id{index}_not_fixed0:",
                f"csrw CSR_HVIP, {bit}",
                f"csrr {actual}, CSR_HVIP",
                f"and {actual}, {actual}, {bit}",
                f"beq {actual}, {bit}, hvip_id{index}_done",
                *_record_failure(failure, "ssaia_vs_hvip_local_str"),
                f"hvip_id{index}_done:",
                "csrw CSR_HVIP, x0",
            ]
        )

    code.extend(
        [
            "csrw CSR_HVIP, x0",
            "csrw CSR_HVIEN, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_vs_vssip_str: .string "cg: {_CG}; cp: {cp}; hvip.VSSIP not writable"',
            f'ssaia_vs_vstip_str: .string "cg: {_CG}; cp: {cp}; hvip.VSTIP not writable"',
            f'ssaia_vs_vseip_str: .string "cg: {_CG}; cp: {cp}; hvip.VSEIP not writable"',
            f'ssaia_vs_hvien_low_str: .string "cg: {_CG}; cp: {cp}; hvien[12:0] not zero"',
            f'ssaia_vs_hvip_local_str: .string "cg: {_CG}; cp: {cp}; hvip bit writability mismatch"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_iprio_field_lines(
    csr: str, byte: int, reserved: bool, failure: str, write: str, actual: str, width: str
) -> list[str]:
    """Write 0xFF to one priority byte, then check the readback and its neighbors."""
    shift = 8 * byte
    mask = 0xFF << shift
    lines = [
        f"csrw {csr}, x0",
        f"LI({write}, {0xFF << shift:#x})",
        f"csrw {csr}, {write}",
        f"csrr {actual}, {csr}",
    ]
    if reserved:
        lines.extend(
            [
                f"LI({write}, {mask:#x})",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 1f",
                *_record_failure(failure, "ssaia_vs_iprio_reserved_str"),
                "1:",
            ]
        )
        return lines
    lines.extend(
        [
            # Writing one byte must not disturb its neighbors.
            f"LI({write}, {mask:#x})",
            f"not {write}, {write}",
            f"and {write}, {actual}, {write}",
            f"beqz {write}, 1f",
            *_record_failure(failure, "ssaia_vs_iprio_neighbor_str"),
            "1:",
            f"LI({write}, {mask:#x})",
            f"and {write}, {actual}, {write}",
            f"srli {write}, {write}, {shift}",
            # Read-only zero is allowed; a writable field has at least 6 bits.
            f"beqz {write}, 2f",
            f"andi {actual}, {write}, 0x3F",
            f"xori {actual}, {actual}, 0x3F",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_vs_iprio_width_str"),
            "1:",
            # All writable fields share one width.
            f"bnez {width}, 3f",
            f"mv {width}, {write}",
            "j 2f",
            "3:",
            f"beq {width}, {write}, 2f",
            *_record_failure(failure, "ssaia_vs_iprio_mismatch_str"),
            "2:",
        ]
    )
    return lines


def _vs_iprio(test_data: TestData) -> TestChunk:
    cp = "cp_vs_iprio"
    chunk = test_data.begin_test_chunk(split_name="vs_iprio")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, width = (f"x{reg}" for reg in regs)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend([f"mv {failure}, x0", f"mv {width}, x0"])

    # (csr, byte, reserved) for the low halves; high halves only exist at XLEN=32.
    fields64 = [("CSR_HVIPRIO1", byte, byte in (0, 2, 4)) for byte in range(8)] + [
        ("CSR_HVIPRIO2", byte, False) for byte in range(8)
    ]
    fields32 = (
        [("CSR_HVIPRIO1", byte, byte in (0, 2)) for byte in range(4)]
        + [("CSR_HVIPRIO1H", 0, True)]
        + [("CSR_HVIPRIO1H", byte, False) for byte in range(1, 4)]
    )
    fields32 += [("CSR_HVIPRIO2", byte, False) for byte in range(4)]
    fields32 += [("CSR_HVIPRIO2H", byte, False) for byte in range(4)]

    def emit(fields: list[tuple[str, int, bool]], guard: str | None = None) -> None:
        if guard:
            code.append(f"#if __riscv_xlen == {guard}")
        for csr, byte, reserved in fields:
            code.extend(_vs_iprio_field_lines(csr, byte, reserved, failure, write, actual, width))
        if guard:
            code.append("#endif")

    code.append(test_data.add_testcase("hviprio1_fields", cp, _CG))
    emit([f for f in fields64 if f[0] == "CSR_HVIPRIO1"], guard="64")
    emit([f for f in fields32 if f[0].startswith("CSR_HVIPRIO1")], guard="32")

    code.append(test_data.add_testcase("hviprio2_fields", cp, _CG))
    emit([f for f in fields64 if f[0] == "CSR_HVIPRIO2"], guard="64")
    emit([f for f in fields32 if f[0].startswith("CSR_HVIPRIO2")], guard="32")

    code.extend(
        [
            "csrw CSR_HVIPRIO1, x0",
            "csrw CSR_HVIPRIO2, x0",
            "#if __riscv_xlen == 32",
            "csrw CSR_HVIPRIO1H, x0",
            "csrw CSR_HVIPRIO2H, x0",
            "#endif",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_vs_iprio_reserved_str: .string "cg: {_CG}; cp: {cp}; reserved priority field nonzero"',
            f'ssaia_vs_iprio_neighbor_str: .string "cg: {_CG}; cp: {cp}; priority write changed a neighbor"',
            f'ssaia_vs_iprio_width_str: .string "cg: {_CG}; cp: {cp}; priority field narrower than 6 bits"',
            f'ssaia_vs_iprio_mismatch_str: .string "cg: {_CG}; cp: {cp}; priority widths differ"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_S_PRIO_RESERVED = frozenset((0, 2, 3, 4, 6, 7, 8, 9, 11, 12))


def _s_iprio(test_data: TestData) -> TestChunk:
    cp = "cp_s_iprio"
    chunk = test_data.begin_test_chunk(split_name="s_iprio")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, value = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(8)
    code = chunk.code
    _check_aia_access(chunk, actual)
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    # Valid selectors. RV64 keeps only the even selectors despite an 8-byte register.
    for xlen, selectors, nbytes in (("32", range(0x30, 0x40), 4), ("64", range(0x30, 0x40, 2), 8)):
        code.append(f"#if __riscv_xlen == {xlen}")
        for sel in selectors:
            base = 4 * (sel - 0x30)
            code.extend(
                [
                    test_data.add_testcase(f"sel_{xlen}_{sel:02x}", cp, _CG),
                    f"LI({write}, {sel:#x})",
                    f"csrw CSR_SISELECT, {write}",
                    "csrw CSR_SIREG, x0",
                    f"LI({write}, -1)",
                    f"csrw CSR_SIREG, {write}",
                    f"csrr {actual}, CSR_SIREG",
                ]
            )
            for byte in range(nbytes):
                ident = base + byte
                if ident not in _S_PRIO_RESERVED:
                    continue
                code.extend(
                    [
                        f"srli {value}, {actual}, {8 * byte}",
                        f"andi {value}, {value}, 0xff",
                        f"beqz {value}, 1f",
                        *_record_failure(failure, "ssaia_s_iprio_reserved_str"),
                        "1:",
                    ]
                )
            code.append("csrw CSR_SIREG, x0")
        code.append("#endif")
    code.append("csrw CSR_SISELECT, x0")

    # On RV64, an odd selector in the iprio window makes sireg access illegal.
    code.append("#if __riscv_xlen == 64")
    for sel in range(0x31, 0x40, 2):
        code.append(test_data.add_testcase(f"odd_sel_{sel:02x}", cp, _CG))
        code.extend(
            [
                f"LI({write}, {sel:#x})",
                f"csrw CSR_SISELECT, {write}",
                f"LA({value}, rvtest_trap_count)",
                f"LREG {value}, 0({value})",
                f"csrr {actual}, CSR_SIREG",
                f"LA({actual}, rvtest_trap_count)",
                f"LREG {actual}, 0({actual})",
                f"addi {value}, {value}, 1",
                f"beq {actual}, {value}, 1f",
                *_record_failure(failure, "ssaia_s_iprio_odd_str"),
                "1:",
            ]
        )
    code.append("#endif")

    code.extend(
        [
            "csrw CSR_SISELECT, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_s_iprio_reserved_str: .string "cg: {_CG}; cp: {cp}; reserved priority byte nonzero"',
            f'ssaia_s_iprio_odd_str: .string "cg: {_CG}; cp: {cp}; odd iprio selector did not trap"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


_HIGH_HALF_PAIRS = (
    ("CSR_SIPH", "CSR_SIP"),
    ("CSR_SIEH", "CSR_SIE"),
    ("CSR_VSIPH", "CSR_VSIP"),
    ("CSR_VSIEH", "CSR_VSIE"),
    ("CSR_HIDELEGH", "CSR_HIDELEG"),
    ("CSR_HVIENH", "CSR_HVIEN"),
    ("CSR_HVIPH", "CSR_HVIP"),
    ("CSR_HVIPRIO1H", "CSR_HVIPRIO1"),
    ("CSR_HVIPRIO2H", "CSR_HVIPRIO2"),
)


def _s_high_half(test_data: TestData) -> TestChunk:
    cp = "cp_s_high_half"
    chunk = test_data.begin_test_chunk(split_name="s_high_half")
    regs = test_data.int_regs.get_registers(4)
    failure, write, before, after = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(len(_HIGH_HALF_PAIRS))
    code = chunk.code
    _check_aia_access(chunk, after)
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    # At XLEN=64 the high-half addresses are absent.
    code.append("#if __riscv_xlen == 64")
    for high, _low in _HIGH_HALF_PAIRS:
        if high == "CSR_VSIPH":
            code.append("#ifdef H_SUPPORTED")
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
                *_record_failure(failure, "ssaia_s_high_half_absent_str"),
                "1:",
            ]
        )
    code.extend(["#endif", "#else"])
    # At XLEN=32 the high half is accessible and must not change the low half.
    for high, low in _HIGH_HALF_PAIRS:
        if high == "CSR_VSIPH":
            code.append("#ifdef H_SUPPORTED")
        code.append(test_data.add_testcase(f"isolated_{high}", cp, _CG))
        code.extend(
            [
                f"csrr {before}, {low}",
                f"LI({write}, -1)",
                f"csrw {high}, {write}",
                f"csrr {after}, {low}",
                f"beq {after}, {before}, 1f",
                *_record_failure(failure, "ssaia_s_high_half_low_str"),
                "1:",
                f"csrw {high}, x0",
            ]
        )
    # From VS-mode the guest siph/sieh addresses use the VS high halves.
    for high_vs, guest in (("CSR_VSIEH", "CSR_SIEH"), ("CSR_VSIPH", "CSR_SIPH")):
        code.append(test_data.add_testcase(f"guest_{guest}", cp, _CG))
        code.extend(
            [
                f"LI({write}, -1)",
                f"csrw {high_vs}, {write}",
                f"csrr {before}, {high_vs}",
                "RVTEST_TSBI_GOTO_VSMODE",
                f"csrr {after}, {guest}",
                "RVTEST_TSBI_GOTO_SMODE",
                f"beq {after}, {before}, 1f",
                *_record_failure(failure, "ssaia_s_high_half_guest_str"),
                "1:",
                f"csrw {high_vs}, x0",
            ]
        )
    code.extend(["#endif", "#endif"])
    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_s_high_half_absent_str: .string "cg: {_CG}; cp: {cp}; high-half address did not trap"',
            f'ssaia_s_high_half_low_str: .string "cg: {_CG}; cp: {cp}; high-half write changed the low half"',
            f'ssaia_s_high_half_guest_str: .string "cg: {_CG}; cp: {cp}; guest high half differs from VS state"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_local_pending(test_data: TestData) -> TestChunk:
    cp = "cp_s_local_pending"
    chunk = test_data.begin_test_chunk(split_name="s_local_pending")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, saved_mideleg = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])
    code.append("#ifdef SSCOFPMF_SUPPORTED")
    bit = 1 << 13
    # Route LCOFIP to S-mode so sip can expose and clear it.
    code.extend(
        [
            "RVTEST_TSBI_GOTO_MMODE",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
            f"LI({write}, {bit:#x})",
            f"csrs CSR_MIDELEG, {write}",
            f"csrr {actual}, CSR_MIDELEG",
            f"and {actual}, {actual}, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
            f"beqz {actual}, local_pending_done",
        ]
    )
    code.append(test_data.add_testcase("lcofip_set_clear", cp, _CG))
    code.extend(
        [
            f"LI({write}, {bit:#x})",
            f"csrc CSR_SIP, {write}",
            f"csrs CSR_SIP, {write}",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_s_lcofip_set_str"),
            "1:",
            # The pending bit stays set until software clears it.
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 2f",
            *_record_failure(failure, "ssaia_s_lcofip_set_str"),
            "2:",
            f"LI({write}, {bit:#x})",
            f"csrc CSR_SIP, {write}",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 3f",
            *_record_failure(failure, "ssaia_s_lcofip_clear_str"),
            "3:",
        ]
    )
    code.append(test_data.add_testcase("lcofip_sie", cp, _CG))
    code.extend(
        [
            f"LI({write}, {bit:#x})",
            f"csrw CSR_SIE, {write}",
            f"csrr {actual}, CSR_SIE",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_s_lcofip_sie_str"),
            "1:",
            "csrw CSR_SIE, x0",
        ]
    )
    code.extend(
        [
            "local_pending_done:",
            "RVTEST_TSBI_GOTO_MMODE",
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            "RVTEST_TSBI_GOTO_SMODE",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
        ]
    )
    code.append("#endif")
    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_s_lcofip_set_str: .string "cg: {_CG}; cp: {cp}; LCOFIP did not stay pending"',
            f'ssaia_s_lcofip_clear_str: .string "cg: {_CG}; cp: {cp}; LCOFIP did not clear"',
            f'ssaia_s_lcofip_sie_str: .string "cg: {_CG}; cp: {cp}; sie.LCOFIP not writable"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_indirect_select(test_data: TestData) -> TestChunk:
    cp = "cp_s_indirect_select"
    chunk = test_data.begin_test_chunk(split_name="s_indirect_select")
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, before, after = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(23)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    def range_case(name: str, top: int, csr: str = "CSR_SISELECT") -> None:
        code.append(test_data.add_testcase(name, cp, _CG))
        for sel in range(top):
            code.extend(
                [
                    f"LI({write}, {sel:#x})",
                    f"csrw {csr}, {write}",
                    f"csrr {actual}, {csr}",
                    f"beq {actual}, {write}, 1f",
                    *_record_failure(failure, "ssaia_s_select_range_str"),
                    "1:",
                ]
            )

    def expect_trap(name: str, csr: str, sel: int | None) -> None:
        code.append(test_data.add_testcase(name, cp, _CG))
        message = f"ssaia_s_select_trap_{name}_str"
        chunk.data_strings.append(f'{message}: .string "cg: {_CG}; cp: {cp}; {name} did not trap"')
        if sel is not None:
            code.extend([f"LI({write}, {sel:#x})", f"csrw CSR_SISELECT, {write}"])
        code.extend(
            [
                f"LA({before}, rvtest_trap_count)",
                f"LREG {before}, 0({before})",
                f"csrr {actual}, {csr}",
                f"LA({after}, rvtest_trap_count)",
                f"LREG {after}, 0({after})",
                f"addi {before}, {before}, 1",
                f"beq {after}, {before}, 1f",
                *_record_failure(failure, message),
                "1:",
            ]
        )

    code.append("#ifdef UDB_MSTATEEN_IMSIC_TYPE_RW")
    range_case("siselect_range_imsic", 0x100)
    code.append(test_data.add_testcase("stopei_present", cp, _CG))
    code.append(f"csrr {actual}, CSR_STOPEI")
    code.append("#else")
    range_case("siselect_range_noimsic", 0x40)
    expect_trap("stopei_absent", "CSR_STOPEI", None)
    expect_trap("external_window_absent", "CSR_SIREG", 0x70)
    code.append("#endif")

    code.append("#ifdef SSCSRIND_SUPPORTED")
    for sel in (0x30, 0x3F, 0x70, 0xFF):
        for alias in range(2, 7):
            expect_trap(f"alias{alias}_{sel:02x}", f"CSR_SIREG{alias}", sel)
    code.append("#endif")

    # The guest window holds all nine selector bits and rejects the VS iprio window.
    code.append("#ifdef H_SUPPORTED")
    range_case("vsiselect_direct_range", 0x200, "CSR_VSISELECT")
    code.extend(["csrwi CSR_SISELECT, 1", "RVTEST_TSBI_GOTO_VSMODE"])
    range_case("vsiselect_range", 0x200)
    expect_trap("guest_iprio_virtual", "CSR_SIREG", 0x30)
    code.extend(
        [
            "RVTEST_TSBI_GOTO_SMODE",
            f"csrr {actual}, CSR_SISELECT",
            f"LI({write}, 1)",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_s_select_range_str"),
            "1:",
            "csrw CSR_VSISELECT, x0",
            "#endif",
        ]
    )

    code.extend(["csrw CSR_SISELECT, x0", *_finish(failure)])
    chunk.data_strings.append(
        f'ssaia_s_select_range_str: .string "cg: {_CG}; cp: {cp}; siselect did not hold the value"'
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_aia_stateen(test_data: TestData) -> TestChunk:
    cp = "cp_s_aia_stateen"
    chunk = test_data.begin_test_chunk(split_name="s_aia_stateen")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, before, after, saved_hstateen = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(10)
    code = chunk.code
    code.extend(
        [
            "#ifdef SSSTATEEN_SUPPORTED",
            f"mv {failure}, x0",
            "csrc CSR_SSTATUS, 2",
            "#if __riscv_xlen == 64",
            f"csrr {saved_hstateen}, CSR_HSTATEEN0",
            "#else",
            f"csrr {saved_hstateen}, CSR_HSTATEEN0H",
            "#endif",
        ]
    )

    def gate(field: str, enable: bool, machine: bool = False) -> list[str]:
        op = "csrs" if enable else "csrc"
        prefix = "MSTATEEN0" if machine else "HSTATEEN0"
        return [
            "#if __riscv_xlen == 64",
            f"LI({write}, {prefix}_{field})",
            tsbi_call(f"{op} CSR_{prefix}, {write}") if machine else f"{op} CSR_{prefix}, {write}",
            "#else",
            f"LI({write}, {prefix}H_{field})",
            tsbi_call(f"{op} CSR_{prefix}H, {write}") if machine else f"{op} CSR_{prefix}H, {write}",
            "#endif",
        ]

    def check(name: str, csr: str, cause: str | None = None) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        instructions = [
            testcase,
            f"LA({before}, rvtest_trap_count)",
            f"LREG {before}, 0({before})",
            f"csrr {actual}, {csr}",
            f"LA({after}, rvtest_trap_count)",
            f"LREG {after}, 0({after})",
        ]
        if cause is None:
            instructions.append(f"beq {after}, {before}, 2f")
        else:
            instructions.extend(
                [
                    f"addi {before}, {before}, 1",
                    f"bne {after}, {before}, 1f",
                    f"LA({after}, saved_xcause)",
                    f"LREG {after}, 0({after})",
                    f"LI({before}, {cause})",
                    f"beq {after}, {before}, 2f",
                    "1:",
                ]
            )
        return [*instructions, *_record_failure(failure, f"{test_data.current_testcase_label}_str"), "2:"]

    virtual = "CAUSE_VIRTUAL_INSTRUCTION"
    illegal = "CAUSE_ILLEGAL_INSTRUCTION"
    code.extend(
        [
            *gate("CSRIND", True),
            *gate("AIA", True),
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("csrind_open", "CSR_SISELECT"),
            *check("aia_open", "CSR_STOPI"),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("CSRIND", False),
            *gate("AIA", False),
            *check("hs_csrind_control", "CSR_SISELECT"),
            *check("hs_aia_control", "CSR_STOPI"),
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("csrind_closed", "CSR_SISELECT", virtual),
            *check("aia_closed", "CSR_STOPI", virtual),
            "#if __riscv_xlen == 32",
            *check("siph_closed", "CSR_SIPH", virtual),
            *check("sieh_closed", "CSR_SIEH", virtual),
            "#else",
            *check("siph_absent", "CSR_SIPH", illegal),
            *check("sieh_absent", "CSR_SIEH", illegal),
            "#endif",
            "RVTEST_TSBI_GOTO_SMODE",
            "RVTEST_TSBI_GOTO_VUMODE",
            *check("vu_csrind_closed", "CSR_SISELECT", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("AIA", True),
            f"LI({write}, 0x30)",
            f"csrw CSR_VSISELECT, {write}",
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("csrind_closed_inaccessible", "CSR_SIREG", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("CSRIND", True),
            f"LI({write}, 0x70)",
            f"csrw CSR_VSISELECT, {write}",
            "#ifdef RVTEST_SGEI_INTR_IMPL",
            *_select_guest_file(1, write),
            *gate("IMSIC", True),
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("imsic_open_top", "CSR_STOPEI"),
            *check("imsic_open_indirect", "CSR_SIREG"),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("IMSIC", False),
            *check("hs_imsic_control", "CSR_VSTOPEI"),
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("imsic_closed_top", "CSR_STOPEI", virtual),
            *check("imsic_closed_indirect", "CSR_SIREG", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("IMSIC", True),
            "#ifdef SMSTATEEN_SUPPORTED",
            *gate("CSRIND", False),
            *gate("IMSIC", False, machine=True),
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("csrind_before_m_imsic_indirect", "CSR_SIREG", virtual),
            *check("m_imsic_direct", "CSR_STOPEI", illegal),
            "RVTEST_TSBI_GOTO_SMODE",
            *gate("IMSIC", True, machine=True),
            "#endif",
            *_select_guest_file(0, write),
            "#else",
            "RVTEST_TSBI_GOTO_VSMODE",
            *check("without_file_top", "CSR_STOPEI", virtual),
            *check("without_file_indirect", "CSR_SIREG", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            "#endif",
            "csrw CSR_VSISELECT, x0",
            "#if __riscv_xlen == 64",
            f"csrw CSR_HSTATEEN0, {saved_hstateen}",
            "#else",
            f"csrw CSR_HSTATEEN0H, {saved_hstateen}",
            "#endif",
            *_finish(failure),
            "#endif",
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_aia_wfi(test_data: TestData) -> TestChunk:
    cp = "cp_s_aia_wfi"
    chunk = test_data.begin_test_chunk(split_name="s_aia_wfi")
    regs = test_data.int_regs.get_registers(3)
    failure, write, actual = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    def wfi_case(name: str, set_int: list[str], clr_int: list[str], bit: int) -> list[str]:
        return [
            test_data.add_testcase(name, cp, _CG),
            *set_int,
            f"LI({write}, {bit:#x})",
            f"csrw CSR_SIE, {write}",
            "csrc sstatus, 2",
            "wfi",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"bnez {actual}, 1f",
            *_record_failure(failure, "ssaia_s_wfi_str"),
            "1:",
            *clr_int,
            "csrw CSR_SIE, x0",
        ]

    # Software interrupt stays pending in sip.
    code.extend(
        wfi_case(
            "ssi",
            [f"LI({write}, 0x2)", f"csrs CSR_SIP, {write}"],
            [f"LI({write}, 0x2)", f"csrc CSR_SIP, {write}"],
            0x2,
        )
    )
    # Timer interrupt is raised through mip because sip.STIP is read-only.
    code.extend(
        wfi_case(
            "sti",
            [f"LI({write}, 0x20)", tsbi_call(f"csrs mip, {write}")],
            [f"LI({write}, 0x20)", tsbi_call(f"csrc mip, {write}")],
            0x20,
        )
    )
    code.extend(["csrw CSR_SIE, x0", "csrw CSR_SIP, x0", *_finish(failure)])
    chunk.data_strings.append(f'ssaia_s_wfi_str: .string "cg: {_CG}; cp: {cp}; WFI lost the candidate"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _select_guest_file(gei: int, scratch: str) -> list[str]:
    return [
        f"LI({scratch}, HSTATUS_VGEIN)",
        f"csrc CSR_HSTATUS, {scratch}",
        f"LI({scratch}, {gei << 12:#x})",
        f"csrs CSR_HSTATUS, {scratch}",
    ]


def _check_guest_pending(mask: int, pending: int, timeout: str, actual: str, expected: str) -> list[str]:
    return [
        f"LI({expected}, {pending})",
        f"LI_FIXED_LEN({timeout}, RVMODEL_INTERRUPT_LATENCY)",
        "2:",
        f"csrr {actual}, CSR_HGEIP",
        f"andi {actual}, {actual}, {mask}",
        f"beq {actual}, {expected}, 1f",
        f"addi {timeout}, {timeout}, -1",
        f"bnez {timeout}, 2b",
        "1:",
    ]


def _vs_guest_external_input(test_data: TestData) -> TestChunk:
    cp = "cp_vs_guest_external_input"
    chunk = test_data.begin_test_chunk(split_name="vs_guest_external")
    regs = test_data.int_regs.get_registers(5)
    failure, timeout, actual, expected, saved_hstatus = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc sstatus, 2",
            f"csrr {saved_hstatus}, CSR_HSTATUS",
            "#ifdef RVTEST_SGEI_INTR_IMPL",
        ]
    )

    def check_pending(name: str, pending: int) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        message = f"{test_data.current_testcase_label}_failure_str"
        chunk.data_strings.append(f'{message}: .string "cg: {_CG}; cp: {cp}; {name} hgeip mismatch"')
        return [
            testcase,
            *_check_guest_pending(0x6, pending, timeout, actual, expected),
            f"beq {actual}, {expected}, 1f",
            *_record_failure(failure, message),
            "1:",
        ]

    for gei in (1, 2):
        if gei == 2:
            code.append("#if UDB_NUM_EXTERNAL_GUEST_INTERRUPTS > 1")
        code.extend(
            [
                *_select_guest_file(gei, timeout),
                f"RVTEST_SET_GUEST_EXT_INT_S({gei})",
                *check_pending(f"assert_{gei}", 1 << gei),
                "#if UDB_NUM_EXTERNAL_GUEST_INTERRUPTS > 1",
                *_select_guest_file(3 - gei, timeout),
                *check_pending(f"assert_{gei}_other_file_selected", 1 << gei),
                "#endif",
                f"RVTEST_CLR_GUEST_EXT_INT_S({gei})",
                *check_pending(f"withdraw_{gei}", 0),
            ]
        )
        if gei == 2:
            code.append("#endif")

    code.extend(
        [
            "#if UDB_NUM_EXTERNAL_GUEST_INTERRUPTS > 1",
            "RVTEST_SET_GUEST_EXT_INT_S(1)",
            "RVTEST_SET_GUEST_EXT_INT_S(2)",
            *_select_guest_file(1, timeout),
            *check_pending("both_files_select_1", 0x6),
            *_select_guest_file(2, timeout),
            *check_pending("both_files_select_2", 0x6),
            "RVTEST_CLR_GUEST_EXT_INT_S(1)",
            "RVTEST_CLR_GUEST_EXT_INT_S(2)",
            *check_pending("both_files_withdraw", 0),
            "#endif",
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            "#endif",
            *_finish(failure),
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_guest_file_access(test_data: TestData) -> TestChunk:
    cp = "cp_s_guest_file_access"
    chunk = test_data.begin_test_chunk(split_name="s_guest_file")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, before, after, saved_hstatus = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(8)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc sstatus, 2",
            f"csrr {saved_hstatus}, CSR_HSTATUS",
        ]
    )

    def trap_case(name: str, insn: str, cause: str | None = None) -> list[str]:
        body = [
            test_data.add_testcase(name, cp, _CG),
            f"LA({before}, rvtest_trap_count)",
            f"LREG {before}, 0({before})",
            insn,
            f"LA({after}, rvtest_trap_count)",
            f"LREG {after}, 0({after})",
        ]
        if cause is None:
            body.append(f"beq {after}, {before}, 2f")
        else:
            body.extend(
                [
                    f"addi {before}, {before}, 1",
                    f"bne {after}, {before}, 1f",
                    f"LA({after}, saved_xcause)",
                    f"LREG {after}, 0({after})",
                    f"LI({before}, {cause})",
                    f"beq {after}, {before}, 2f",
                    "1:",
                ]
            )
        body.extend(
            [
                *_record_failure(failure, f"ssaia_s_guest_file_{name}_str"),
                "2:",
            ]
        )
        return body

    def check_invalid(suffix: str) -> list[str]:
        illegal = "CAUSE_ILLEGAL_INSTRUCTION"
        virtual = "CAUSE_VIRTUAL_INSTRUCTION"
        return [
            *trap_case(f"vsireg_{suffix}", f"csrr {actual}, CSR_VSIREG", illegal),
            *trap_case(f"vstopei_{suffix}", f"csrr {actual}, CSR_VSTOPEI", illegal),
            "RVTEST_TSBI_GOTO_VSMODE",
            *trap_case(f"sireg_{suffix}", f"csrr {actual}, CSR_SIREG", virtual),
            *trap_case(f"stopei_{suffix}", f"csrr {actual}, CSR_STOPEI", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
        ]

    # VGEIN=0: the external selector is programmable but has no file.
    code.extend(
        [
            f"LI({write}, HSTATUS_VGEIN)",
            f"csrc CSR_HSTATUS, {write}",
            f"LI({write}, 0x70)",
            f"csrw CSR_VSISELECT, {write}",
            f"csrr {actual}, CSR_VSISELECT",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_s_guest_file_sel_str"),
            "1:",
        ]
    )
    code.extend(check_invalid("invalid"))
    code.extend(
        [
            "#if defined(UDB_NUM_EXTERNAL_GUEST_INTERRUPTS) && UDB_NUM_EXTERNAL_GUEST_INTERRUPTS < 63",
            *_select_guest_file(63, write),
            f"csrr {actual}, CSR_HSTATUS",
            f"srli {actual}, {actual}, 12",
            f"andi {actual}, {actual}, 63",
            f"LI({write}, UDB_NUM_EXTERNAL_GUEST_INTERRUPTS)",
            f"bleu {actual}, {write}, .Linvalid_vgein_done",
            *check_invalid("invalid_nonzero"),
            ".Linvalid_vgein_done:",
            "#endif",
        ]
    )

    code.append("#ifdef RVTEST_SGEI_INTR_IMPL")
    # VGEIN=1: the same accesses reach guest file 1.
    code.extend(
        [
            *_select_guest_file(1, write),
            f"LI({write}, 0x70)",
            f"csrw CSR_VSISELECT, {write}",
        ]
    )
    code.extend(trap_case("vsireg_valid", f"csrr {actual}, CSR_VSIREG"))
    code.extend(trap_case("vstopei_valid", f"csrr {actual}, CSR_VSTOPEI"))
    code.extend(
        [
            "RVTEST_TSBI_GOTO_VSMODE",
            *trap_case("sireg_valid", f"csrr {actual}, CSR_SIREG"),
            *trap_case("stopei_valid", f"csrr {actual}, CSR_STOPEI"),
            "RVTEST_TSBI_GOTO_SMODE",
        ]
    )

    selector, pending_bit = before, after

    def check_file(name: str, indirect: str, topei: str, active: bool) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        message = f"{test_data.current_testcase_label}_failure_str"
        chunk.data_strings.append(f'{message}: .string "cg: {_CG}; cp: {cp}; {name} selected the wrong file"')
        expected_pending = pending_bit if active else "x0"
        return [
            testcase,
            f"LI({actual}, {0 if active else -1})",
            f"csrr {actual}, {topei}",
            f"{'beqz' if active else 'bnez'} {actual}, 1f",
            f"not {actual}, {expected_pending}",
            f"csrr {actual}, {indirect}",
            f"and {actual}, {actual}, {pending_bit}",
            f"beq {actual}, {expected_pending}, 2f",
            "1:",
            *_record_failure(failure, message),
            "2:",
        ]

    code.extend(["#if UDB_NUM_EXTERNAL_GUEST_INTERRUPTS > 1", "csrw CSR_VSIE, x0"])
    for file in (1, 2):
        message = f"ssaia_s_guest_file_{file}_fixture_str"
        chunk.data_strings.append(f'{message}: .string "cg: {_CG}; cp: {cp}; guest file {file} pending mismatch"')
        code.extend(
            [
                f"RVTEST_SET_GUEST_EXT_INT_S({file})",
                *_check_guest_pending(0x6, 1 << file, write, actual, before),
                f"bne {actual}, {before}, 2f",
                *_select_guest_file(file, write),
                f"mv {actual}, x0",
                f"csrr {actual}, CSR_VSTOPEI",
                f"bnez {actual}, 1f",
                "2:",
                *_record_failure(failure, message),
                f"j .Lclear_guest_file_{file}",
                "1:",
                # Derive the EIP selector and bit from the identity supplied by the fixture.
                f"srli {actual}, {actual}, 16",
                f"srli {selector}, {actual}, 5",
                "#if __riscv_xlen == 64",
                f"andi {selector}, {selector}, -2",
                "#endif",
                f"addi {selector}, {selector}, 0x80",
                f"LI({pending_bit}, 1)",
                f"sll {pending_bit}, {pending_bit}, {actual}",
            ]
        )
        for selected in (1, 2):
            code.extend(
                [
                    *_select_guest_file(selected, write),
                    f"csrw CSR_VSISELECT, {selector}",
                    *check_file(f"hs_pending_{file}_select_{selected}", "CSR_VSIREG", "CSR_VSTOPEI", file == selected),
                    "RVTEST_TSBI_GOTO_VSMODE",
                    f"csrw CSR_SISELECT, {selector}",
                    *check_file(f"vs_pending_{file}_select_{selected}", "CSR_SIREG", "CSR_STOPEI", file == selected),
                    "RVTEST_TSBI_GOTO_SMODE",
                ]
            )
        code.extend(
            [
                f".Lclear_guest_file_{file}:",
                f"RVTEST_CLR_GUEST_EXT_INT_S({file})",
                *_check_guest_pending(0x6, 0, write, actual, before),
                f"beqz {actual}, 1f",
                *_record_failure(failure, message),
                "1:",
            ]
        )
    code.extend(["#endif", "#endif"])

    code.extend(
        [
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            "csrw CSR_VSISELECT, x0",
            *_finish(failure),
        ]
    )
    for guest_name in (
        "vsireg_invalid",
        "vstopei_invalid",
        "sireg_invalid",
        "stopei_invalid",
        "vsireg_invalid_nonzero",
        "vstopei_invalid_nonzero",
        "sireg_invalid_nonzero",
        "stopei_invalid_nonzero",
        "vsireg_valid",
        "vstopei_valid",
        "sireg_valid",
        "stopei_valid",
    ):
        chunk.data_strings.append(
            f'ssaia_s_guest_file_{guest_name}_str: .string "cg: {_CG}; cp: {cp}; {guest_name} mismatch"'
        )
    chunk.data_strings.append(
        f'ssaia_s_guest_file_sel_str: .string "cg: {_CG}; cp: {cp}; vsiselect external window not programmable"'
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_guest_csr_access(test_data: TestData) -> TestChunk:
    cp = "cp_s_guest_csr_access"
    chunk = test_data.begin_test_chunk(split_name="s_guest_csr")
    regs = test_data.int_regs.get_registers(4)
    failure, write, before, after = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(26)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    def trap_case(name: str, csr: str, cause: str) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        return [
            testcase,
            f"LA({before}, rvtest_trap_count)",
            f"LREG {before}, 0({before})",
            f"csrr {after}, {csr}",
            f"LA({after}, rvtest_trap_count)",
            f"LREG {after}, 0({after})",
            f"addi {before}, {before}, 1",
            f"bne {after}, {before}, 1f",
            f"LA({after}, saved_xcause)",
            f"LREG {after}, 0({after})",
            f"LI({before}, {cause})",
            f"beq {after}, {before}, 2f",
            "1:",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "2:",
        ]

    illegal = "CAUSE_ILLEGAL_INSTRUCTION"
    virtual = "CAUSE_VIRTUAL_INSTRUCTION"
    code.extend(
        [
            f"LI({write}, 0x30)",
            f"csrw CSR_VSISELECT, {write}",
            *trap_case("host_vsireg_iprio", "CSR_VSIREG", illegal),
            "RVTEST_TSBI_GOTO_VSMODE",
            *trap_case("guest_sireg_iprio", "CSR_SIREG", virtual),
            *trap_case("guest_vsireg_direct", "CSR_VSIREG", virtual),
            *trap_case("guest_vstopi_direct", "CSR_VSTOPI", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            f"LI({write}, 0x70)",
            f"csrw CSR_VSISELECT, {write}",
            "RVTEST_TSBI_GOTO_VUMODE",
            *trap_case("vu_sireg_ext", "CSR_SIREG", virtual),
            *trap_case("vu_vsireg_direct", "CSR_VSIREG", virtual),
            "RVTEST_TSBI_GOTO_SMODE",
            "#ifdef SSCSRIND_SUPPORTED",
        ]
    )
    for selector in (0x30, 0x70):
        code.extend([f"LI({write}, {selector:#x})", f"csrw CSR_VSISELECT, {write}"])
        for alias in range(2, 7):
            code.extend(trap_case(f"host_vsireg{alias}_{selector:02x}", f"CSR_VSIREG{alias}", illegal))
        code.append("RVTEST_TSBI_GOTO_VSMODE")
        for alias in range(2, 7):
            code.extend(trap_case(f"guest_sireg{alias}_{selector:02x}", f"CSR_SIREG{alias}", virtual))
        code.append("RVTEST_TSBI_GOTO_SMODE")

    code.extend(["#endif", "csrw CSR_VSISELECT, x0", *_finish(failure)])
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_virtual_route(test_data: TestData) -> TestChunk:
    cp = "cp_vs_virtual_route"
    chunk = test_data.begin_test_chunk(split_name="vs_virtual_route")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, saved_hideleg, saved_hvien, saved_hvip = (f"x{reg}" for reg in regs)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc sstatus, 2",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"csrr {saved_hvien}, CSR_HVIEN",
            f"csrr {saved_hvip}, CSR_HVIP",
        ]
    )

    for ident in (13, 20):
        bit = 1 << ident
        # (hideleg,hvien)=(0,0): vsip and vsie are read-only zero.
        code.append(test_data.add_testcase(f"id{ident}_route_00", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrc CSR_HIDELEG, {write}",
                f"csrc CSR_HVIEN, {write}",
                "csrw CSR_HVIP, x0",
                "csrw CSR_VSIP, x0",
                "csrw CSR_VSIE, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_HVIP, {write}",
                f"csrs CSR_VSIP, {write}",
                f"csrr {actual}, CSR_VSIP",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 1f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_00_str"),
                "1:",
                f"csrs CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSIE",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, 2f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_00_str"),
                "2:",
            ]
        )

        # (0,1): vsip aliases hvip and vsie is independent.
        code.append(test_data.add_testcase(f"id{ident}_route_01", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrc CSR_HIDELEG, {write}",
                f"csrs CSR_HVIEN, {write}",
                f"csrr {actual}, CSR_HVIEN",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, id{ident}_route_01_done",
                "csrw CSR_HVIP, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_HVIP, {write}",
                f"csrr {actual}, CSR_VSIP",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 1f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_01_str"),
                "1:",
                "csrw CSR_VSIE, x0",
                f"LI({write}, {bit:#x})",
                f"csrw CSR_VSIE, {write}",
                f"csrr {actual}, CSR_VSIE",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_01_str"),
                "2:",
                f"id{ident}_route_01_done:",
            ]
        )

        # hideleg=1: vsip and vsie alias sip and sie.
        code.append(test_data.add_testcase(f"id{ident}_route_1x", cp, _CG))
        code.extend(
            [
                f"LI({write}, {bit:#x})",
                f"csrs CSR_HIDELEG, {write}",
                f"csrc CSR_HVIEN, {write}",
                f"csrr {actual}, CSR_HIDELEG",
                f"and {actual}, {actual}, {write}",
                f"beqz {actual}, id{ident}_route_1x_done",
                # The sip alias must itself be writable for this route.
                f"csrs CSR_SIP, {write}",
                f"csrr {actual}, CSR_SIP",
                f"and {actual}, {actual}, {write}",
                f"csrc CSR_SIP, {write}",
                f"beqz {actual}, id{ident}_route_1x_done",
                "csrw CSR_VSIP, x0",
                f"LI({write}, {bit:#x})",
                f"csrs CSR_VSIP, {write}",
                f"csrr {actual}, CSR_VSIP",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 1f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_1x_str"),
                "1:",
                tsbi_call("csrw mie, x0"),
                f"LI({write}, {bit:#x})",
                tsbi_call(f"csrs mie, {write}"),
                f"csrr {actual}, CSR_VSIE",
                f"and {actual}, {actual}, {write}",
                f"beq {actual}, {write}, 2f",
                *_record_failure(failure, f"ssaia_vs_route_id{ident}_1x_str"),
                "2:",
                f"id{ident}_route_1x_done:",
            ]
        )

    code.extend(
        [
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            f"csrw CSR_HVIEN, {saved_hvien}",
            f"csrw CSR_HVIP, {saved_hvip}",
            "csrw CSR_VSIE, x0",
            "csrw CSR_VSIP, x0",
            tsbi_call("csrw mie, x0"),
            *_finish(failure),
        ]
    )
    for ident in (13, 20):
        for route in ("00", "01", "1x"):
            chunk.data_strings.append(
                f'ssaia_vs_route_id{ident}_{route}_str: .string "cg: {_CG}; cp: {cp}; route {route} mismatch"'
            )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_topi_trap(test_data: TestData) -> TestChunk:
    cp = "cp_s_topi_trap"
    chunk = test_data.begin_test_chunk(split_name="s_topi_trap")
    regs = test_data.int_regs.get_registers(4)
    failure, write, actual, expected = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2)
    code = chunk.code
    code.extend([f"mv {failure}, x0", "csrc sstatus, 2"])

    # S-mode with SIE=1: scause must match the sampled stopi IID.
    code.append(test_data.add_testcase("s_sie1", cp, _CG))
    code.extend(
        [
            "csrw CSR_SIP, x0",
            f"LI({write}, 0x2)",
            f"csrs CSR_SIP, {write}",
            f"csrw CSR_SIE, {write}",
            "csrc sstatus, 2",
            f"csrr {expected}, CSR_STOPI",
            f"srli {expected}, {expected}, 16",
            f"LI({write}, 0xfff)",
            f"and {expected}, {expected}, {write}",
            "csrs sstatus, 2",
            "nop",
            "csrc sstatus, 2",
            f"csrr {actual}, CSR_SCAUSE",
            f"bltz {actual}, 1f",
            *_record_failure(failure, "ssaia_s_topi_trap_int_str"),
            "1:",
            f"LI({write}, 0xfff)",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {expected}, 2f",
            *_record_failure(failure, "ssaia_s_topi_trap_iid_str"),
            "2:",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
        ]
    )
    code.extend(_finish(failure))
    chunk.data_strings.extend(
        [
            f'ssaia_s_topi_trap_int_str: .string "cg: {_CG}; cp: {cp}; scause is not an interrupt"',
            f'ssaia_s_topi_trap_iid_str: .string "cg: {_CG}; cp: {cp}; scause does not match stopi"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_topi_trap(test_data: TestData) -> TestChunk:
    cp = "cp_vs_topi_trap"
    chunk = test_data.begin_test_chunk(split_name="vs_topi_trap")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, expected, saved_hvip, saved_hideleg = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2)
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            f"csrr {saved_hvip}, CSR_HVIP",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            "csrw CSR_HVIP, x0",
            f"LI({write}, 0x4)",
            f"csrs CSR_HIDELEG, {write}",
            f"csrs CSR_HVIP, {write}",
            f"LI({write}, 0x2)",
            f"csrw CSR_VSIE, {write}",
            "RVTEST_TSBI_GOTO_VSMODE",
            "csrc sstatus, 2",
            f"csrr {expected}, CSR_STOPI",
            f"srli {expected}, {expected}, 16",
            f"LI({write}, 0xfff)",
            f"and {expected}, {expected}, {write}",
            "csrs sstatus, 2",
            "nop",
            "csrc sstatus, 2",
            f"csrr {actual}, CSR_SCAUSE",
            f"bltz {actual}, 1f",
            *_record_failure(failure, "ssaia_vs_topi_trap_int_str"),
            "1:",
            f"LI({write}, 0xfff)",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {expected}, 2f",
            *_record_failure(failure, "ssaia_vs_topi_trap_iid_str"),
            "2:",
            "csrw CSR_SIE, x0",
            "RVTEST_TSBI_GOTO_SMODE",
            "csrw CSR_VSIE, x0",
            f"csrw CSR_HVIP, {saved_hvip}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.extend(
        [
            f'ssaia_vs_topi_trap_int_str: .string "cg: {_CG}; cp: {cp}; vscause is not an interrupt"',
            f'ssaia_vs_topi_trap_iid_str: .string "cg: {_CG}; cp: {cp}; vscause does not match vstopi"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_local_pending(test_data: TestData) -> TestChunk:
    cp = "cp_vs_local_pending"
    chunk = test_data.begin_test_chunk(split_name="vs_local_pending")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, saved_mideleg, saved_hideleg, saved_mvien = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(4)
    code = chunk.code
    bit = 1 << 13
    code.extend(
        [
            f"mv {failure}, x0",
            "csrc sstatus, 2",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"csrr {saved_mvien}, CSR_MVIEN",
        ]
    )
    code.append("#ifdef SSCOFPMF_SUPPORTED")
    code.extend(
        [
            "RVTEST_TSBI_GOTO_MMODE",
            f"csrr {saved_mideleg}, CSR_MIDELEG",
            f"LI({write}, {bit:#x})",
            f"csrs CSR_MIDELEG, {write}",
            "RVTEST_TSBI_GOTO_SMODE",
            f"LI({write}, {bit:#x})",
            f"csrs CSR_HIDELEG, {write}",
            f"csrr {actual}, CSR_HIDELEG",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, vs_local_done",
            test_data.add_testcase("delegated_lcofip", cp, _CG),
            f"LI({write}, {bit:#x})",
            tsbi_call(f"csrs mip, {write}"),
            f"LI({write}, {bit:#x})",
            f"csrw CSR_SIE, {write}",
            "csrc sstatus, 2",
            "RVTEST_TSBI_GOTO_VSMODE",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"beq {actual}, {write}, 1f",
            *_record_failure(failure, "ssaia_vs_local_pending_str"),
            "1:",
            f"LI({write}, {bit:#x})",
            f"csrc CSR_SIP, {write}",
            f"csrr {actual}, CSR_SIP",
            f"and {actual}, {actual}, {write}",
            f"beqz {actual}, 2f",
            *_record_failure(failure, "ssaia_vs_local_pending_str"),
            "2:",
            "RVTEST_TSBI_GOTO_SMODE",
            "vs_local_done:",
            "RVTEST_TSBI_GOTO_MMODE",
            f"csrw CSR_MIDELEG, {saved_mideleg}",
            "RVTEST_TSBI_GOTO_SMODE",
        ]
    )
    code.append("#endif")
    code.extend(
        [
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            f"csrw CSR_MVIEN, {saved_mvien}",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(f'ssaia_vs_local_pending_str: .string "cg: {_CG}; cp: {cp}; vsip local pending mismatch"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "Ssaia"],
    march_extensions=["S", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE"],
    needs_signature=False,
)
def make_ssaia_supervisor(test_data: TestData) -> list[TestChunk]:
    return [
        _s_topi(test_data),
        _s_iprio(test_data),
        _s_high_half(test_data),
        _s_local_pending(test_data),
        _s_indirect_select(test_data),
        _s_aia_wfi(test_data),
        _s_topi_trap(test_data),
    ]


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "Smaia", "Ssaia"],
    march_extensions=["S", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE"],
    needs_signature=False,
)
def make_ssaia_supervisor_injected_sei(test_data: TestData) -> list[TestChunk]:
    return [_s_topi_virtual_sei(test_data)]


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "H", "Ssaia"],
    march_extensions=["S", "H", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE"],
    needs_signature=False,
)
def make_ssaia(test_data: TestData) -> list[TestChunk]:
    """Check architectural results directly until Sail implements these CSRs."""
    return [
        _hvictl_fields(test_data),
        _hvictl_pending_isolation(test_data),
        _vstopi_injection(test_data),
        _vstopi_regular(test_data),
        _vstopi_external(test_data),
        _vstopi_encoding(test_data),
        _vstopi_arbitration(test_data),
        _hvictl_vti_access(test_data),
        _vs_virtual_capabilities(test_data),
        _vs_iprio(test_data),
        _s_aia_stateen(test_data),
        _vs_guest_external_input(test_data),
        _s_guest_file_access(test_data),
        _s_guest_csr_access(test_data),
        _vs_virtual_route(test_data),
        _vs_topi_trap(test_data),
        _vs_local_pending(test_data),
        _vstopi_external_guest(test_data),
        _vstopi_access(test_data),
        _vstopi_wfi(test_data),
        _vstopi_guest_arbitration(test_data),
    ]


def _vstopi_guest_arbitration(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_arbitration"
    chunk = test_data.begin_test_chunk(split_name="vs_guest_arbitration")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, expected, saved_hstatus, saved_hideleg = (f"x{reg}" for reg in regs)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_guest_eie: .zero REGWIDTH"])
    code = chunk.code
    code.extend(
        [
            "#ifdef RVTEST_SGEI_INTR_IMPL",
            f"mv {failure}, x0",
            f"csrr {saved_hstatus}, CSR_HSTATUS",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            *_select_guest_file(1, write),
            "RVTEST_CLR_GUEST_EXT_INT_S(1)",
            # Identity 8 leaves room on both sides of the SEI priority.
            f"LI({write}, 0xc0)",
            f"csrw CSR_VSISELECT, {write}",
            f"LI({write}, 0x100)",
            f"csrrs {actual}, CSR_VSIREG, {write}",
            f"LA({write}, rvtest_aia_guest_eie)",
            f"SREG {actual}, 0({write})",
            f"LI({write}, 0x80)",
            f"csrw CSR_VSISELECT, {write}",
            f"LI({write}, 0x100)",
            f"csrs CSR_VSIREG, {write}",
            *_check_guest_pending(0x2, 0x2, write, actual, expected),
            f"bne {actual}, {expected}, .Larbitration_fixture_failed",
            f"csrr {actual}, CSR_VSTOPEI",
            f"LI({write}, 0x80008)",
            f"bne {actual}, {write}, .Larbitration_fixture_failed",
            f"LI({write}, 0x404)",
            f"csrs CSR_HIDELEG, {write}",
            f"LI({write}, 0x200)",
            f"csrw CSR_VSIE, {write}",
            "csrw CSR_HVIP, x0",
        ]
    )

    def compare(name: str, hvictl: int, iid: int, priority: int) -> list[str]:
        testcase = test_data.add_testcase(name, cp, _CG)
        return [
            testcase,
            f"LI({write}, {hvictl:#x})",
            f"csrw CSR_HVICTL, {write}",
            f"csrr {actual}, CSR_VSTOPEI",
            f"csrr {actual}, CSR_VSTOPI",
            f"LI({expected}, {((iid << 16) | priority):#x})",
            f"beq {actual}, {expected}, 1f",
            *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
            "1:",
        ]

    for name, priority, dpr, iid in (
        ("injected_better", 7, 1, 3),
        ("injected_worse", 9, 0, 9),
        ("injected_tie_above_sei", 8, 0, 3),
        ("injected_tie_below_sei", 8, 1, 9),
    ):
        for ipriom in (0, 1):
            hvictl = 0x40030000 | (dpr << 9) | (ipriom << 8) | priority
            winning_priority = priority if iid == 3 else 8
            code.extend(compare(f"{name}_ipriom{ipriom}", hvictl, iid, winning_priority if ipriom else 1))

    code.extend(
        [
            f"LI({write}, 0x202)",
            f"csrw CSR_VSIE, {write}",
            "csrs CSR_HVIP, 4",
            f"LI({write}, 0x700)",
            f"csrw CSR_HVIPRIO1, {write}",
            f"csrr {actual}, CSR_HVIPRIO1",
            f"beqz {actual}, .Larbitration_done",
        ]
    )
    for name, priority, iid in (("regular_better", 7, 1), ("regular_tie", 8, 9), ("regular_worse", 9, 9)):
        code.extend([f"LI({write}, {priority << 8:#x})", f"csrw CSR_HVIPRIO1, {write}"])
        code.extend(compare(name, 0x100, iid, priority if iid == 1 else 8))

    code.extend(
        [
            "j .Larbitration_done",
            ".Larbitration_fixture_failed:",
            *_record_failure(failure, "ssaia_arbitration_fixture_str"),
            ".Larbitration_done:",
            "csrw CSR_VSIE, x0",
            "csrw CSR_HVIP, x0",
            "csrw CSR_HVICTL, x0",
            "csrw CSR_HVIPRIO1, x0",
            f"LI({write}, 0x80)",
            f"csrw CSR_VSISELECT, {write}",
            f"LI({write}, 0x100)",
            f"csrc CSR_VSIREG, {write}",
            f"LI({write}, 0xc0)",
            f"csrw CSR_VSISELECT, {write}",
            f"LA({write}, rvtest_aia_guest_eie)",
            f"LREG {actual}, 0({write})",
            f"csrw CSR_VSIREG, {actual}",
            "csrw CSR_VSISELECT, x0",
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
            "#endif",
        ]
    )
    chunk.data_strings.append(f'ssaia_arbitration_fixture_str: .string "cg: {_CG}; cp: {cp}; guest SEI setup failed"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vstopi_access(test_data: TestData) -> TestChunk:
    cp = "cp_vstopi_encoding"
    chunk = test_data.begin_test_chunk(split_name="vs_topi_access")
    regs = test_data.int_regs.get_registers(6)
    failure, value, expected, actual, before, after = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2)
    chunk.code.extend([f"mv {failure}, x0", "csrw CSR_VSIE, x0", "csrc CSR_VSSTATUS, 2"])
    for name, hvictl, expected_value in (
        ("no_candidate", 0x40090100, 0),
        ("injected", 0x40030107, 0x30007),
    ):
        chunk.code.extend(
            [
                test_data.add_testcase(f"{name}_alias", cp, _CG),
                f"LI({value}, {hvictl:#x})",
                f"csrw CSR_HVICTL, {value}",
                f"csrr {expected}, CSR_VSTOPI",
                f"LI({value}, {expected_value:#x})",
                f"beq {expected}, {value}, 1f",
                *_record_failure(failure, "ssaia_vstopi_view_str"),
                "1:",
                "RVTEST_TSBI_GOTO_VSMODE",
                f"csrr {actual}, CSR_STOPI",
                f"beq {actual}, {expected}, 1f",
                *_record_failure(failure, "ssaia_vstopi_view_str"),
                "1:",
                "RVTEST_TSBI_GOTO_SMODE",
            ]
        )
    for guest, csr in ((False, "CSR_VSTOPI"), (True, "CSR_STOPI")):
        if guest:
            chunk.code.append("RVTEST_TSBI_GOTO_VSMODE")
        chunk.code.extend(
            [
                test_data.add_testcase("write_vs" if guest else "write_hs", cp, _CG),
                f"LA({before}, rvtest_trap_count)",
                f"LREG {before}, 0({before})",
                f"csrw {csr}, x0",
                f"LA({after}, rvtest_trap_count)",
                f"LREG {after}, 0({after})",
                f"addi {before}, {before}, 1",
                f"bne {before}, {after}, 1f",
                f"LA({after}, saved_xcause)",
                f"LREG {after}, 0({after})",
                f"LI({value}, CAUSE_ILLEGAL_INSTRUCTION)",
                f"beq {after}, {value}, 2f",
                "1:",
                *_record_failure(failure, "ssaia_vstopi_read_only_str"),
                "2:",
            ]
        )
        if guest:
            chunk.code.append("RVTEST_TSBI_GOTO_SMODE")
    chunk.code.extend(["csrw CSR_HVICTL, x0", *_finish(failure)])
    chunk.data_strings.extend(
        [
            f'ssaia_vstopi_view_str: .string "cg: {_CG}; cp: {cp}; incorrect VS top-interrupt readback"',
            f'ssaia_vstopi_read_only_str: .string "cg: {_CG}; cp: {cp}; write did not raise illegal instruction"',
        ]
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vstopi_wfi(test_data: TestData) -> TestChunk:
    cp = "cp_s_aia_wfi"
    chunk = test_data.begin_test_chunk(split_name="vs_candidate_wfi")
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, before, saved_hstatus = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(0)
    chunk.code.extend(
        [
            f"mv {failure}, x0",
            f"csrr {saved_hstatus}, CSR_HSTATUS",
            f"LI({write}, HSTATUS_VTW)",
            f"csrc CSR_HSTATUS, {write}",
            "RVTEST_TSBI_CSR_CLEAR(CSR_MSTATUS, MSTATUS_TW)",
            "csrw CSR_SIE, x0",
            "csrw CSR_VSIE, x0",
            "csrc CSR_VSSTATUS, 2",
            f"LI({write}, 0x40030107)",
            f"csrw CSR_HVICTL, {write}",
        ]
    )
    for mode, csr in (("hs", "CSR_VSTOPI"), ("vs", "CSR_STOPI")):
        if mode == "vs":
            chunk.code.append("RVTEST_TSBI_GOTO_VSMODE")
        chunk.code.extend(
            [
                test_data.add_testcase(f"{mode}_vs_candidate", cp, _CG),
                f"csrr {before}, {csr}",
                f"LI({write}, 0x30007)",
                f"bne {before}, {write}, 1f",
                "wfi",
                f"csrr {actual}, {csr}",
                f"beq {actual}, {before}, 2f",
                "1:",
                *_record_failure(failure, f"{test_data.current_testcase_label}_str"),
                "2:",
            ]
        )
        if mode == "vs":
            chunk.code.append("RVTEST_TSBI_GOTO_SMODE")
    chunk.code.extend(
        [
            "csrw CSR_HVICTL, x0",
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            f"LA({write}, rvtest_trap_count)",
            f"LREG {actual}, 0({write})",
            f"beqz {actual}, 1f",
            *_record_failure(failure, "ssaia_vstopi_wfi_trap_str"),
            "1:",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(f'ssaia_vstopi_wfi_trap_str: .string "cg: {_CG}; cp: {cp}; WFI trapped"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _s_topi_trap_from_lower(test_data: TestData, competing: bool) -> TestChunk:
    cp = "cp_s_topi_trap"
    mode = "vs" if competing else "u"
    split = f"s_trap_from_{mode}"
    chunk = test_data.begin_test_chunk(split_name=split)
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, topi, saved_hideleg = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(2 if competing else 1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_trap_topi: .zero REGWIDTH"])
    chunk.code.extend(
        [
            test_data.add_testcase(split, cp, _CG),
            f"mv {failure}, x0",
            "csrc CSR_SSTATUS, 2",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            "csrw CSR_SIP, x0",
            "csrw CSR_SIE, x0",
        ]
    )
    if competing:
        chunk.code.extend(
            [
                "csrw CSR_HVICTL, x0",
                f"LI({write}, 4)",
                f"csrs CSR_HIDELEG, {write}",
                f"csrw CSR_HVIP, {write}",
                f"LI({write}, 2)",
                f"csrw CSR_VSIE, {write}",
                "csrs CSR_VSSTATUS, 2",
                f"csrr {actual}, CSR_VSTOPI",
                f"beqz {actual}, .Ls_topi_mismatch",
            ]
        )
    prior_status = "(SSTATUS_SPP << 13) | (1 << 28)" if competing else "0"
    chunk.code.extend(
        [
            "csrs CSR_SIP, 2",
            "csrs CSR_SIE, 2",
            f"csrr {topi}, CSR_STOPI",
            f"RVTEST_TSBI_GOTO_{mode.upper()}MODE",
            "RVTEST_TSBI_GOTO_SMODE",
            *check_topi_trap(
                topi,
                write,
                actual,
                "SMODE_SIG",
                "((SSTATUS_SPP | SSTATUS_SPIE) << 13) | (1 << 28)",
                prior_status,
                ".Ls_topi_mismatch",
            ),
            "j .Ls_topi_done",
            ".Ls_topi_mismatch:",
            f"LA({failure}, ssaia_s_topi_from_lower_str)",
            ".Ls_topi_done:",
            "csrw CSR_SIE, x0",
            "csrw CSR_SIP, x0",
            "csrw CSR_VSIE, x0",
            "csrw CSR_HVIP, x0",
            "csrc CSR_VSSTATUS, 2",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(
        f'ssaia_s_topi_from_lower_str: .string "cg: {_CG}; cp: {cp}; incorrect HS trap from {mode.upper()}-mode"'
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "H", "Ssaia"],
    march_extensions=["S", "H", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE", "#define RVTEST_CAPTURE_AIA_TOPI S"],
    needs_signature=False,
)
def make_ssaia_trap_from_lower(test_data: TestData) -> list[TestChunk]:
    return [_s_topi_trap_from_lower(test_data, competing) for competing in (False, True)]


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "H", "Ssaia"],
    march_extensions=["S", "H", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE", "#define RVTEST_CAPTURE_AIA_TOPI V"],
    needs_signature=False,
)
def make_ssaia_trap_from_vu(test_data: TestData) -> list[TestChunk]:
    return [_vs_trap_from_vu(test_data), _vs_trap_guest_external(test_data)]


def _vs_trap_from_vu(test_data: TestData) -> TestChunk:
    cp = "cp_vs_topi_trap"
    chunk = test_data.begin_test_chunk(split_name="vs_trap_from_vu")
    regs = test_data.int_regs.get_registers(5)
    failure, write, actual, topi, saved_hideleg = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_trap_topi: .zero REGWIDTH"])
    chunk.code.extend(
        [
            test_data.add_testcase("vs_sie0_then_vu", cp, _CG),
            f"mv {failure}, x0",
            "csrw CSR_HVICTL, x0",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            f"LI({write}, 4)",
            f"csrs CSR_HIDELEG, {write}",
            f"csrw CSR_HVIP, {write}",
            "csrc CSR_VSSTATUS, 2",
            f"LI({write}, 2)",
            f"csrw CSR_VSIE, {write}",
            "RVTEST_TSBI_GOTO_VSMODE",
            f"csrr {topi}, CSR_STOPI",
            f"LA({write}, rvtest_trap_count)",
            f"LREG {actual}, 0({write})",
            f"beqz {actual}, 1f",
            "RVTEST_TSBI_GOTO_SMODE",
            "j .Lvs_topi_mismatch",
            "1:",
            "RVTEST_TSBI_GOTO_VUMODE",
            "RVTEST_TSBI_GOTO_SMODE",
            *check_topi_trap(
                topi,
                write,
                actual,
                "VMODE_SIG",
                "(SSTATUS_SPP | SSTATUS_SPIE) << 13",
                "0",
                ".Lvs_topi_mismatch",
            ),
            "j .Lvs_topi_done",
            ".Lvs_topi_mismatch:",
            f"LA({failure}, ssaia_vs_topi_from_vu_str)",
            ".Lvs_topi_done:",
            "csrw CSR_VSIE, x0",
            "csrw CSR_HVIP, x0",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(
        f'ssaia_vs_topi_from_vu_str: .string "cg: {_CG}; cp: {cp}; incorrect VS trap with SIE clear"'
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


def _vs_trap_guest_external(test_data: TestData) -> TestChunk:
    cp = "cp_vs_topi_trap"
    chunk = test_data.begin_test_chunk(split_name="vs_trap_guest_external")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, topi, saved_hideleg, saved_hstatus = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_trap_topi: .zero REGWIDTH"])
    chunk.code.extend(
        [
            "#ifdef RVTEST_SGEI_INTR_IMPL",
            f"mv {failure}, x0",
            f"csrr {saved_hstatus}, CSR_HSTATUS",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            test_data.add_testcase("guest_file_sei", cp, _CG),
            "csrw CSR_HVICTL, x0",
            "csrw CSR_HVIP, x0",
            *_select_guest_file(1, write),
            f"LI({write}, 0x400)",
            f"csrs CSR_HIDELEG, {write}",
            f"LI({write}, 0x200)",
            f"csrw CSR_VSIE, {write}",
            "RVTEST_SET_GUEST_EXT_INT_S(1)",
            *_check_guest_pending(0x2, 0x2, write, actual, topi),
            f"bne {actual}, {topi}, .Lvs_guest_trap_mismatch",
            f"csrr {topi}, CSR_VSTOPI",
            f"LI({write}, 0x90001)",
            f"bne {topi}, {write}, .Lvs_guest_trap_mismatch",
            "csrs CSR_VSSTATUS, 2",
            "RVTEST_TSBI_GOTO_VSMODE",
            "RVTEST_TSBI_GOTO_SMODE",
            *check_topi_trap(
                topi,
                write,
                actual,
                "VMODE_SIG",
                "(SSTATUS_SPP | SSTATUS_SPIE) << 13",
                "(SSTATUS_SPP | SSTATUS_SPIE) << 13",
                ".Lvs_guest_trap_mismatch",
            ),
            "j .Lvs_guest_trap_done",
            ".Lvs_guest_trap_mismatch:",
            f"LA({failure}, ssaia_vs_guest_trap_str)",
            ".Lvs_guest_trap_done:",
            "csrw CSR_VSIE, x0",
            "csrc CSR_VSSTATUS, 2",
            "RVTEST_CLR_GUEST_EXT_INT_S(1)",
            f"csrw CSR_HSTATUS, {saved_hstatus}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
            "#endif",
        ]
    )
    chunk.data_strings.append(f'ssaia_vs_guest_trap_str: .string "cg: {_CG}; cp: {cp}; incorrect guest SEI delivery"')
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "H", "Ssaia"],
    march_extensions=["S", "H", "Zicsr"],
    extra_defines=[
        "#define BOOT_TO_SMODE",
        "#define RVTEST_CAPTURE_AIA_TOPI V",
        "#define RVTEST_ACK_AIA_VS_INJECTION",
    ],
    needs_signature=False,
)
def make_ssaia_injected_trap(test_data: TestData) -> list[TestChunk]:
    return [_vs_injected_trap(test_data, case) for case in ("suppressed", "injected", "max_iid")]


def _vs_injected_trap(test_data: TestData, case: str) -> TestChunk:
    cp = "cp_vs_topi_trap"
    chunk = test_data.begin_test_chunk(split_name=f"vs_trap_{case}")
    regs = test_data.int_regs.get_registers(6)
    failure, write, actual, topi, saved_hideleg, saved_vstvec = (f"x{reg}" for reg in regs)
    chunk.trap_sigupd_count = trap_sigupd_count(1)
    chunk.raw_data.extend([".p2align 3", "rvtest_aia_trap_topi: .zero REGWIDTH"])
    code = chunk.code
    code.extend(
        [
            f"mv {failure}, x0",
            f"csrr {saved_vstvec}, CSR_VSTVEC",
            f"csrr {saved_hideleg}, CSR_HIDELEG",
            "csrc CSR_VSSTATUS, 2",
            "csrw CSR_VSIE, x0",
            "csrw CSR_HVIP, x0",
        ]
    )
    if case == "max_iid":
        code.extend(
            [
                # The maximum injected IID can exceed the framework's vector table.
                f"andi {write}, {saved_vstvec}, -4",
                f"csrw CSR_VSTVEC, {write}",
                f"csrr {actual}, CSR_VSTVEC",
                f"bne {actual}, {write}, .Lvs_injection_done",
                f"LI({write}, 0x0fff0000)",
                f"csrw CSR_HVICTL, {write}",
                f"csrr {topi}, CSR_HVICTL",
                f"LI({write}, 0x003f0000)",
                f"bltu {topi}, {write}, .Lvs_injection_mismatch",
            ]
        )
    elif case == "injected":
        code.append(f"LI({topi}, 0x30000)")

    if case == "suppressed":
        code.extend(
            [
                test_data.add_testcase("vti_suppresses_regular_trap", cp, _CG),
                "csrc CSR_SSTATUS, 2",
                f"LI({write}, 4)",
                f"csrs CSR_HIDELEG, {write}",
                f"csrw CSR_HVIP, {write}",
                "csrs CSR_VSIE, 2",
                f"LI({write}, 0x40090100)",
                f"csrw CSR_HVICTL, {write}",
                "csrs CSR_VSSTATUS, 2",
                "RVTEST_TSBI_GOTO_VSMODE",
                f"csrr {topi}, CSR_SSTATUS",
                f"csrr {actual}, CSR_STOPI",
                "RVTEST_TSBI_GOTO_SMODE",
                f"andi {topi}, {topi}, 2",
                f"beqz {topi}, .Lvs_injection_mismatch",
                f"bnez {actual}, .Lvs_injection_mismatch",
                f"LA({write}, rvtest_trap_count)",
                f"LREG {actual}, 0({write})",
                f"bnez {actual}, .Lvs_injection_mismatch",
            ]
        )
    else:
        code.extend(
            [
                test_data.add_testcase(f"{case}_trap", cp, _CG),
                f"LI({write}, 0x40000107)",
                f"or {write}, {write}, {topi}",
                f"csrw CSR_HVICTL, {write}",
                f"ori {topi}, {topi}, 7",
                f"csrr {actual}, CSR_VSTOPI",
                f"bne {actual}, {topi}, .Lvs_injection_mismatch",
                "csrs CSR_VSSTATUS, 2",
                "RVTEST_TSBI_GOTO_VSMODE",
                "RVTEST_TSBI_GOTO_SMODE",
                *check_topi_trap(
                    topi,
                    write,
                    actual,
                    "VMODE_SIG",
                    "(SSTATUS_SPP | SSTATUS_SPIE) << 13",
                    "(SSTATUS_SPP | SSTATUS_SPIE) << 13",
                    ".Lvs_injection_mismatch",
                ),
            ]
        )
    code.extend(
        [
            "j .Lvs_injection_done",
            ".Lvs_injection_mismatch:",
            f"LA({failure}, ssaia_vs_injection_trap_str)",
            ".Lvs_injection_done:",
            "csrw CSR_HVICTL, x0",
            "csrw CSR_HVIP, x0",
            "csrw CSR_VSIE, x0",
            "csrc CSR_VSSTATUS, 2",
            f"csrw CSR_VSTVEC, {saved_vstvec}",
            f"csrw CSR_HIDELEG, {saved_hideleg}",
            *_finish(failure),
        ]
    )
    chunk.data_strings.append(
        f'ssaia_vs_injection_trap_str: .string "cg: {_CG}; cp: {cp}; incorrect {case} VS interrupt delivery"'
    )
    test_data.int_regs.return_registers(regs)
    return test_data.end_test_chunk()
