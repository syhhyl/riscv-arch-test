# SPDX-License-Identifier: Apache-2.0

"""Generate self-checking Ssaia tests for hvictl and vstopi."""

from testgen.asm.tsbi import tsbi_call
from testgen.data.state import TestData
from testgen.data.test_chunk import TestChunk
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
    code.extend(
        [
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


@add_priv_test_generator(
    "Ssaia",
    required_extensions=["S", "H", "Ssaia"],
    march_extensions=["S", "H", "Zicsr"],
    extra_defines=["#define BOOT_TO_SMODE"],
    needs_signature=False,
)
def make_ssaia(test_data: TestData) -> list[TestChunk]:
    """Check architectural results directly until Sail implements these CSRs."""
    return [_hvictl_fields(test_data), _vstopi_injection(test_data)]
