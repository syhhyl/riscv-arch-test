// SPDX-License-Identifier: Apache-2.0

`define COVER_SSAIA

`XLEN_BITS ssaia_iid_mask[NHART];

covergroup Ssaia_cg with function sample(ins_t ins, bit hvictl_ok, bit vsie_zero, `XLEN_BITS hvictl);
    option.per_instance = 0;

    cp_hvictl_fields: coverpoint ins.prev.rs1_val iff (hvictl_ok) {
        bins zero = {32'h00000000};
        bins iid_mask = {32'h0fff0000};
        bins vti = {32'h40550055};
        bins dpr = {32'h0a9602aa};
        bins ipriom = {32'h05a901ff};
    }

    cp_vstopi_hvictl_injection: coverpoint {hvictl, ins.current.rd_val} iff (vsie_zero) {
        bins iid0_ipriom0 = {{`UDB_MXLEN'(32'h40000007), `UDB_MXLEN'(32'h00000001)}};
        bins iid0_ipriom1 = {{`UDB_MXLEN'(32'h40000107), `UDB_MXLEN'(32'h00000007)}};
        bins iid5_ipriom0 = {{`UDB_MXLEN'(32'h40050007), `UDB_MXLEN'(32'h00050001)}};
        bins iid5_ipriom1 = {{`UDB_MXLEN'(32'h40050107), `UDB_MXLEN'(32'h00050007)}};
        bins vti_clear = {{`UDB_MXLEN'(32'h00050107), `UDB_MXLEN'(32'h00000000)}};
        bins iid9 = {{`UDB_MXLEN'(32'h40090107), `UDB_MXLEN'(32'h00000000)}};
    }
endgroup

function void ssaia_sample(int hart, int issue, ins_t ins);
    bit hs, hvictl_ok, vsie_zero;
    `XLEN_BITS hvictl, written, readback, iid;

    hs = ins.prev.mode == 1 && !ins.prev.mode_virt && !ins.trap;
    hvictl_ok = 0;
    vsie_zero = 0;
    hvictl = '0;
    if (hs && (ins.current.insn & 32'hfffff07f) == {CSR_HVICTL, 20'h02073} &&
        ins.current.insn[11:7] != 0 && (ins.prev.insn & 32'hfff07fff) == {CSR_HVICTL, 20'h01073}) begin
        written = ins.prev.rs1_val;
        readback = ins.current.rd_val;
        if (written == 0) begin
            ssaia_iid_mask[hart] = '0;
            hvictl_ok = readback == 0;
        end else if (written == `UDB_MXLEN'(32'h0fff0000)) begin
            iid = readback >> 16;
            hvictl_ok = iid >= `UDB_MXLEN'('h03f) && iid <= `UDB_MXLEN'('hfff) &&
                        (iid & (iid + 1)) == 0 && readback == (iid << 16);
            ssaia_iid_mask[hart] = hvictl_ok ? readback : '0;
        end else if (ssaia_iid_mask[hart] != 0) begin
            hvictl_ok = readback == (written & (ssaia_iid_mask[hart] | `UDB_MXLEN'(32'h400003ff)));
        end
    end
    if (hs && (ins.current.insn & 32'hfffff07f) == {CSR_VSTOPI, 20'h02073} &&
        ins.current.insn[11:7] != 0) begin
        hvictl = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVICTL);
        vsie_zero = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIE) == 0;
        if (`UDB_MXLEN == 32)
            vsie_zero &= get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIEH) == 0;
    end
    Ssaia_cg.sample(ins, hvictl_ok, vsie_zero, hvictl);
endfunction
