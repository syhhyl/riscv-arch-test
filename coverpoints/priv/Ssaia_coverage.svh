// SPDX-License-Identifier: Apache-2.0

`define COVER_SSAIA

`XLEN_BITS ssaia_iid_mask[NHART];

covergroup Ssaia_cg with function sample(
    ins_t ins, bit hvictl_ok, bit hvictl_csrr, bit vsie_zero, bit pending_set, bit vstopi_read,
    bit vti_on, bit stopi_read, bit vs_cap_read, bit vs_iprio_read, bit s_iprio_read, bit high_half_read,
    bit s_local_read, bit s_select_read, bit wfi_s, bit hgeip_read, bit vs_route_read, bit scause_read,
    bit vscause_read, bit vs_local_read, bit [1:0] sip_pend, bit [5:0] s_iprio_sel,
    `XLEN_BITS hvictl, `XLEN_BITS hvip, bit [5:0] vgein, bit guest_top_read, bit [1:0] guest_pending,
    bit guest_vstopi_ok, bit [1:0] guest_sei, bit [10:0] guest_priority, bit [1:0] lower_trap,
    bit [2:0] guest_arbitration, bit [2:0] vs_topi_access, bit [2:0] vs_trap_case,
    bit [2:0] wfi_candidate
);
    option.per_instance = 0;

    cp_hvictl_fields: coverpoint ins.prev.rs1_val iff (hvictl_ok && !pending_set) {
        bins zero = {32'h00000000};
        bins iid_mask = {32'h0fff0000};
        bins vti = {32'h40550055};
        bins dpr = {32'h0a9602aa};
        bins ipriom = {32'h05a901ff};
    }

    cp_hvictl_iid_patterns: coverpoint ins.prev.rs1_val[27:16]
                           iff (hvictl_ok && ins.prev.rs1_val[15:0] == 0 && ins.prev.rs1_val[31:28] == 0) {
        bins zero = {0};
        bins external = {9};
        bins remaining = {[1:8], [10:4094]};
        bins all_ones = {4095};
    }

    cp_hvictl_pending_isolation: coverpoint ins.prev.rs1_val iff (hvictl_csrr && pending_set) {
        bins all_clear = {32'h00000000};
        bins vti_iid0_iprio7 = {32'h40000107};
        bins vti_iid3_ipriom = {32'h40030100};
        bins vti_iid9_dpr = {32'h40090200};
        bins vti_clear_iid3_dpr = {32'h00030200};
        bins vti_clear_dpr_ipriom = {32'h00000300};
    }

    cp_vstopi_regular: coverpoint {hvictl, hvip, ins.current.rd_val} iff (vstopi_read) {
        bins vssi_ipriom0 = {{`UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00000004), `UDB_MXLEN'(32'h00010001)}};
        bins vssi_ipriom1 = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000004), `UDB_MXLEN'(32'h000100FF)}};
        bins vsti_ipriom1 = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000040), `UDB_MXLEN'(32'h000500FF)}};
        bins vssi_vsti_ipriom1 = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000044), `UDB_MXLEN'(32'h000100FF)}};
        bins vssi_vsei_ipriom1 = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000404), `UDB_MXLEN'(32'h000900FF)}};
        bins vssi_disabled_ipriom1 = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000004), `UDB_MXLEN'(32'h00000000)}};
        bins vti_iid9_regular_suppressed = {{`UDB_MXLEN'(32'h40090100), `UDB_MXLEN'(32'h00000004), `UDB_MXLEN'(32'h00000000)}};
    }

    cp_vstopi_external: coverpoint {hvictl, hvip, ins.current.rd_val} iff (vstopi_read) {
        bins ext_iprio = {{`UDB_MXLEN'(32'h00090120), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00090020)}};
        bins ext_iprio_zero = {{`UDB_MXLEN'(32'h00090100), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000900FF)}};
        bins ext_ipriom0 = {{`UDB_MXLEN'(32'h00090000), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00090001)}};
        bins ext_iid_not9 = {{`UDB_MXLEN'(32'h00050120), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000900FF)}};
        bins ext_disabled = {{`UDB_MXLEN'(32'h00090120), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00000000)}};
        bins ext_vti_iid9 = {{`UDB_MXLEN'(32'h40090120), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00090020)}};
        bins ext_vti_iid9_prio0 = {{`UDB_MXLEN'(32'h40090100), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000900FF)}};
    }

    cp_vstopi_external_guest: coverpoint {hvictl[30], hvictl[9:8], guest_sei, (guest_priority != 0)}
                              iff (guest_vstopi_ok) {
        bins no_pending = {{1'b0, 2'b01, 2'b01, 1'b0}};
        bins fallback = {{1'b0, 2'b01, 2'b11, 1'b0}};
        bins disabled = {{1'b0, 2'b01, 2'b10, 1'b1}};
        bins ipriom0 = {{1'b0, 2'b00, 2'b11, 1'b1}};
        bins file_priority = {{1'b0, 2'b01, 2'b11, 1'b1}};
        bins vti_dpr0 = {{1'b1, 2'b01, 2'b11, 1'b1}};
        bins vti_dpr1 = {{1'b1, 2'b11, 2'b11, 1'b1}};
    }

    cp_vstopi_encoding: coverpoint {hvictl, hvip, ins.current.rd_val} iff (vstopi_read) {
        bins inj_iid3_prio1 = {{`UDB_MXLEN'(32'h40030101), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00030001)}};
        bins inj_iid3_prio255 = {{`UDB_MXLEN'(32'h400301FF), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h000300FF)}};
        bins inj_iid3_prio0_dpr0 = {{`UDB_MXLEN'(32'h40030100), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00030000)}};
        bins inj_iid3_prio0_dpr1 = {{`UDB_MXLEN'(32'h40030300), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h000300FF)}};
        bins inj_iid3_ipriom0 = {{`UDB_MXLEN'(32'h40030000), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00030001)}};
        bins ext_prio256 = {{`UDB_MXLEN'(32'h00090100), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000900FF)}};
        bins no_candidate = {{`UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00000000), `UDB_MXLEN'(32'h00000000)}};
    }

    cp_vstopi_arbitration: coverpoint {hvictl, hvip, ins.current.rd_val} iff (vstopi_read) {
        bins ext_vssi = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000404), `UDB_MXLEN'(32'h000900FF)}};
        bins ext_vsti = {{`UDB_MXLEN'(32'h00000100), `UDB_MXLEN'(32'h00000440), `UDB_MXLEN'(32'h000900FF)}};
        bins inj_prio7 = {{`UDB_MXLEN'(32'h40030107), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00030007)}};
        bins inj_prio0_dpr0 = {{`UDB_MXLEN'(32'h40030100), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00030000)}};
        bins inj_prio0_dpr1 = {{`UDB_MXLEN'(32'h40030300), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000900FF)}};
        bins inj_prio255 = {{`UDB_MXLEN'(32'h400301FF), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h000300FF)}};
        bins ext_iid9_iprio = {{`UDB_MXLEN'(32'h40090120), `UDB_MXLEN'(32'h00000400), `UDB_MXLEN'(32'h00090020)}};
    }

    cp_vstopi_arbitration_guest: coverpoint {guest_arbitration, hvictl[8]} {
        bins injected_better[] = {{3'd1, 1'b0}, {3'd1, 1'b1}};
        bins injected_worse[] = {{3'd2, 1'b0}, {3'd2, 1'b1}};
        bins injected_tie_above_sei[] = {{3'd3, 1'b0}, {3'd3, 1'b1}};
        bins injected_tie_below_sei[] = {{3'd4, 1'b0}, {3'd4, 1'b1}};
        bins regular_better = {{3'd5, 1'b1}};
        bins regular_worse = {{3'd6, 1'b1}};
        bins regular_tie = {{3'd7, 1'b1}};
    }

    cp_vstopi_encoding_access: coverpoint vs_topi_access {
        bins hs_no_candidate = {1};
        bins vs_no_candidate = {2};
        bins hs_injected = {3};
        bins vs_injected = {4};
        bins hs_write_trap = {5};
        bins vs_write_trap = {6};
    }

    cp_vstopi_encoding_guest_saturation: coverpoint hvictl[8]
                                         iff (guest_vstopi_ok && guest_priority > 255) {
        bins simplified = {0};
        bins saturated = {1};
    }

    cp_s_topi: coverpoint ins.current.rd_val[27:16] iff (stopi_read) {
        bins none = {0};
        bins ssi = {1};
        bins sti = {5};
        bins sei = {9};
    }

    cp_s_topi_virtual_sei: coverpoint {sip_pend, ins.current.rd_val} iff (stopi_read) {
        bins sw_sei_iprio255 = {{2'b01, `UDB_MXLEN'(32'h000900FF)}};
        bins sw_sei_simplified = {{2'b01, `UDB_MXLEN'(32'h00090001)}};
        bins sw_sei_ssi_iprio255 = {{2'b11, `UDB_MXLEN'(32'h000900FF)}};
        bins sw_sei_ssi_simplified = {{2'b11, `UDB_MXLEN'(32'h00090001)}};
        bins none = {{2'b00, `UDB_MXLEN'(32'h00000000)}};
    }

    cp_vs_virtual_capabilities: coverpoint {ins.current.insn[31:20], ins.current.rd_val} iff (vs_cap_read) {
        bins hvien_zero = {{CSR_HVIEN, `UDB_MXLEN'(0)}};
        bins hvip_zero = {{CSR_HVIP, `UDB_MXLEN'(0)}};
        bins hvip_vssip = {{CSR_HVIP, `UDB_MXLEN'(4)}};
        bins hvip_vstip = {{CSR_HVIP, `UDB_MXLEN'(64)}};
        bins hvip_vseip = {{CSR_HVIP, `UDB_MXLEN'(1024)}};
    }

    cp_s_topi_trap: coverpoint ins.current.rd_val[11:0] iff (scause_read) {
        bins ssi = {1};
        bins sti = {5};
        bins sei = {9};
    }

    cp_s_topi_trap_from_lower: coverpoint lower_trap {
        bins u = {1};
        bins vs_with_vssi = {2};
    }

    cp_vs_local_pending: coverpoint ins.current.rd_val[13] iff (vs_local_read) {
        bins pending = {1'b1};
        bins cleared = {1'b0};
    }

    cp_vs_topi_trap: coverpoint ins.current.rd_val[11:0] iff (vscause_read) {
        bins vssi = {1};
        bins vsti = {5};
        bins vsei = {9};
    }

    cp_vs_topi_trap_from_vu: coverpoint lower_trap {
        bins vu = {3};
    }

    cp_vs_topi_trap_candidate: coverpoint vs_trap_case {
        bins injected = {1};
        bins maximum_iid = {2};
        bins regular_suppressed = {3};
        bins guest_sei = {4};
    }

    cp_vs_virtual_route: coverpoint {
        ins.current.insn[31:20], ins.current.rd_val[13], ins.current.rd_val[20]
    } iff (vs_route_read) {
        bins vsip_id13 = {{CSR_VSIP, 1'b1, 1'b0}};
        bins vsip_id20 = {{CSR_VSIP, 1'b0, 1'b1}};
        bins vsip_none = {{CSR_VSIP, 1'b0, 1'b0}};
        bins vsie_id13 = {{CSR_VSIE, 1'b1, 1'b0}};
        bins vsie_id20 = {{CSR_VSIE, 1'b0, 1'b1}};
        bins vsie_none = {{CSR_VSIE, 1'b0, 1'b0}};
    }

    cp_s_guest_csr_access: coverpoint {ins.prev.mode, ins.prev.mode_virt, ins.current.insn[31:20]} iff (ins.trap) {
        bins hs_vsireg = {{2'd1, 1'b0, CSR_VSIREG}};
        bins vs_vsireg = {{2'd1, 1'b1, CSR_VSIREG}};
        bins vu_vsireg = {{2'd0, 1'b1, CSR_VSIREG}};
        bins vs_sireg = {{2'd1, 1'b1, CSR_SIREG}};
        bins vu_sireg = {{2'd0, 1'b1, CSR_SIREG}};
        bins hs_alias[] = {{2'd1, 1'b0, CSR_VSIREG2}, {2'd1, 1'b0, CSR_VSIREG3}, {2'd1, 1'b0, CSR_VSIREG4},
                           {2'd1, 1'b0, CSR_VSIREG5}, {2'd1, 1'b0, CSR_VSIREG6}};
        bins vs_alias[] = {{2'd1, 1'b1, CSR_SIREG2}, {2'd1, 1'b1, CSR_SIREG3}, {2'd1, 1'b1, CSR_SIREG4},
                           {2'd1, 1'b1, CSR_SIREG5}, {2'd1, 1'b1, CSR_SIREG6}};
    }

    cp_s_guest_file_access: coverpoint {ins.current.insn[31:20], ins.current.trap} {
        bins vsiselect_ok = {{CSR_VSISELECT, 1'b0}};
        bins vsireg_invalid = {{CSR_VSIREG, 1'b1}};
        bins vsireg_valid = {{CSR_VSIREG, 1'b0}};
        bins vstopei_invalid = {{CSR_VSTOPEI, 1'b1}};
        bins vstopei_valid = {{CSR_VSTOPEI, 1'b0}};
        bins sireg_invalid = {{CSR_SIREG, 1'b1}};
        bins sireg_valid = {{CSR_SIREG, 1'b0}};
        bins stopei_invalid = {{CSR_STOPEI, 1'b1}};
        bins stopei_valid = {{CSR_STOPEI, 1'b0}};
    }

    cp_vs_guest_external_input: coverpoint ins.current.rd_val[2:0] iff (hgeip_read) {
        bins none = {3'b000};
        bins gei1 = {3'b010};
        bins gei2 = {3'b100};
        bins both = {3'b110};
    }

    cp_vs_guest_external_input_vgein: coverpoint {vgein, ins.current.rd_val[2:1]} iff (hgeip_read) {
        bins file1_selected[] = {{6'd1, 2'b01}, {6'd1, 2'b10}, {6'd1, 2'b11}};
        bins file2_selected[] = {{6'd2, 2'b01}, {6'd2, 2'b10}, {6'd2, 2'b11}};
    }

    cp_s_guest_file_selection: coverpoint {ins.current.insn[31:20], vgein, guest_pending, (ins.current.rd_val != 0)}
                              iff (guest_top_read) {
        bins hs_file1[] = {{CSR_VSTOPEI, 6'd1, 2'b01, 1'b1}, {CSR_VSTOPEI, 6'd1, 2'b10, 1'b0}};
        bins hs_file2[] = {{CSR_VSTOPEI, 6'd2, 2'b01, 1'b0}, {CSR_VSTOPEI, 6'd2, 2'b10, 1'b1}};
        bins vs_file1[] = {{CSR_STOPEI, 6'd1, 2'b01, 1'b1}, {CSR_STOPEI, 6'd1, 2'b10, 1'b0}};
        bins vs_file2[] = {{CSR_STOPEI, 6'd2, 2'b01, 1'b0}, {CSR_STOPEI, 6'd2, 2'b10, 1'b1}};
    }

    cp_s_aia_wfi: coverpoint ins.current.insn iff (wfi_s) {
        bins wfi = {32'h10500073};
    }

    cp_s_aia_wfi_candidate: coverpoint wfi_candidate {
        bins ssi = {1};
        bins sti = {2};
        bins injected_sei = {3};
        bins hs_hvictl = {4};
        bins vs_hvictl = {5};
    }

    cp_s_aia_stateen: coverpoint {ins.current.insn[31:20], ins.current.trap} {
        bins siselect_open = {{CSR_SISELECT, 1'b0}};
        bins siselect_closed = {{CSR_SISELECT, 1'b1}};
        bins stopi_open = {{CSR_STOPI, 1'b0}};
        bins stopi_closed = {{CSR_STOPI, 1'b1}};
        bins stopei_open = {{CSR_STOPEI, 1'b0}};
        bins stopei_closed = {{CSR_STOPEI, 1'b1}};
        bins sireg_open = {{CSR_SIREG, 1'b0}};
        bins sireg_closed = {{CSR_SIREG, 1'b1}};
        bins siph_closed = {{CSR_SIPH, 1'b1}};
        bins sieh_closed = {{CSR_SIEH, 1'b1}};
    }

    cp_s_indirect_select: coverpoint ins.current.insn[31:20] iff (s_select_read) {
        bins siselect = {CSR_SISELECT};
        bins vsiselect = {CSR_VSISELECT};
        bins sireg = {CSR_SIREG};
        bins stopei = {CSR_STOPEI};
    }

    cp_s_indirect_select_alias: coverpoint ins.current.insn[31:20]
                                iff (ins.trap && ins.prev.mode == 1 && !ins.prev.mode_virt &&
                                     ins.current.insn[6:0] == 7'h73) {
        bins sireg2 = {CSR_SIREG2};
        bins sireg3 = {CSR_SIREG3};
        bins sireg4 = {CSR_SIREG4};
        bins sireg5 = {CSR_SIREG5};
        bins sireg6 = {CSR_SIREG6};
    }

    cp_s_local_pending: coverpoint {ins.current.insn[31:20], ins.current.rd_val[13]} iff (s_local_read) {
        bins sip_set = {{CSR_SIP, 1'b1}};
        bins sip_clear = {{CSR_SIP, 1'b0}};
        bins sie_set = {{CSR_SIE, 1'b1}};
        bins sie_clear = {{CSR_SIE, 1'b0}};
    }

    cp_s_high_half: coverpoint ins.current.insn[31:20] iff (high_half_read) {
        bins siph = {CSR_SIPH};
        bins sieh = {CSR_SIEH};
        bins vsiph = {CSR_VSIPH};
        bins vsieh = {CSR_VSIEH};
        bins hidelegh = {CSR_HIDELEGH};
        bins hvienh = {CSR_HVIENH};
        bins hviph = {CSR_HVIPH};
        bins hviprio1h = {CSR_HVIPRIO1H};
        bins hviprio2h = {CSR_HVIPRIO2H};
    }

    cp_s_iprio: coverpoint {s_iprio_sel, ins.current.rd_val != 0} iff (s_iprio_read) {
        bins sel30_zero = {{6'h30, 1'b0}};
        bins sel30_nonzero = {{6'h30, 1'b1}};
        bins sel3e_zero = {{6'h3e, 1'b0}};
        bins sel3e_nonzero = {{6'h3e, 1'b1}};
    }

    cp_vs_iprio: coverpoint {ins.current.insn[31:20], ins.current.rd_val != 0} iff (vs_iprio_read) {
        bins hviprio1_zero = {{CSR_HVIPRIO1, 1'b0}};
        bins hviprio1_nonzero = {{CSR_HVIPRIO1, 1'b1}};
        bins hviprio2_zero = {{CSR_HVIPRIO2, 1'b0}};
        bins hviprio2_nonzero = {{CSR_HVIPRIO2, 1'b1}};
        `ifdef UDB_MXLEN_32
            bins hviprio1h_zero = {{CSR_HVIPRIO1H, 1'b0}};
            bins hviprio1h_nonzero = {{CSR_HVIPRIO1H, 1'b1}};
            bins hviprio2h_zero = {{CSR_HVIPRIO2H, 1'b0}};
            bins hviprio2h_nonzero = {{CSR_HVIPRIO2H, 1'b1}};
        `endif
    }

    vs_mode: coverpoint {ins.prev.mode_virt, ins.prev.mode} {
        type_option.weight = 0;
        bins VS_mode = {3'b101};
    }
    vti_state: coverpoint vti_on {
        bins off = {0};
        bins on = {1};
    }
    vti_csr: coverpoint ins.current.insn[31:20] {
        bins sip = {CSR_SIP};
        bins sie = {CSR_SIE};
        `ifdef UDB_MXLEN_32
            bins siph = {CSR_SIPH};
            bins sieh = {CSR_SIEH};
        `endif
    }
    vti_access: coverpoint ins.current.insn[13:12] {
        bins read = {2'b10};
        bins write = {2'b01};
    }
    cp_hvictl_vti_access: cross vs_mode, vti_state, vti_csr, vti_access;

    cp_vstopi_hvictl_injection: coverpoint {hvictl, ins.current.rd_val} iff (vsie_zero) {
        bins iid0_ipriom0 = {{`UDB_MXLEN'(32'h40000007), `UDB_MXLEN'(32'h00000001)}};
        bins iid0_ipriom1 = {{`UDB_MXLEN'(32'h40000107), `UDB_MXLEN'(32'h00000007)}};
        bins iid5_ipriom0 = {{`UDB_MXLEN'(32'h40050007), `UDB_MXLEN'(32'h00050001)}};
        bins iid5_ipriom1 = {{`UDB_MXLEN'(32'h40050107), `UDB_MXLEN'(32'h00050007)}};
        bins vti_clear = {{`UDB_MXLEN'(32'h00050107), `UDB_MXLEN'(32'h00000000)}};
        bins iid9 = {{`UDB_MXLEN'(32'h40090107), `UDB_MXLEN'(32'h00000000)}};
        bins iid3_prio0_dpr0 = {{`UDB_MXLEN'(32'h40030100), `UDB_MXLEN'(32'h00030000)}};
        bins iid3_prio0_dpr1 = {{`UDB_MXLEN'(32'h40030300), `UDB_MXLEN'(32'h000300FF)}};
        bins max_iid_w6 = {{`UDB_MXLEN'(32'h403f0107), `UDB_MXLEN'(32'h003f0007)}};
        bins max_iid_w7 = {{`UDB_MXLEN'(32'h407f0107), `UDB_MXLEN'(32'h007f0007)}};
        bins max_iid_w8 = {{`UDB_MXLEN'(32'h40ff0107), `UDB_MXLEN'(32'h00ff0007)}};
        bins max_iid_w9 = {{`UDB_MXLEN'(32'h41ff0107), `UDB_MXLEN'(32'h01ff0007)}};
        bins max_iid_w10 = {{`UDB_MXLEN'(32'h43ff0107), `UDB_MXLEN'(32'h03ff0007)}};
        bins max_iid_w11 = {{`UDB_MXLEN'(32'h47ff0107), `UDB_MXLEN'(32'h07ff0007)}};
        bins max_iid_w12 = {{`UDB_MXLEN'(32'h4fff0107), `UDB_MXLEN'(32'h0fff0007)}};
    }
endgroup

function void ssaia_sample(int hart, int issue, ins_t ins);
    bit hs, vs, csr_read, hvictl_ok, hvictl_csrr, vsie_zero, pending_set, vstopi_read, vti_on, stopi_read;
    bit vs_cap_read, vs_iprio_read, s_iprio_read, high_half_read, s_local_read, s_select_read, wfi_s;
    bit hgeip_read, vs_route_read, scause_read, vscause_read, vs_local_read;
    bit [1:0] sip_pend;
    bit [1:0] guest_pending, guest_sei;
    bit [1:0] lower_trap;
    bit [2:0] guest_arbitration, vs_topi_access, vs_trap_case, wfi_candidate;
    bit [5:0] s_iprio_sel, vgein;
    bit guest_top_read, guest_vstopi_ok;
    bit [10:0] guest_priority;
    bit [7:0] vstopi_iprio, nonexternal_priority;
    bit [10:0] nominal_priority;
    bit [11:0] winning_iid;
    `XLEN_BITS hvictl, hvip, written, readback, iid, sip_before, sie_before, vsie, expected_vstopi;
    `XLEN_BITS sstatus, hstatus, vsstatus, vsip;

    hs = ins.prev.mode == 1 && !ins.prev.mode_virt && !ins.trap;
    vs = ins.prev.mode == 1 && ins.prev.mode_virt && !ins.trap;
    csr_read = !ins.trap && (ins.current.insn & 32'h000ff07f) == 32'h02073 && ins.current.insn[11:7] != 0;
    hvictl_ok = 0;
    hvictl_csrr = 0;
    vsie_zero = 0;
    pending_set = 0;
    vstopi_read = 0;
    vti_on = 0;
    stopi_read = 0;
    vs_cap_read = 0;
    vs_iprio_read = 0;
    s_iprio_read = 0;
    s_iprio_sel = 0;
    high_half_read = 0;
    s_local_read = 0;
    s_select_read = 0;
    wfi_s = hs && ins.current.insn == 32'h10500073;
    hgeip_read = 0;
    guest_pending = 0;
    vgein = 0;
    guest_top_read = 0;
    guest_vstopi_ok = 0;
    guest_sei = 0;
    guest_priority = 0;
    vs_route_read = 0;
    scause_read = 0;
    vscause_read = 0;
    vs_local_read = 0;
    lower_trap = 0;
    vs_trap_case = 0;
    guest_arbitration = 0;
    vs_topi_access = 0;
    wfi_candidate = 0;
    sip_pend = 0;
    if (hs && (ins.current.insn & 32'h707f) == 32'h2073 && ins.current.insn[11:7] != 0) begin
        case (ins.current.insn[31:20])
            CSR_HVIEN, CSR_HVIP: vs_cap_read = 1;
            CSR_SIP, CSR_SIE: s_local_read = 1;
            CSR_HGEIP: hgeip_read = 1;
            CSR_VSIP, CSR_VSIE: vs_route_read = 1;
            CSR_SCAUSE: scause_read = 1;
            CSR_HVIPRIO1, CSR_HVIPRIO2: vs_iprio_read = 1;
            CSR_SIREG: begin
                s_iprio_read = 1;
                s_iprio_sel = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SISELECT) & 6'h3f;
            end
            CSR_SIPH, CSR_SIEH, CSR_VSIPH, CSR_VSIEH, CSR_HIDELEGH, CSR_HVIENH,
            CSR_HVIPH: high_half_read = 1;
            `ifdef UDB_MXLEN_32
                CSR_HVIPRIO1H, CSR_HVIPRIO2H: begin
                    high_half_read = 1;
                    vs_iprio_read = 1;
                end
            `endif
        endcase
    end
    if (!ins.trap && (ins.current.insn & 32'h707f) == 32'h2073 && ins.current.insn[11:7] != 0) begin
        case (ins.current.insn[31:20])
            CSR_SISELECT, CSR_VSISELECT, CSR_SIREG, CSR_STOPEI: s_select_read = 1;
        endcase
        guest_top_read = ins.current.insn[19:15] == 0 &&
                         ((hs && ins.current.insn[31:20] == CSR_VSTOPEI) ||
                          (ins.prev.mode_virt && ins.prev.mode == 1 && ins.current.insn[31:20] == CSR_STOPEI));
    end
    if (hgeip_read || guest_top_read)
        vgein = 6'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HSTATUS) >> 12);
    if (guest_top_read)
        guest_pending = 2'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HGEIP) >> 1);
    if (!ins.trap && ins.prev.mode_virt && ins.prev.mode == 1 && (ins.current.insn & 32'h707f) == 32'h2073) begin
        case (ins.current.insn[31:20])
            CSR_SCAUSE: vscause_read = 1;
            CSR_SIP: vs_local_read = 1;
        endcase
    end
    if (hs && (ins.current.insn & 32'hfffff07f) == {CSR_STOPI, 20'h02073} &&
        ins.current.insn[11:7] != 0) begin
        stopi_read = 1;
        sip_before = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SIP);
        sie_before = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SIE);
        sip_pend[0] = ((sip_before & sie_before) >> 9) & 1;
        sip_pend[1] = ((sip_before & sie_before) >> 1) & 1;
    end
    if (!ins.trap && !ins.prev.trap && ins.prev.mode == 1 &&
        (ins.prev.insn & 32'hfffff07f) == {CSR_SCAUSE, 20'h02073} && ins.prev.insn[11:7] != 0 &&
        (ins.current.insn & 32'hfffff07f) == {CSR_STOPI, 20'h02073} && ins.current.insn[11:7] != 0 &&
        ins.prev.rd_val[`UDB_MXLEN-1] && ins.prev.rd_val[11:0] == 12'd1 && ins.current.rd_val[27:16] == 12'd1) begin
        vsstatus = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSSTATUS);
        if (ins.prev.mode_virt) begin
            if (!vsstatus[8] && !vsstatus[5])
                lower_trap = 3;
        end else begin
            sstatus = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SSTATUS);
            hstatus = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HSTATUS);
            vsip = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIP);
            vsie = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIE);
            if (!sstatus[5]) begin
                if (!sstatus[8] && !hstatus[7])
                    lower_trap = 1;
                if (sstatus[8] && hstatus[7] && vsstatus[1] && vsip[1] && vsie[1])
                    lower_trap = 2;
            end
        end
    end
    if (ins.prev.mode_virt && ins.prev.mode == 1)
        vti_on = ((get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVICTL) >> 30) & 1) != 0;
    hvictl = '0;
    hvip = '0;
    if (hs && (ins.current.insn & 32'hfffff07f) == {CSR_HVICTL, 20'h02073} &&
        ins.current.insn[11:7] != 0 && (ins.prev.insn & 32'hfff07fff) == {CSR_HVICTL, 20'h01073}) begin
        hvictl_csrr = 1;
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
        pending_set = (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SIP) & 2) != 0 &&
                      (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HIP) & 32'h444) == 32'h444 &&
                      (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIP) & 32'h222) == 32'h222;
    end
    if (hs && (ins.current.insn & 32'hfffff07f) == {CSR_VSTOPI, 20'h02073} &&
        ins.current.insn[11:7] != 0) begin
        vstopi_read = 1;
        hvictl = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVICTL);
        hvip = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVIP);
        vsie = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIE);
        vsie_zero = vsie == 0;
        if (`UDB_MXLEN == 32)
            vsie_zero &= get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIEH) == 0;
        if (!ins.prev.trap && (ins.prev.insn & 32'hfffff07f) == {CSR_VSTOPEI, 20'h02073} &&
            ins.prev.insn[11:7] != 0 &&
            6'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HSTATUS) >> 12) != 0) begin
            guest_sei[1] = 1'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIP) >> 9);
            guest_sei[0] = vsie[9];
            guest_priority = ins.prev.rd_val[10:0];
            vstopi_iprio = guest_priority inside {[11'd1:11'd255]} ? guest_priority[7:0] : 8'hff;
            if (!hvictl[8])
                vstopi_iprio = 8'd1;
            expected_vstopi = guest_sei == 2'b11 ? `UDB_MXLEN'({12'd9, 8'd0, vstopi_iprio}) : '0;
            guest_vstopi_ok = hvictl[27:16] == 12'd9 && ins.current.rd_val == expected_vstopi;
            if (guest_sei == 2'b11 && guest_priority != 0) begin
                vsip = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIP);
                if (hvictl[30] && hvictl[27:16] == 12'd3 && hvictl[7:0] != 0) begin
                    nonexternal_priority = hvictl[7:0];
                    if (11'(nonexternal_priority) < guest_priority) guest_arbitration = 1;
                    else if (11'(nonexternal_priority) > guest_priority) guest_arbitration = 2;
                    else guest_arbitration = hvictl[9] ? 4 : 3;
                    winning_iid = guest_arbitration inside {1, 3} ? 12'd3 : 12'd9;
                end else if (!hvictl[30] && vsip[1] && vsie[1]) begin
                    nonexternal_priority = 8'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVIPRIO1) >> 8);
                    if (nonexternal_priority != 0) begin
                        if (11'(nonexternal_priority) < guest_priority) guest_arbitration = 5;
                        else if (11'(nonexternal_priority) > guest_priority) guest_arbitration = 6;
                        else guest_arbitration = 7;
                        winning_iid = guest_arbitration == 5 ? 12'd1 : 12'd9;
                    end
                end
                if (guest_arbitration != 0) begin
                    nominal_priority = winning_iid == 12'd9 ? guest_priority : 11'(nonexternal_priority);
                    vstopi_iprio = hvictl[8] ? (nominal_priority > 255 ? 8'hff : nominal_priority[7:0]) : 8'd1;
                    if (ins.current.rd_val != `UDB_MXLEN'({winning_iid, 8'd0, vstopi_iprio}))
                        guest_arbitration = 0;
                end
            end
        end
    end
    if (vstopi_read || (vs && csr_read && ins.current.insn[31:20] == CSR_STOPI)) begin
        hvictl = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HVICTL);
        if (hvictl == `UDB_MXLEN'('h40090100) && ins.current.rd_val == 0)
            vs_topi_access = hs ? 1 : 2;
        if (hvictl == `UDB_MXLEN'('h40030107) && ins.current.rd_val == `UDB_MXLEN'('h30007))
            vs_topi_access = hs ? 3 : 4;
        if (vs) begin
            vsstatus = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSSTATUS);
            if (vs_topi_access == 2 && vsstatus[1] &&
                (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIP) & 2) != 0 &&
                (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIE) & 2) != 0)
                vs_trap_case = 3;
            if (vsstatus[8] && vsstatus[5] &&
                !ins.prev.trap && (ins.prev.insn & 32'hfffff07f) == {CSR_SCAUSE, 20'h02073} &&
                ins.prev.rd_val == ((`UDB_MXLEN'(1) << (`UDB_MXLEN-1)) | `UDB_MXLEN'(ins.current.rd_val[27:16]))) begin
                if (hvictl[30] && hvictl[27:16] == ins.current.rd_val[27:16]) begin
                    if (hvictl[27:16] == 12'd3) vs_trap_case = 1;
                    if (ssaia_iid_mask[hart] != 0 &&
                        (hvictl & `UDB_MXLEN'('h0fff0000)) == ssaia_iid_mask[hart])
                        vs_trap_case = 2;
                end
                if (!hvictl[30] && ins.current.rd_val[27:16] == 12'd9) begin
                    vgein = 6'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HSTATUS) >> 12);
                    if (vgein != 0 &&
                        ((get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_HGEIP) >> vgein) & 1) != 0)
                        vs_trap_case = 4;
                end
            end
        end
    end
    if (ins.trap && ins.prev.mode == 1 && (ins.current.insn & 32'h000fffff) == 32'h01073) begin
        if (!ins.prev.mode_virt && ins.current.insn[31:20] == CSR_VSTOPI) vs_topi_access = 5;
        if (ins.prev.mode_virt && ins.current.insn[31:20] == CSR_STOPI) vs_topi_access = 6;
    end
    if ((hs || vs) && csr_read && !ins.prev.trap && ins.prev.insn == 32'h10500073) begin
        if (hs && ins.current.insn[31:20] == CSR_SIP) begin
            sie_before = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SIE);
            if (ins.current.rd_val[1] && sie_before[1]) wfi_candidate = 1;
            if (ins.current.rd_val[5] && sie_before[5]) wfi_candidate = 2;
        end
        if (stopi_read && ins.current.rd_val[27:16] == 12'd9 && sip_pend == 2'b01 &&
            (get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MIP) & 'h200) == 0)
            wfi_candidate = 3;
        if (vstopi_read && vs_topi_access == 3 && vsie_zero) wfi_candidate = 4;
        if (vs && vs_topi_access == 4 && get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_VSIE) == 0)
            wfi_candidate = 5;
    end
    Ssaia_cg.sample(ins, hvictl_ok, hvictl_csrr, vsie_zero, pending_set, vstopi_read, vti_on, stopi_read,
                    vs_cap_read, vs_iprio_read, s_iprio_read, high_half_read, s_local_read, s_select_read,
                    wfi_s, hgeip_read, vs_route_read, scause_read, vscause_read, vs_local_read, sip_pend,
                    s_iprio_sel, hvictl, hvip, vgein, guest_top_read, guest_pending,
                    guest_vstopi_ok, guest_sei, guest_priority, lower_trap, guest_arbitration,
                    vs_topi_access, vs_trap_case, wfi_candidate);
endfunction
