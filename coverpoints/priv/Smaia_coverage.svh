// SPDX-License-Identifier: Apache-2.0

`define COVER_SMAIA

covergroup Smaia_cg with function sample(
    ins_t ins, bit mtopi_read, bit m_iprio_read, bit [5:0] miselect_before,
    bit m_high_half_read, bit m_cap_read, bit m_virt_read, bit m_route_read, bit m_local_read, bit wfi_m,
    bit m_select_read, bit mcause_read, bit lower_m_trap, bit eligible_ssi, bit [2:0] wfi_candidate,
    bit s_file_access, bit sei_filtered, bit s_stateen_access
);
    option.per_instance = 0;

    cp_m_topi: coverpoint ins.current.rd_val[27:16] iff (mtopi_read) {
        bins none = {0};
        bins msi = {3};
        bins mti = {7};
        bins mei = {11};
    }

    cp_m_topi_trap: coverpoint ins.current.rd_val[11:0] iff (mcause_read) {
        bins msi = {3};
        bins mti = {7};
        bins mei = {11};
    }

    cp_m_topi_trap_from_s: coverpoint eligible_ssi iff (lower_m_trap) {
        bins msi = {0};
        bins msi_over_ssi = {1};
    }

    cp_m_indirect_select: coverpoint ins.current.insn[31:20] iff (m_select_read) {
        bins miselect = {CSR_MISELECT};
        bins mireg = {CSR_MIREG};
        bins mtopei = {CSR_MTOPEI};
    }

    cp_m_indirect_select_alias: coverpoint ins.current.insn[31:20]
                                iff (ins.trap && ins.prev.mode == 3 && ins.current.insn[6:0] == 7'h73) {
        bins mireg2 = {CSR_MIREG2};
        bins mireg3 = {CSR_MIREG3};
        bins mireg4 = {CSR_MIREG4};
        bins mireg5 = {CSR_MIREG5};
        bins mireg6 = {CSR_MIREG6};
    }

    cp_m_iprio: coverpoint {miselect_before, ins.current.rd_val != 0} iff (m_iprio_read) {
        bins sel30_zero = {{6'h30, 1'b0}};
        bins sel30_nonzero = {{6'h30, 1'b1}};
        bins sel3e_zero = {{6'h3e, 1'b0}};
        bins sel3e_nonzero = {{6'h3e, 1'b1}};
    }

    cp_m_high_half: coverpoint ins.current.insn[31:20] iff (m_high_half_read) {
        bins mieh = {CSR_MIEH};
        bins miph = {CSR_MIPH};
        bins midelegh = {CSR_MIDELEGH};
        bins mvienh = {CSR_MVIENH};
        bins mviph = {CSR_MVIPH};
    }

    cp_m_virtual_capabilities: coverpoint {ins.current.insn[31:20], ins.current.rd_val != 0} iff (m_cap_read) {
        bins mvien_zero = {{CSR_MVIEN, 1'b0}};
        bins mvien_nonzero = {{CSR_MVIEN, 1'b1}};
        bins mvip_zero = {{CSR_MVIP, 1'b0}};
        bins mvip_nonzero = {{CSR_MVIP, 1'b1}};
    }

    cp_m_virtual_ssip_stip: coverpoint {
        ins.current.insn[31:20], ins.current.rd_val[1], ins.current.rd_val[5]
    } iff (m_virt_read) {
        bins mip_ssip = {{CSR_MIP, 1'b1, 1'b0}};
        bins mip_stip = {{CSR_MIP, 1'b0, 1'b1}};
        bins mvip_ssip = {{CSR_MVIP, 1'b1, 1'b0}};
        bins mvip_stip = {{CSR_MVIP, 1'b0, 1'b1}};
        bins mip_none = {{CSR_MIP, 1'b0, 1'b0}};
        bins mvip_none = {{CSR_MVIP, 1'b0, 1'b0}};
    }

    cp_m_virtual_seip: coverpoint {ins.current.insn[31:20], ins.current.rd_val[9]} iff (m_virt_read) {
        bins mip_set = {{CSR_MIP, 1'b1}};
        bins mip_clear = {{CSR_MIP, 1'b0}};
        bins mvip_set = {{CSR_MVIP, 1'b1}};
        bins mvip_clear = {{CSR_MVIP, 1'b0}};
    }

    cp_m_external_pending: coverpoint {ins.current.insn[31:20], ins.current.rd_val[11]} iff (m_virt_read) {
        bins asserted = {{CSR_MIP, 1'b1}};
        bins withdrawn = {{CSR_MIP, 1'b0}};
    }

    cp_m_local_pending: coverpoint {ins.current.insn[31:20], ins.current.rd_val[13]} iff (m_local_read) {
        bins mip_set = {{CSR_MIP, 1'b1}};
        bins mip_clear = {{CSR_MIP, 1'b0}};
        bins mie_set = {{CSR_MIE, 1'b1}};
        bins mie_clear = {{CSR_MIE, 1'b0}};
    }

    cp_m_aia_wfi: coverpoint ins.current.insn iff (wfi_m) {
        bins wfi = {32'h10500073};
    }

    cp_m_aia_wfi_candidate: coverpoint wfi_candidate {
        bins msi = {1};
        bins mei = {2};
        bins injected_sei = {3};
        bins hvictl = {4};
    }

    cp_m_filter_s_file_access: coverpoint {ins.current.insn[31:20], sei_filtered, ins.trap} iff (s_file_access) {
        bins stopei_open = {{CSR_STOPEI, 1'b0, 1'b0}};
        bins stopei_filtered = {{CSR_STOPEI, 1'b1, 1'b1}};
        bins sireg_open = {{CSR_SIREG, 1'b0, 1'b0}};
        bins sireg_filtered = {{CSR_SIREG, 1'b1, 1'b1}};
    }

    cp_m_aia_stateen: coverpoint {ins.current.insn[31:20], ins.trap} iff (s_stateen_access) {
        bins siselect_open = {{CSR_SISELECT, 1'b0}};
        bins siselect_closed = {{CSR_SISELECT, 1'b1}};
        bins stopi_open = {{CSR_STOPI, 1'b0}};
        bins stopi_closed = {{CSR_STOPI, 1'b1}};
        bins stopei_open = {{CSR_STOPEI, 1'b0}};
        bins stopei_closed = {{CSR_STOPEI, 1'b1}};
        bins sireg_open = {{CSR_SIREG, 1'b0}};
        bins sireg_closed = {{CSR_SIREG, 1'b1}};
    }

    cp_m_virtual_route: coverpoint {
        ins.current.insn[31:20], ins.current.rd_val[1], ins.current.rd_val[9]
    } iff (m_route_read) {
        bins sip_ssi = {{CSR_SIP, 1'b1, 1'b0}};
        bins sip_sei = {{CSR_SIP, 1'b0, 1'b1}};
        bins sip_none = {{CSR_SIP, 1'b0, 1'b0}};
        bins sie_ssi = {{CSR_SIE, 1'b1, 1'b0}};
        bins sie_sei = {{CSR_SIE, 1'b0, 1'b1}};
        bins sie_none = {{CSR_SIE, 1'b0, 1'b0}};
    }
endgroup

function void smaia_sample(int hart, int issue, ins_t ins);
    bit m, mtopi_read, m_iprio_read, m_high_half_read, m_cap_read, m_virt_read, m_route_read;
    bit m_local_read, wfi_m, m_select_read, mcause_read;
    bit lower_m_trap, eligible_ssi;
    bit s_file_access, sei_filtered, s_stateen_access;
    bit csrind_open, aia_open, imsic_open, imsicsel, ipriosel, imsic_access, stateen_open, stateen_csr;
    bit [2:0] wfi_candidate;
    bit [5:0] miselect_before;
    `XLEN_BITS mstatus, mip, mie, mideleg, siselect, mvien;

    m = ins.prev.mode == 3 && !ins.prev.mode_virt && !ins.trap;
    mtopi_read = 0;
    m_iprio_read = 0;
    m_high_half_read = 0;
    m_cap_read = 0;
    m_virt_read = 0;
    m_route_read = 0;
    m_local_read = 0;
    m_select_read = 0;
    mcause_read = 0;
    lower_m_trap = 0;
    eligible_ssi = 0;
    wfi_m = m && ins.current.insn == 32'h10500073;
    wfi_candidate = 0;
    miselect_before = 0;
    s_file_access = 0;
    sei_filtered = 0;
    s_stateen_access = 0;
    if (ins.prev.mode == 1 && !ins.prev.mode_virt &&
        (ins.current.insn & 32'h000ff07f) == 32'h02073 && ins.current.insn[11:7] != 0) begin
        {csrind_open, aia_open, imsic_open} = 3'b111;
        `ifdef SMSTATEEN_SUPPORTED
            `ifdef UDB_MXLEN_32
                {csrind_open, aia_open, imsic_open} =
                    3'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MSTATEEN0H) >> 26);
            `else
                {csrind_open, aia_open, imsic_open} =
                    3'(get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MSTATEEN0) >> 58);
            `endif
        `endif
        imsicsel = 0;
        ipriosel = 0;
        imsic_access = 0;
        if (ins.current.insn[31:20] == CSR_SIREG) begin
            siselect = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_SISELECT);
            ipriosel = siselect inside {['h30:'h3f]} && (`UDB_MXLEN == 32 || !siselect[0]);
            imsicsel = siselect inside {'h70, 'h72} ||
                (siselect inside {['h80:'hff]} && (`UDB_MXLEN == 32 || !siselect[0]));
        end
        `ifdef UDB_MSTATEEN_IMSIC_TYPE_RW
            imsic_access = ins.current.insn[31:20] == CSR_STOPEI || imsicsel;
            if (imsic_access) begin
                mvien = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MVIEN);
                sei_filtered = mvien[9];
                s_file_access = imsic_open && (!imsicsel || csrind_open);
            end
        `endif
        `ifdef SMSTATEEN_SUPPORTED
            stateen_csr = 1;
            stateen_open = 1;
            case (ins.current.insn[31:20])
                CSR_SISELECT: stateen_open = csrind_open;
                CSR_STOPI: stateen_open = aia_open;
                CSR_STOPEI: begin
                    stateen_open = imsic_open;
                    stateen_csr = imsic_access;
                end
                CSR_SIREG: begin
                    stateen_open = csrind_open && (imsicsel ? imsic_open : aia_open);
                    stateen_csr = ipriosel || imsic_access;
                end
                default: stateen_csr = 0;
            endcase
            s_stateen_access = stateen_csr && !sei_filtered && (ins.trap != stateen_open);
        `endif
    end
    if (m && (ins.current.insn & 32'h707f) == 32'h2073 && ins.current.insn[11:7] != 0) begin
        case (ins.current.insn[31:20])
            CSR_MTOPI: mtopi_read = 1;
            CSR_MIREG: begin
                m_iprio_read = 1;
                m_select_read = 1;
                miselect_before = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MISELECT) & 6'h3f;
            end
            CSR_MISELECT, CSR_MTOPEI: m_select_read = 1;
            CSR_MIEH, CSR_MIPH, CSR_MIDELEGH, CSR_MVIENH, CSR_MVIPH: m_high_half_read = 1;
            CSR_MVIEN: m_cap_read = 1;
            CSR_MVIP: begin
                m_cap_read = 1;
                m_virt_read = 1;
            end
            CSR_MIP: begin
                m_virt_read = 1;
                m_local_read = 1;
            end
            CSR_MIE: m_local_read = 1;
            CSR_MCAUSE: mcause_read = 1;
            CSR_SIP, CSR_SIE: m_route_read = 1;
        endcase
    end
    if (mtopi_read && !ins.prev.trap && (ins.prev.insn & 32'hfffff07f) == {CSR_MCAUSE, 20'h02073} &&
        ins.prev.insn[11:7] != 0 && ins.prev.rd_val[`UDB_MXLEN-1] && ins.prev.rd_val[11:0] == 12'd3 &&
        ins.current.rd_val[27:16] == 12'd3) begin
        mstatus = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MSTATUS);
        lower_m_trap = mstatus[12:11] == 2'b01 && !mstatus[7];
        mip = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MIP);
        mie = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MIE);
        mideleg = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MIDELEG);
        eligible_ssi = mstatus[1] && mip[1] && mie[1] && mideleg[1];
    end
    if (m && !ins.prev.trap && ins.prev.insn == 32'h10500073 &&
        (ins.current.insn & 32'h000ff07f) == 32'h02073 && ins.current.insn[11:7] != 0) begin
        mie = get_csr_val(hart, issue, `SAMPLE_BEFORE, CSR_MIE);
        case (ins.current.insn[31:20])
            CSR_MIP: begin
                if (ins.current.rd_val[3] && mie[3]) wfi_candidate = 1;
                if (ins.current.rd_val[11] && mie[11]) wfi_candidate = 2;
            end
            CSR_STOPI: if (mie == 0 && ins.current.rd_val[27:16] == 12'd9) wfi_candidate = 3;
            CSR_VSTOPI: if (mie == 0 && ins.current.rd_val == `UDB_MXLEN'('h30007)) wfi_candidate = 4;
        endcase
    end
    Smaia_cg.sample(ins, mtopi_read, m_iprio_read, miselect_before, m_high_half_read, m_cap_read,
                    m_virt_read, m_route_read, m_local_read, wfi_m, m_select_read, mcause_read, lower_m_trap,
                    eligible_ssi, wfi_candidate, s_file_access, sei_filtered, s_stateen_access);
endfunction
