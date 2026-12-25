#include "aegis_diskflt.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define AEGIS_CHECK(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                              \
        }                                                                              \
    } while (0)

namespace {

void write_u16_le(uint8_t* dst, uint16_t val) {
    dst[0] = static_cast<uint8_t>(val & 0xFFU);
    dst[1] = static_cast<uint8_t>((val >> 8) & 0xFFU);
}

void write_u32_le(uint8_t* dst, uint32_t val) {
    dst[0] = static_cast<uint8_t>(val & 0xFFU);
    dst[1] = static_cast<uint8_t>((val >> 8) & 0xFFU);
    dst[2] = static_cast<uint8_t>((val >> 16) & 0xFFU);
    dst[3] = static_cast<uint8_t>((val >> 24) & 0xFFU);
}

std::vector<uint8_t> make_spt_buf(
    bool is_32bit,
    uint16_t header_len,
    uint8_t cdb_len,
    uint8_t data_in,
    uint32_t data_transfer_len,
    const std::vector<uint8_t>& cdb
) {
    size_t min_sz = is_32bit ? 44 : 56;
    std::vector<uint8_t> buf(min_sz, 0);
    write_u16_le(buf.data() + 0, header_len);
    buf[6] = cdb_len;
    buf[8] = data_in;
    write_u32_le(buf.data() + 12, data_transfer_len);
    size_t cdb_off = is_32bit ? 28 : 36;
    for (size_t i = 0; i < cdb.size() && (cdb_off + i) < buf.size(); ++i) {
        buf[cdb_off + i] = cdb[i];
    }
    return buf;
}

std::vector<uint8_t> make_ata_buf(
    bool is_32bit,
    uint16_t header_len,
    uint16_t ata_flags,
    uint8_t features,
    uint8_t command
) {
    size_t min_sz = is_32bit ? 40 : 48;
    std::vector<uint8_t> buf(min_sz, 0);
    write_u16_le(buf.data() + 0, header_len);
    write_u16_le(buf.data() + 2, ata_flags);
    size_t tf_off = is_32bit ? 32 : 40;
    buf[tf_off + 0] = features;
    buf[tf_off + 6] = command;
    return buf;
}

std::vector<uint8_t> make_spc_buf(
    uint32_t version,
    uint32_t length,
    uint32_t proto_type,
    uint32_t cmd_len,
    uint32_t data_to_dev_len,
    uint32_t cmd_specific,
    const std::vector<uint8_t>& cmd_bytes
) {
    std::vector<uint8_t> buf(72 + cmd_bytes.size(), 0);
    write_u32_le(buf.data() + 0, version);
    write_u32_le(buf.data() + 4, length);
    write_u32_le(buf.data() + 8, proto_type);
    write_u32_le(buf.data() + 24, cmd_len);
    write_u32_le(buf.data() + 32, data_to_dev_len);
    write_u32_le(buf.data() + 56, cmd_specific);
    if (!cmd_bytes.empty()) {
        std::memcpy(buf.data() + 72, cmd_bytes.data(), cmd_bytes.size());
    }
    return buf;
}

} // namespace

int main() {
    AegisDiskPolicyContext ctx{};
    ctx.is_write_blocked = 1;
    ctx.is_boot_disk = 0;

    /* 1. IRP_MJ_READ passes through */
    AegisIrpDescriptor read_irp{};
    read_irp.major_function = AEGIS_IRP_MJ_READ;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &read_irp) == AEGIS_FILTER_PASS_THROUGH);

    /* 2. IRP_MJ_WRITE is denied */
    AegisIrpDescriptor write_irp{};
    write_irp.major_function = AEGIS_IRP_MJ_WRITE;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &write_irp) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_write_count == 1);

    /* 3. TRIM/UNMAP & all Disk Layout / Format IOCTLs are denied */
    AegisIrpDescriptor trim_irp{};
    trim_irp.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    trim_irp.ioctl_code = AEGIS_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &trim_irp) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_trim_count == 1);

    const std::array<uint32_t, 5> layout_ioctls = {
        AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT,
        AEGIS_IOCTL_DISK_FORMAT_TRACKS,
        AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
        AEGIS_IOCTL_DISK_CREATE_DISK,
        AEGIS_IOCTL_DISK_DELETE_DRIVE_LAYOUT
    };
    for (uint32_t ioctl : layout_ioctls) {
        AEGIS_CHECK(
            aegis_kmdf_evaluate_ioctl_buffer(&ctx, ioctl, 0, nullptr, 0) ==
            AEGIS_FILTER_DENY_WRITE_PROTECTED
        );
    }
    AEGIS_CHECK(ctx.blocked_write_count == 6);

    /* 4. Direct descriptor policy checks (SCSI, ATA, NVMe Admin vs NVM) */
    AegisIrpDescriptor scsi_inq{};
    scsi_inq.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    scsi_inq.ioctl_code = AEGIS_IOCTL_SCSI_PASS_THROUGH;
    scsi_inq.scsi_cdb_opcode = 0x12;
    scsi_inq.has_scsi_cdb = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &scsi_inq) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor scsi_wr{};
    scsi_wr.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    scsi_wr.ioctl_code = AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT;
    scsi_wr.scsi_cdb_opcode = 0x2A;
    scsi_wr.has_scsi_cdb = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &scsi_wr) == AEGIS_FILTER_DENY_WRITE_PROTECTED);

    AegisIrpDescriptor ata_id{};
    ata_id.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    ata_id.ioctl_code = AEGIS_IOCTL_ATA_PASS_THROUGH;
    ata_id.ata_opcode = 0xEC;
    ata_id.has_ata_cmd = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &ata_id) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor ata_hpa{};
    ata_hpa.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    ata_hpa.ioctl_code = AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT;
    ata_hpa.ata_opcode = 0xF9;
    ata_hpa.has_ata_cmd = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &ata_hpa) == AEGIS_FILTER_DENY_WRITE_PROTECTED);

    AegisIrpDescriptor nvme_id{};
    nvme_id.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    nvme_id.ioctl_code = AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND;
    nvme_id.nvme_opcode = 0x06;
    nvme_id.has_nvme_cmd = 1;
    nvme_id.nvme_is_admin = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &nvme_id) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor nvme_non_admin_06 = nvme_id;
    nvme_non_admin_06.nvme_is_admin = 0;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &nvme_non_admin_06) == AEGIS_FILTER_DENY_WRITE_PROTECTED);

    AegisIrpDescriptor nvme_fmt{};
    nvme_fmt.major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    nvme_fmt.ioctl_code = AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND;
    nvme_fmt.nvme_opcode = 0x80;
    nvme_fmt.has_nvme_cmd = 1;
    nvme_fmt.nvme_is_admin = 1;
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &nvme_fmt) == AEGIS_FILTER_DENY_WRITE_PROTECTED);

    /* 5. 32-bit & 64-bit SCSI_PASS_THROUGH(_DIRECT) buffer parser */
    auto spt64_inq = make_spt_buf(false, 56, 6, 1, 36, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt64_inq.data(), spt64_inq.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    auto spt32_read = make_spt_buf(true, 44, 10, 1, 512, {0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT, 1, spt32_read.data(), spt32_read.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    auto spt32_wr = make_spt_buf(true, 44, 10, 0, 512, {0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 1, spt32_wr.data(), spt32_wr.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* Data-direction guard: benign opcode 0x12 with SCSI_IOCTL_DATA_OUT (0) -> DENY */
    auto spt64_dir_out = make_spt_buf(false, 56, 6, 0, 36, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt64_dir_out.data(), spt64_dir_out.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* Data-direction guard: DataIn == 2 (UNSPECIFIED) with DataTransferLength > 0 -> DENY; == 0 -> ALLOW */
    auto spt64_unspec_xfer = make_spt_buf(false, 56, 6, 2, 16, {0x00, 0, 0, 0, 0, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt64_unspec_xfer.data(), spt64_unspec_xfer.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    auto spt64_unspec_zero = make_spt_buf(false, 56, 6, 2, 0, {0x00, 0, 0, 0, 0, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt64_unspec_zero.data(), spt64_unspec_zero.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    /* WoW64 length spoofing: 32-bit process passing 64-bit Length=56, or 64-bit passing Length=44 -> DENY */
    auto spt_spoof_32 = make_spt_buf(false, 56, 6, 1, 36, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 1, spt_spoof_32.data(), spt_spoof_32.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    auto spt_spoof_64 = make_spt_buf(true, 44, 6, 1, 36, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt_spoof_64.data(), 56) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 6. SAT 0xA1 (ATA PASS-THROUGH 12) & 0x85 (ATA PASS-THROUGH 16) unwrapping */
    std::vector<uint8_t> sat12_identify = {0xA1, 0x08, 0x0E, 0x00, 0x01, 0, 0, 0, 0, 0xEC, 0, 0};
    auto spt_sat12_id = make_spt_buf(false, 56, 12, 1, 512, sat12_identify);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT, 0, spt_sat12_id.data(), spt_sat12_id.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    std::vector<uint8_t> sat12_hpa = {0xA1, 0x06, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0xF9, 0, 0};
    auto spt_sat12_hpa = make_spt_buf(false, 56, 12, 2, 0, sat12_hpa);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt_sat12_hpa.data(), spt_sat12_hpa.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    std::vector<uint8_t> sat16_smart_read = {
        0x85, 0x08, 0x0E, 0x00, 0xD0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xB0, 0
    };
    auto spt_sat16_smart = make_spt_buf(true, 44, 16, 1, 512, sat16_smart_read);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 1, spt_sat16_smart.data(), spt_sat16_smart.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    std::vector<uint8_t> sat16_write = {
        0x85, 0x0A, 0x06, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34, 0
    };
    auto spt_sat16_wr = make_spt_buf(false, 56, 16, 1, 512, sat16_write);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt_sat16_wr.data(), spt_sat16_wr.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* Truncated SAT CDB fails closed */
    auto spt_sat12_short = make_spt_buf(false, 56, 10, 1, 512, {0xA1, 0, 0, 0, 0, 0, 0, 0, 0, 0xEC});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt_sat12_short.data(), spt_sat12_short.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 7. 32-bit & 64-bit ATA_PASS_THROUGH(_DIRECT) with sub-opcodes and ATA_FLAGS_DATA_OUT */
    auto ata64_smart_ro = make_ata_buf(false, 48, 0x0002, 0xD0, 0xB0);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 0, ata64_smart_ro.data(), ata64_smart_ro.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    auto ata64_smart_wr = make_ata_buf(false, 48, 0x0002, 0xD6, 0xB0);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 0, ata64_smart_wr.data(), ata64_smart_wr.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    auto ata32_dco_id = make_ata_buf(true, 40, 0x0002, 0xC2, 0xB1);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT, 1, ata32_dco_id.data(), ata32_dco_id.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    auto ata32_dco_set = make_ata_buf(true, 40, 0x0002, 0xC3, 0xB1);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 1, ata32_dco_set.data(), ata32_dco_set.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* ATA_FLAGS_DATA_OUT (0x0004) must fail closed even on 0xEC IDENTIFY */
    auto ata64_data_out = make_ata_buf(false, 48, 0x0004, 0x00, 0xEC);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 0, ata64_data_out.data(), ata64_data_out.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* WoW64 ATA length mismatch -> DENY */
    auto ata_spoof = make_ata_buf(false, 48, 0x0002, 0x00, 0xEC);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 1, ata_spoof.data(), ata_spoof.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 8. STORAGE_PROTOCOL_COMMAND (NVMe Admin/NVM + direction + malformed) */
    auto spc_nvme_admin_id = make_spc_buf(1, 72, 3, 64, 0, 1, std::vector<uint8_t>(64, 0));
    spc_nvme_admin_id[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_nvme_admin_id.data(), spc_nvme_admin_id.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    /* 0x06 under NVM I/O Command Set (CommandSpecific == 2) -> DENY */
    auto spc_nvme_nvm_06 = make_spc_buf(1, 72, 3, 64, 0, 2, std::vector<uint8_t>(64, 0));
    spc_nvme_nvm_06[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_nvme_nvm_06.data(), spc_nvme_nvm_06.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 0x02 READ under NVM I/O Command Set (CommandSpecific == 2) -> ALLOW */
    auto spc_nvme_nvm_read = make_spc_buf(1, 72, 3, 64, 0, 2, std::vector<uint8_t>(64, 0));
    spc_nvme_nvm_read[72] = 0x02;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 1, spc_nvme_nvm_read.data(), spc_nvme_nvm_read.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    /* CommandSpecific == 0 -> DENY */
    auto spc_nvme_spec0 = make_spc_buf(1, 72, 3, 64, 0, 0, std::vector<uint8_t>(64, 0));
    spc_nvme_spec0[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_nvme_spec0.data(), spc_nvme_spec0.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* DataToDeviceTransferLength > 0 -> DENY even on Admin 0x06 */
    auto spc_nvme_to_dev = make_spc_buf(1, 72, 3, 64, 4096, 1, std::vector<uint8_t>(64, 0));
    spc_nvme_to_dev[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_nvme_to_dev.data(), spc_nvme_to_dev.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* SCSI & SAT & ATA inside STORAGE_PROTOCOL_COMMAND + bad Version / unknown ProtocolType */
    auto spc_scsi_inq = make_spc_buf(1, 72, 1, 6, 0, 0, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_scsi_inq.data(), spc_scsi_inq.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );
    auto spc_scsi_sat16_wr = make_spc_buf(1, 72, 1, 16, 0, 0, sat16_write);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_scsi_sat16_wr.data(), spc_scsi_sat16_wr.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    auto spc_ata_id = make_spc_buf(1, 72, 2, 2, 0, 0, {0xEC, 0x00});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_ata_id.data(), spc_ata_id.size()) ==
        AEGIS_FILTER_PASS_THROUGH
    );
    auto spc_ata_smart_wr = make_spc_buf(1, 72, 2, 2, 0, 0, {0xB0, 0xD6});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_ata_smart_wr.data(), spc_ata_smart_wr.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    auto spc_bad_proto = make_spc_buf(1, 72, 99, 4, 0, 0, {0, 0, 0, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_bad_proto.data(), spc_bad_proto.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    auto spc_bad_ver = make_spc_buf(2, 72, 3, 64, 0, 1, std::vector<uint8_t>(64, 0));
    spc_bad_ver[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_bad_ver.data(), spc_bad_ver.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 9. NULL / zero-length / truncated buffers fail closed */
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(&ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, nullptr, 0) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(&ctx, AEGIS_IOCTL_ATA_PASS_THROUGH, 1, nullptr, 0) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(&ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, nullptr, 0) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, spt64_inq.data(), 20) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_nvme_admin_id.data(), 72) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* Integer overflow guard on CommandLength */
    auto spc_overflow = make_spc_buf(1, 72, 3, 0xFFFFFFFFU, 0, 1, std::vector<uint8_t>(64, 0));
    spc_overflow[72] = 0x06;
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, spc_overflow.data(), spc_overflow.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* Boot disk safety invariant: never blocks OS boot disk */
    AegisDiskPolicyContext boot_ctx{1, 1, 0, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&boot_ctx, &write_irp) == AEGIS_FILTER_PASS_THROUGH);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(&boot_ctx, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0, nullptr, 0) ==
        AEGIS_FILTER_PASS_THROUGH
    );

    /* 11. Fail-closed regression: invalid/undefined DataIn (>= 3) & ambiguous ATA transfer flags */
    auto spt64_invalid_datain = make_spt_buf(false, 56, 6, 3, 512, {0x12, 0, 0, 0, 36, 0});
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx,
            AEGIS_IOCTL_SCSI_PASS_THROUGH,
            0,
            spt64_invalid_datain.data(),
            spt64_invalid_datain.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    auto ata64_ambiguous_dir = make_ata_buf(false, 48, 0x0000, 0x00, 0xEC);
    write_u32_le(ata64_ambiguous_dir.data() + 8, 512);
    AEGIS_CHECK(
        aegis_kmdf_evaluate_ioctl_buffer(
            &ctx,
            AEGIS_IOCTL_ATA_PASS_THROUGH,
            0,
            ata64_ambiguous_dir.data(),
            ata64_ambiguous_dir.size()) ==
        AEGIS_FILTER_DENY_WRITE_PROTECTED
    );

    /* 12. KMDF Control IOCTLs (GET_STATUS & SET_POLICY + Boot Disk Guard) */
    AegisKmdfStatusPayload st{};
    size_t written = 0;
    AEGIS_CHECK(
        aegis_kmdf_handle_control_ioctl(
            &ctx,
            AEGIS_IOCTL_FILTER_GET_STATUS,
            nullptr,
            0,
            reinterpret_cast<uint8_t*>(&st),
            sizeof(st),
            &written) == 0
    );
    AEGIS_CHECK(written == sizeof(st));
    AEGIS_CHECK(st.abi_version == AEGIS_KMDF_ABI_VERSION);
    AEGIS_CHECK(st.is_write_blocked == 1);
    AEGIS_CHECK(st.blocked_write_count == ctx.blocked_write_count);

    AegisKmdfSetPolicyPayload set_rw{AEGIS_KMDF_POLICY_MAGIC, 0, {0, 0, 0}};
    AEGIS_CHECK(
        aegis_kmdf_handle_control_ioctl(
            &ctx,
            AEGIS_IOCTL_FILTER_SET_POLICY,
            reinterpret_cast<const uint8_t*>(&set_rw),
            sizeof(set_rw),
            nullptr,
            0,
            nullptr) == 0
    );
    AEGIS_CHECK(ctx.is_write_blocked == 0);

    AegisKmdfSetPolicyPayload bad_magic{0xDEADBEEFU, 1, {0, 0, 0}};
    AEGIS_CHECK(
        aegis_kmdf_handle_control_ioctl(
            &ctx,
            AEGIS_IOCTL_FILTER_SET_POLICY,
            reinterpret_cast<const uint8_t*>(&bad_magic),
            sizeof(bad_magic),
            nullptr,
            0,
            nullptr) == -1
    );

    AegisKmdfSetPolicyPayload set_ro{AEGIS_KMDF_POLICY_MAGIC, 1, {0, 0, 0}};
    AEGIS_CHECK(
        aegis_kmdf_handle_control_ioctl(
            &boot_ctx,
            AEGIS_IOCTL_FILTER_SET_POLICY,
            reinterpret_cast<const uint8_t*>(&set_ro),
            sizeof(set_ro),
            nullptr,
            0,
            nullptr) == -3
    );

    std::printf("test_kmdf_filter_logic: ALL PASSED\n");
    return 0;
}
