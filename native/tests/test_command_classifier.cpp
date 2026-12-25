#include "aegis_hal.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#define AEGIS_CHECK(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                              \
        }                                                                              \
    } while (0)

static void assert_verdict(
    uint8_t proto,
    uint8_t opcode,
    uint8_t sub_opcode,
    AegisCommandVerdict expected,
    const char* label
) {
    AegisCommandClassification res{};
    int rc = aegis_classify_command(proto, opcode, sub_opcode, &res);
    AEGIS_CHECK(rc == 0);
    if (res.verdict != static_cast<uint8_t>(expected)) {
        std::fprintf(stderr, "FAIL [%s]: expected verdict %d, got %d (%s)\n",
                     label, static_cast<int>(expected), static_cast<int>(res.verdict), res.mnemonic);
        std::exit(1);
    }
    AEGIS_CHECK(std::strlen(res.mnemonic) > 0);
    AEGIS_CHECK(std::strlen(res.explanation_es) > 0);
    AEGIS_CHECK(std::strlen(res.explanation_en) > 0);
    AEGIS_CHECK(std::strlen(res.nist_cftt_ref) > 0);
}

int main() {
    /* USB / SCSI Read-Only Allowed */
    assert_verdict(AEGIS_PROTO_SCSI, 0x12, 0, AEGIS_VERDICT_ALLOW, "SCSI INQUIRY");
    assert_verdict(AEGIS_PROTO_SCSI, 0x25, 0, AEGIS_VERDICT_ALLOW, "SCSI READ CAPACITY 10");
    assert_verdict(AEGIS_PROTO_SCSI, 0x28, 0, AEGIS_VERDICT_ALLOW, "SCSI READ 10");
    assert_verdict(AEGIS_PROTO_SCSI, 0x88, 0, AEGIS_VERDICT_ALLOW, "SCSI READ 16");

    /* USB / SCSI Blocked Mutating */
    assert_verdict(AEGIS_PROTO_SCSI, 0x0A, 0, AEGIS_VERDICT_BLOCK_WRITE, "SCSI WRITE 6");
    assert_verdict(AEGIS_PROTO_SCSI, 0x2A, 0, AEGIS_VERDICT_BLOCK_WRITE, "SCSI WRITE 10");
    assert_verdict(AEGIS_PROTO_SCSI, 0xAA, 0, AEGIS_VERDICT_BLOCK_WRITE, "SCSI WRITE 12");
    assert_verdict(AEGIS_PROTO_SCSI, 0x8A, 0, AEGIS_VERDICT_BLOCK_WRITE, "SCSI WRITE 16");
    assert_verdict(AEGIS_PROTO_SCSI, 0x41, 0, AEGIS_VERDICT_BLOCK_WRITE, "SCSI WRITE SAME 10");
    assert_verdict(AEGIS_PROTO_SCSI, 0x42, 0, AEGIS_VERDICT_BLOCK_TRIM_UNMAP, "SCSI UNMAP");
    assert_verdict(AEGIS_PROTO_SCSI, 0x04, 0, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE, "SCSI FORMAT UNIT");
    assert_verdict(AEGIS_PROTO_SCSI, 0xFE, 0, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED, "SCSI UNKNOWN FAIL-CLOSED");

    /* SATA / ATA Read-Only Allowed */
    assert_verdict(AEGIS_PROTO_ATA, 0xEC, 0, AEGIS_VERDICT_ALLOW, "ATA IDENTIFY");
    assert_verdict(AEGIS_PROTO_ATA, 0xB0, 0, AEGIS_VERDICT_ALLOW, "ATA SMART DEFAULT READ");
    assert_verdict(AEGIS_PROTO_ATA, 0xB0, 0xD0, AEGIS_VERDICT_ALLOW, "ATA SMART READ DATA");
    assert_verdict(AEGIS_PROTO_ATA, 0xF8, 0, AEGIS_VERDICT_ALLOW, "ATA READ NATIVE MAX");
    assert_verdict(AEGIS_PROTO_ATA, 0xB1, 0xC2, AEGIS_VERDICT_ALLOW, "ATA DCO IDENTIFY");

    /* SATA / ATA Blocked Mutating */
    assert_verdict(AEGIS_PROTO_ATA, 0xB0, 0xD6, AEGIS_VERDICT_BLOCK_WRITE, "ATA SMART WRITE LOG");
    assert_verdict(AEGIS_PROTO_ATA, 0xB0, 0xD4, AEGIS_VERDICT_BLOCK_WRITE, "ATA SMART EXECUTE OFFLINE");
    assert_verdict(AEGIS_PROTO_ATA, 0x30, 0, AEGIS_VERDICT_BLOCK_WRITE, "ATA WRITE SECTORS");
    assert_verdict(AEGIS_PROTO_ATA, 0x35, 0, AEGIS_VERDICT_BLOCK_WRITE, "ATA WRITE DMA EXT");
    assert_verdict(AEGIS_PROTO_ATA, 0x06, 0, AEGIS_VERDICT_BLOCK_TRIM_UNMAP, "ATA TRIM");
    assert_verdict(AEGIS_PROTO_ATA, 0xF9, 0, AEGIS_VERDICT_BLOCK_HPA_DCO, "ATA SET MAX HPA");
    assert_verdict(AEGIS_PROTO_ATA, 0xB1, 0xC3, AEGIS_VERDICT_BLOCK_HPA_DCO, "ATA DCO SET");
    assert_verdict(AEGIS_PROTO_ATA, 0xF4, 0, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE, "ATA SECURE ERASE");

    /* NVMe Read-Only Allowed */
    assert_verdict(AEGIS_PROTO_NVME, 0x02, 0, AEGIS_VERDICT_ALLOW, "NVMe READ");
    assert_verdict(AEGIS_PROTO_NVME, 0x06, 1, AEGIS_VERDICT_ALLOW, "NVMe ADMIN IDENTIFY");
    assert_verdict(AEGIS_PROTO_NVME, 0x02, 1, AEGIS_VERDICT_ALLOW, "NVMe SMART LOG PAGE");

    /* NVMe Blocked Mutating */
    assert_verdict(AEGIS_PROTO_NVME, 0x06, 0, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED, "NVMe NVM I/O 0x06 FAIL-CLOSED");
    assert_verdict(AEGIS_PROTO_NVME, 0x01, 0, AEGIS_VERDICT_BLOCK_WRITE, "NVMe WRITE");
    assert_verdict(AEGIS_PROTO_NVME, 0x08, 0, AEGIS_VERDICT_BLOCK_WRITE, "NVMe WRITE ZEROES");
    assert_verdict(AEGIS_PROTO_NVME, 0x09, 0, AEGIS_VERDICT_BLOCK_TRIM_UNMAP, "NVMe DATASET MANAGEMENT");
    assert_verdict(AEGIS_PROTO_NVME, 0x80, 1, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE, "NVMe FORMAT NVM");
    assert_verdict(AEGIS_PROTO_NVME, 0x84, 1, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE, "NVMe SANITIZE");

    /* Invalid / Null pointer guard */
    AEGIS_CHECK(aegis_classify_command(AEGIS_PROTO_SCSI, 0x28, 0, nullptr) == -1);
    AegisCommandClassification unknown_proto{};
    AEGIS_CHECK(aegis_classify_command(99, 0x00, 0, &unknown_proto) == -2);
    AEGIS_CHECK(unknown_proto.verdict == AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED);

    std::printf("test_command_classifier: ALL PASSED\n");
    return 0;
}
