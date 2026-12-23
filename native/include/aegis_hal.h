#ifndef AEGIS_HAL_H
#define AEGIS_HAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum AegisBusType {
    AEGIS_BUS_UNKNOWN = 0,
    AEGIS_BUS_USB = 1,
    AEGIS_BUS_SATA = 2,
    AEGIS_BUS_NVME = 3,
    AEGIS_BUS_VIRTUAL = 4
} AegisBusType;

typedef enum AegisCommandProtocol {
    AEGIS_PROTO_SCSI = 1,
    AEGIS_PROTO_ATA = 2,
    AEGIS_PROTO_NVME = 3
} AegisCommandProtocol;

typedef enum AegisCommandVerdict {
    AEGIS_VERDICT_ALLOW = 0,
    AEGIS_VERDICT_BLOCK_WRITE = 1,
    AEGIS_VERDICT_BLOCK_TRIM_UNMAP = 2,
    AEGIS_VERDICT_BLOCK_HPA_DCO = 3,
    AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE = 4,
    AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED = 5
} AegisCommandVerdict;

typedef struct AegisCommandClassification {
    uint8_t protocol;
    uint8_t opcode;
    uint8_t sub_opcode;
    uint8_t verdict;
    uint8_t is_mutating;
    uint8_t is_allowed_read_only;
    char mnemonic[64];
    char category[32];
    char explanation_es[256];
    char explanation_en[256];
    char nist_cftt_ref[64];
} AegisCommandClassification;

typedef struct AegisDeviceDescriptor {
    char device_id[128];
    char device_path[256];
    char vendor[128];
    char model[128];
    char firmware_revision[64];
    char serial[128];
    uint8_t bus_type;
    uint64_t size_bytes;
    uint32_t sector_size;
    uint8_t is_read_only;
    uint8_t is_boot_disk;
    uint8_t is_ssd;
    uint8_t hpa_detected;
    uint8_t dco_detected;
    uint8_t smart_supported;
    char mount_point[256];
} AegisDeviceDescriptor;

/**
 * Classifies a storage command (SCSI CDB, ATA opcode, or NVMe opcode)
 * according to NIST CFTT software write-blocking rules (fail-closed).
 * Returns 0 on success, non-zero on invalid arguments.
 */
int aegis_classify_command(
    uint8_t protocol,
    uint8_t opcode,
    uint8_t sub_opcode,
    AegisCommandClassification* out
);

/**
 * Enumerates physical block devices visible to the host OS HAL.
 * Never issues mutating commands. Returns number of devices written to out_buf,
 * or negative on fatal error.
 */
int aegis_hal_enumerate_devices(
    AegisDeviceDescriptor* out_buf,
    size_t max_count
);

/**
 * Enforces or releases OS-level read-only state on a physical block device.
 * Returns 0 on success, non-zero on failure (with human-readable message in err_buf).
 */
int aegis_hal_set_read_only(
    const char* device_path,
    int enable_ro,
    char* err_buf,
    size_t err_buf_len
);

/**
 * Queries current OS-level read-only state of a physical block device.
 * Returns 0 on success, non-zero on failure.
 */
int aegis_hal_get_read_only(
    const char* device_path,
    int* out_is_ro,
    char* err_buf,
    size_t err_buf_len
);

/**
 * Returns static platform HAL identifier string ("macos", "linux", "windows").
 */
const char* aegis_hal_platform_name(void);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_HAL_H */
