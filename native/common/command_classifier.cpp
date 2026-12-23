#include "aegis_hal.h"

#include <cstdio>
#include <cstring>

namespace {

void copy_str(char* dst, size_t dst_size, const char* src) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    std::snprintf(dst, dst_size, "%s", src);
}

void fill_result(
    AegisCommandClassification* out,
    uint8_t protocol,
    uint8_t opcode,
    uint8_t sub_opcode,
    AegisCommandVerdict verdict,
    const char* mnemonic,
    const char* category,
    const char* es,
    const char* en,
    const char* cftt_ref
) {
    std::memset(out, 0, sizeof(*out));
    out->protocol = protocol;
    out->opcode = opcode;
    out->sub_opcode = sub_opcode;
    out->verdict = static_cast<uint8_t>(verdict);
    out->is_allowed_read_only = (verdict == AEGIS_VERDICT_ALLOW) ? 1 : 0;
    out->is_mutating = (verdict == AEGIS_VERDICT_ALLOW) ? 0 : 1;
    copy_str(out->mnemonic, sizeof(out->mnemonic), mnemonic);
    copy_str(out->category, sizeof(out->category), category);
    copy_str(out->explanation_es, sizeof(out->explanation_es), es);
    copy_str(out->explanation_en, sizeof(out->explanation_en), en);
    copy_str(out->nist_cftt_ref, sizeof(out->nist_cftt_ref), cftt_ref);
}

void classify_scsi(uint8_t opcode, uint8_t sub_opcode, AegisCommandClassification* out) {
    switch (opcode) {
        /* Allowed Read-Only / Inquiry / Inspection SCSI CDBs */
        case 0x00:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "TEST UNIT READY", "READ_ONLY_QUERY",
                "Permitido: Comando SCSI TEST UNIT READY de solo consulta de disponibilidad del medio.",
                "Allowed: Read-only SCSI TEST UNIT READY media readiness check.",
                "NIST-CFTT-SWB-RO-01");
            return;
        case 0x03:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "REQUEST SENSE", "READ_ONLY_QUERY",
                "Permitido: Comando SCSI REQUEST SENSE para leer diagnosticos de error sin alterar datos.",
                "Allowed: Read-only SCSI REQUEST SENSE diagnostic query.",
                "NIST-CFTT-SWB-RO-01");
            return;
        case 0x12:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "INQUIRY", "READ_ONLY_QUERY",
                "Permitido: Comando SCSI INQUIRY para consultar fabricante, modelo y numero de serie.",
                "Allowed: Read-only SCSI INQUIRY device identification command.",
                "NIST-CFTT-SWB-RO-01");
            return;
        case 0x1A:
        case 0x5A:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                opcode == 0x1A ? "MODE SENSE (6)" : "MODE SENSE (10)", "READ_ONLY_QUERY",
                "Permitido: Consulta de parametros del dispositivo en modo solo lectura (MODE SENSE).",
                "Allowed: Read-only device parameter query (MODE SENSE).",
                "NIST-CFTT-SWB-RO-01");
            return;
        case 0x25:
        case 0x9E:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                opcode == 0x25 ? "READ CAPACITY (10)" : "READ CAPACITY (16)", "READ_ONLY_QUERY",
                "Permitido: Consulta de geometria y capacidad total en sectores del dispositivo.",
                "Allowed: Read-only capacity and sector geometry query.",
                "NIST-CFTT-SWB-RO-02");
            return;
        case 0x08:
        case 0x28:
        case 0xA8:
        case 0x88:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                opcode == 0x08 ? "READ (6)" :
                opcode == 0x28 ? "READ (10)" :
                opcode == 0xA8 ? "READ (12)" : "READ (16)", "READ_DATA",
                "Permitido: Lectura forense de sectores sin modificacion del medio original.",
                "Allowed: Forensic sector read operation without modifying source media.",
                "NIST-CFTT-SWB-RO-03");
            return;

        /* Blocked Mutating SCSI Write CDBs */
        case 0x0A:
        case 0x2A:
        case 0xAA:
        case 0x8A:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                opcode == 0x0A ? "WRITE (6)" :
                opcode == 0x2A ? "WRITE (10)" :
                opcode == 0xAA ? "WRITE (12)" : "WRITE (16)", "MUTATING_WRITE",
                "BLOQUEADO: Intento de escritura de sectores SCSI rechazado para preservar integridad probatoria.",
                "BLOCKED: Mutating SCSI sector WRITE command refused to preserve evidentiary integrity.",
                "NIST-CFTT-SWB-WR-01");
            return;
        case 0x2E:
        case 0xAE:
        case 0x8E:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                "WRITE AND VERIFY", "MUTATING_WRITE",
                "BLOQUEADO: Comando SCSI WRITE AND VERIFY rechazado por riesgo de sobrescritura de evidencia.",
                "BLOCKED: Mutating SCSI WRITE AND VERIFY command refused.",
                "NIST-CFTT-SWB-WR-02");
            return;
        case 0x41:
        case 0x93:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                opcode == 0x41 ? "WRITE SAME (10)" : "WRITE SAME (16)", "MUTATING_WRITE",
                "BLOQUEADO: Comando SCSI WRITE SAME capaz de rellenar/borrar multiples bloques rechazado.",
                "BLOCKED: SCSI WRITE SAME bulk overwrite/zeroing command refused.",
                "NIST-CFTT-SWB-WR-03");
            return;

        /* Blocked TRIM / UNMAP */
        case 0x42:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_TRIM_UNMAP,
                "UNMAP", "TRIM_UNMAP",
                "BLOQUEADO: Comando SCSI UNMAP (TRIM) rechazado; desasignar bloques destruye espacio no asignado.",
                "BLOCKED: SCSI UNMAP (TRIM) command refused; deallocating blocks destroys unallocated space.",
                "NIST-CFTT-SWB-TRIM-01");
            return;

        /* Blocked FORMAT / SANITIZE */
        case 0x04:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                "FORMAT UNIT", "FORMAT_SANITIZE",
                "BLOQUEADO: Comando destructivo SCSI FORMAT UNIT rechazado inmediatamente.",
                "BLOCKED: Destructive SCSI FORMAT UNIT command refused immediately.",
                "NIST-CFTT-SWB-FMT-01");
            return;
        case 0x48:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                "SANITIZE", "FORMAT_SANITIZE",
                "BLOQUEADO: Comando destructivo SCSI SANITIZE rechazado inmediatamente.",
                "BLOCKED: Destructive SCSI SANITIZE command refused immediately.",
                "NIST-CFTT-SWB-FMT-02");
            return;
        case 0x15:
        case 0x55:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                opcode == 0x15 ? "MODE SELECT (6)" : "MODE SELECT (10)", "CONFIG_MUTATION",
                "BLOQUEADO: Comando SCSI MODE SELECT altera parametros persistentes del dispositivo.",
                "BLOCKED: SCSI MODE SELECT alters persistent device mode parameters.",
                "NIST-CFTT-SWB-CFG-01");
            return;

        default:
            fill_result(out, AEGIS_PROTO_SCSI, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED,
                "SCSI_UNKNOWN_OPCODE", "FAIL_CLOSED",
                "BLOQUEADO (Fail-Closed): Opcode SCSI no incluido en lista blanca de solo lectura.",
                "BLOCKED (Fail-Closed): Unrecognized SCSI opcode is not on the read-only allowlist.",
                "NIST-CFTT-SWB-FC-01");
            return;
    }
}

void classify_ata(uint8_t opcode, uint8_t sub_opcode, AegisCommandClassification* out) {
    switch (opcode) {
        /* Allowed Read-Only ATA Commands */
        case 0xEC:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "IDENTIFY DEVICE", "READ_ONLY_QUERY",
                "Permitido: Comando ATA IDENTIFY DEVICE para inspeccionar modelo, serie y soporte HPA/DCO.",
                "Allowed: Read-only ATA IDENTIFY DEVICE query for model, serial, and HPA/DCO capabilities.",
                "NIST-CFTT-SWB-ATA-RO-01");
            return;
        case 0xB0:
            if (sub_opcode == 0x00 || sub_opcode == 0xD0 || sub_opcode == 0xD1 ||
                sub_opcode == 0xD5 || sub_opcode == 0xDA) {
                fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                    "SMART READ", "READ_ONLY_QUERY",
                    "Permitido: Lectura de telemetria SMART sin escritura en sectores de usuario.",
                    "Allowed: Read-only ATA SMART telemetry inspection.",
                    "NIST-CFTT-SWB-ATA-RO-02");
            } else {
                fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                    "SMART MUTATING SUBCOMMAND", "CONFIG_MUTATION",
                    "BLOQUEADO: Subcomando ATA SMART mutante (escritura de log/autoprueba/habilitacion) rechazado.",
                    "BLOCKED: Mutating ATA SMART subcommand (write log/offline test/enable-disable) refused.",
                    "NIST-CFTT-SWB-ATA-CFG-01");
            }
            return;
        case 0xF8:
        case 0x27:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                opcode == 0xF8 ? "READ NATIVE MAX ADDRESS" : "READ NATIVE MAX ADDRESS EXT", "READ_ONLY_QUERY",
                "Permitido: Consulta de capacidad nativa real del disco para detectar areas ocultas HPA.",
                "Allowed: Read-only query of true native max LBA to detect Host Protected Areas (HPA).",
                "NIST-CFTT-SWB-ATA-RO-03");
            return;
        case 0x20:
        case 0x24:
        case 0xC8:
        case 0x25:
        case 0x60:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                opcode == 0x20 ? "READ SECTORS" :
                opcode == 0x24 ? "READ SECTORS EXT" :
                opcode == 0xC8 ? "READ DMA" :
                opcode == 0x25 ? "READ DMA EXT" : "READ FPDMA QUEUED", "READ_DATA",
                "Permitido: Operacion ATA de lectura de sectores en modo forense.",
                "Allowed: Forensic ATA sector read operation.",
                "NIST-CFTT-SWB-ATA-RO-04");
            return;

        /* Blocked Mutating ATA Write Commands */
        case 0x30:
        case 0x34:
        case 0xCA:
        case 0x35:
        case 0x61:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                opcode == 0x30 ? "WRITE SECTORS" :
                opcode == 0x34 ? "WRITE SECTORS EXT" :
                opcode == 0xCA ? "WRITE DMA" :
                opcode == 0x35 ? "WRITE DMA EXT" : "WRITE FPDMA QUEUED", "MUTATING_WRITE",
                "BLOQUEADO: Comando ATA de escritura de sectores rechazado por politica forense.",
                "BLOCKED: Mutating ATA sector WRITE command refused by forensic write-block policy.",
                "NIST-CFTT-SWB-ATA-WR-01");
            return;

        /* Blocked ATA TRIM (Data Set Management) */
        case 0x06:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_TRIM_UNMAP,
                "DATA SET MANAGEMENT (TRIM)", "TRIM_UNMAP",
                "BLOQUEADO: Comando ATA DATA SET MANAGEMENT (TRIM) rechazado para proteger bloques borrados en SSD.",
                "BLOCKED: ATA DATA SET MANAGEMENT (TRIM) refused to protect unallocated SSD blocks.",
                "NIST-CFTT-SWB-ATA-TRIM-01");
            return;

        /* Blocked ATA HPA / DCO Mutation */
        case 0xF9:
        case 0x37:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_HPA_DCO,
                opcode == 0xF9 ? "SET MAX ADDRESS (HPA)" : "SET MAX ADDRESS EXT (HPA)", "HPA_DCO_MUTATION",
                "BLOQUEADO: Modificacion de Host Protected Area (HPA) rechazada; altera geometria visible del disco.",
                "BLOCKED: Host Protected Area (HPA) SET MAX modification refused; alters visible disk geometry.",
                "NIST-CFTT-SWB-ATA-HPA-01");
            return;
        case 0xB1:
            if (sub_opcode == 0xC2) {
                fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                    "DEVICE CONFIGURATION IDENTIFY (DCO)", "READ_ONLY_QUERY",
                    "Permitido: Consulta de solo lectura de Device Configuration Overlay (DCO).",
                    "Allowed: Read-only Device Configuration Overlay (DCO) IDENTIFY query.",
                    "NIST-CFTT-SWB-ATA-RO-05");
            } else {
                fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_HPA_DCO,
                    "DEVICE CONFIGURATION OVERLAY (DCO SET/RESTORE)", "HPA_DCO_MUTATION",
                    "BLOQUEADO: Comando de modificacion DCO rechazado para preservar configuracion de fabrica y evidencia.",
                    "BLOCKED: Mutating Device Configuration Overlay (DCO) command refused.",
                    "NIST-CFTT-SWB-ATA-DCO-01");
            }
            return;

        /* Blocked ATA Secure Erase / Sanitize */
        case 0xF4:
        case 0xB4:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                opcode == 0xF4 ? "SECURITY ERASE UNIT" : "SANITIZE DEVICE", "FORMAT_SANITIZE",
                "BLOQUEADO: Comando destructivo de borrado seguro ATA rechazado.",
                "BLOCKED: Destructive ATA Secure Erase / Sanitize command refused.",
                "NIST-CFTT-SWB-ATA-FMT-01");
            return;

        default:
            fill_result(out, AEGIS_PROTO_ATA, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED,
                "ATA_UNKNOWN_OPCODE", "FAIL_CLOSED",
                "BLOQUEADO (Fail-Closed): Opcode ATA no autorizado en lista blanca de solo lectura.",
                "BLOCKED (Fail-Closed): Unrecognized ATA opcode is not on the read-only allowlist.",
                "NIST-CFTT-SWB-FC-02");
            return;
    }
}

void classify_nvme(uint8_t opcode, uint8_t sub_opcode, AegisCommandClassification* out) {
    /* sub_opcode == 1 indicates Admin Command Set; 0 indicates NVM I/O Command Set */
    if (sub_opcode == 1) {
        switch (opcode) {
            case 0x06:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                    "NVMe ADMIN IDENTIFY", "READ_ONLY_QUERY",
                    "Permitido: Comando NVMe Admin IDENTIFY para consultar controlador y namespaces.",
                    "Allowed: Read-only NVMe Admin IDENTIFY controller/namespace query.",
                    "NIST-CFTT-SWB-NVME-RO-01");
                return;
            case 0x02:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                    "NVMe GET LOG PAGE (SMART/Health)", "READ_ONLY_QUERY",
                    "Permitido: Lectura de pagina de registro SMART/Health NVMe.",
                    "Allowed: Read-only NVMe SMART/Health Get Log Page query.",
                    "NIST-CFTT-SWB-NVME-RO-02");
                return;
            case 0x0A:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                    "NVMe GET FEATURES", "READ_ONLY_QUERY",
                    "Permitido: Consulta de caracteristicas del controlador NVMe.",
                    "Allowed: Read-only NVMe Get Features query.",
                    "NIST-CFTT-SWB-NVME-RO-03");
                return;
            case 0x80:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                    "NVMe FORMAT NVM", "FORMAT_SANITIZE",
                    "BLOQUEADO: Comando destructivo NVMe FORMAT NVM (0x80) rechazado inmediatamente.",
                    "BLOCKED: Destructive NVMe FORMAT NVM (0x80) command refused immediately.",
                    "NIST-CFTT-SWB-NVME-FMT-01");
                return;
            case 0x84:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                    "NVMe SANITIZE", "FORMAT_SANITIZE",
                    "BLOQUEADO: Comando destructivo NVMe SANITIZE (0x84) rechazado inmediatamente.",
                    "BLOCKED: Destructive NVMe SANITIZE (0x84) command refused immediately.",
                    "NIST-CFTT-SWB-NVME-FMT-02");
                return;
            default:
                fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED,
                    "NVME_ADMIN_UNKNOWN", "FAIL_CLOSED",
                    "BLOQUEADO (Fail-Closed): Comando NVMe Admin no autorizado en modo solo lectura.",
                    "BLOCKED (Fail-Closed): Unrecognized NVMe Admin opcode refused.",
                    "NIST-CFTT-SWB-FC-03");
                return;
        }
    }

    /* NVM I/O Command Set (and shorthand Admin Format/Sanitize 0x80/0x84 for convenience) */
    switch (opcode) {
        case 0x02:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "NVMe READ", "READ_DATA",
                "Permitido: Lectura NVMe I/O de bloques logicos en modo solo lectura.",
                "Allowed: Forensic NVMe I/O READ operation.",
                "NIST-CFTT-SWB-NVME-RO-04");
            return;
        case 0x06:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_ALLOW,
                "NVMe IDENTIFY", "READ_ONLY_QUERY",
                "Permitido: Consulta NVMe IDENTIFY sin modificacion de datos.",
                "Allowed: Read-only NVMe IDENTIFY query.",
                "NIST-CFTT-SWB-NVME-RO-01");
            return;
        case 0x01:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                "NVMe WRITE", "MUTATING_WRITE",
                "BLOQUEADO: Comando NVMe WRITE (0x01) rechazado para evitar alteracion de la evidencia.",
                "BLOCKED: Mutating NVMe WRITE (0x01) command refused to protect evidence.",
                "NIST-CFTT-SWB-NVME-WR-01");
            return;
        case 0x08:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_WRITE,
                "NVMe WRITE ZEROES", "MUTATING_WRITE",
                "BLOQUEADO: Comando NVMe WRITE ZEROES (0x08) rechazado; sobrescribe bloques con ceros.",
                "BLOCKED: Mutating NVMe WRITE ZEROES (0x08) command refused.",
                "NIST-CFTT-SWB-NVME-WR-02");
            return;
        case 0x09:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_TRIM_UNMAP,
                "NVMe DATASET MANAGEMENT (DEALLOCATE/TRIM)", "TRIM_UNMAP",
                "BLOQUEADO: Comando NVMe Dataset Management / Deallocate (0x09) rechazado para evitar TRIM.",
                "BLOCKED: NVMe Dataset Management / Deallocate (0x09) TRIM command refused.",
                "NIST-CFTT-SWB-NVME-TRIM-01");
            return;
        case 0x80:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                "NVMe FORMAT NVM", "FORMAT_SANITIZE",
                "BLOQUEADO: Comando destructivo NVMe FORMAT NVM (0x80) rechazado inmediatamente.",
                "BLOCKED: Destructive NVMe FORMAT NVM (0x80) command refused immediately.",
                "NIST-CFTT-SWB-NVME-FMT-01");
            return;
        case 0x84:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_FORMAT_SANITIZE,
                "NVMe SANITIZE", "FORMAT_SANITIZE",
                "BLOQUEADO: Comando destructivo NVMe SANITIZE (0x84) rechazado inmediatamente.",
                "BLOCKED: Destructive NVMe SANITIZE (0x84) command refused immediately.",
                "NIST-CFTT-SWB-NVME-FMT-02");
            return;
        default:
            fill_result(out, AEGIS_PROTO_NVME, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED,
                "NVME_UNKNOWN_OPCODE", "FAIL_CLOSED",
                "BLOQUEADO (Fail-Closed): Opcode NVMe no autorizado en lista blanca de solo lectura.",
                "BLOCKED (Fail-Closed): Unrecognized NVMe opcode is not on the read-only allowlist.",
                "NIST-CFTT-SWB-FC-04");
            return;
    }
}

} // namespace

extern "C" int aegis_classify_command(
    uint8_t protocol,
    uint8_t opcode,
    uint8_t sub_opcode,
    AegisCommandClassification* out
) {
    if (!out) {
        return -1;
    }
    switch (protocol) {
        case AEGIS_PROTO_SCSI:
            classify_scsi(opcode, sub_opcode, out);
            return 0;
        case AEGIS_PROTO_ATA:
            classify_ata(opcode, sub_opcode, out);
            return 0;
        case AEGIS_PROTO_NVME:
            classify_nvme(opcode, sub_opcode, out);
            return 0;
        default:
            fill_result(out, protocol, opcode, sub_opcode, AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED,
                "UNKNOWN_PROTOCOL", "FAIL_CLOSED",
                "BLOQUEADO (Fail-Closed): Protocolo de almacenamiento desconocido.",
                "BLOCKED (Fail-Closed): Unknown storage protocol.",
                "NIST-CFTT-SWB-FC-00");
            return -2;
    }
}
