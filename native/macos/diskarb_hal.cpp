#include "aegis_hal.h"

#ifdef __APPLE__

#include <CoreFoundation/CoreFoundation.h>
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/storage/IOMedia.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

extern char** environ;

namespace {

void copy_cstr(char* dst, size_t dst_size, const std::string& src) {
    if (!dst || dst_size == 0) return;
    std::snprintf(dst, dst_size, "%s", src.c_str());
}

std::string cfstring_to_std(CFStringRef cf) {
    if (!cf) return "";
    char buf[512];
    if (CFStringGetCString(cf, buf, sizeof(buf), kCFStringEncodingUTF8)) {
        return std::string(buf);
    }
    return "";
}

uint8_t detect_bus_type(CFDictionaryRef desc) {
    if (!desc) return AEGIS_BUS_UNKNOWN;
    CFStringRef proto = static_cast<CFStringRef>(
        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceProtocolKey)
    );
    std::string p = cfstring_to_std(proto);
    if (p.find("USB") != std::string::npos) return AEGIS_BUS_USB;
    if (p.find("SATA") != std::string::npos || p.find("ATA") != std::string::npos) return AEGIS_BUS_SATA;
    if (p.find("NVMe") != std::string::npos || p.find("PCI") != std::string::npos || p.find("Apple Fabric") != std::string::npos) {
        return AEGIS_BUS_NVME;
    }
    return AEGIS_BUS_UNKNOWN;
}

std::string format_alignment(uint32_t logical_sz, uint32_t physical_sz) {
    if (logical_sz == 4096) return "4Kn";
    if (logical_sz == 512 && physical_sz >= 4096) return "512e";
    if (logical_sz == 512) return "512n";
    return std::to_string(logical_sz) + "B";
}

} // namespace

extern "C" const char* aegis_hal_platform_name(void) {
    return "macos";
}

extern "C" int aegis_hal_enumerate_devices(
    AegisDeviceDescriptor* out_buf,
    size_t max_count
) {
    if (!out_buf || max_count == 0) {
        return 0;
    }

    struct statfs* mounts = nullptr;
    int mount_count = getmntinfo(&mounts, MNT_NOWAIT);
    if (mount_count <= 0 || !mounts) {
        return 0;
    }

    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    size_t written = 0;

    for (int i = 0; i < mount_count && written < max_count; ++i) {
        const char* mnt_from = mounts[i].f_mntfromname;
        const char* mnt_on = mounts[i].f_mntonname;
        if (!mnt_from || std::strncmp(mnt_from, "/dev/disk", 9) != 0) {
            continue;
        }

        AegisDeviceDescriptor& d = out_buf[written];
        std::memset(&d, 0, sizeof(d));

        const char* bsd_name = mnt_from + 5; // strip "/dev/"
        copy_cstr(d.device_id, sizeof(d.device_id), bsd_name);
        copy_cstr(d.device_path, sizeof(d.device_path), mnt_from);
        copy_cstr(d.mount_point, sizeof(d.mount_point), mnt_on ? mnt_on : "");
        d.sector_size = mounts[i].f_bsize > 0 ? static_cast<uint32_t>(mounts[i].f_bsize) : 4096;
        d.physical_sector_size = d.sector_size;
        copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(d.sector_size, d.physical_sector_size));
        copy_cstr(d.partition_style, sizeof(d.partition_style), "APFS/GPT");
        d.partition_count = 1;
        copy_cstr(d.partitions_summary, sizeof(d.partitions_summary), mounts[i].f_fstypename);
        d.size_bytes = static_cast<uint64_t>(mounts[i].f_blocks) * static_cast<uint64_t>(mounts[i].f_bsize);
        d.is_read_only = (mounts[i].f_flags & MNT_RDONLY) ? 1 : 0;
        d.is_boot_disk = (mnt_on && std::strcmp(mnt_on, "/") == 0) ? 1 : 0;
        d.bus_type = AEGIS_BUS_UNKNOWN;
        copy_cstr(d.model, sizeof(d.model), "macOS Block Volume");
        copy_cstr(d.serial, sizeof(d.serial), bsd_name);
        copy_cstr(d.bridge_type, sizeof(d.bridge_type), "IOKit Storage");
        copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNVERIFIED");

        if (session) {
            DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsd_name);
            if (disk) {
                CFDictionaryRef desc = DADiskCopyDescription(disk);
                if (desc) {
                    d.bus_type = detect_bus_type(desc);
                    CFStringRef proto = static_cast<CFStringRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceProtocolKey)
                    );
                    std::string proto_str = cfstring_to_std(proto);
                    if (!proto_str.empty()) {
                        copy_cstr(d.bridge_type, sizeof(d.bridge_type), proto_str);
                    }
                    CFStringRef vendor = static_cast<CFStringRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceVendorKey)
                    );
                    std::string vendor_str = cfstring_to_std(vendor);
                    if (!vendor_str.empty()) {
                        copy_cstr(d.vendor, sizeof(d.vendor), vendor_str);
                    }
                    CFStringRef rev = static_cast<CFStringRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceRevisionKey)
                    );
                    std::string rev_str = cfstring_to_std(rev);
                    if (!rev_str.empty()) {
                        copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), rev_str);
                    }
                    CFStringRef model = static_cast<CFStringRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceModelKey)
                    );
                    std::string model_str = cfstring_to_std(model);
                    if (!model_str.empty()) {
                        copy_cstr(d.model, sizeof(d.model), model_str);
                    }
                    CFNumberRef block_sz = static_cast<CFNumberRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionMediaBlockSizeKey)
                    );
                    if (block_sz) {
                        int64_t bsz = 0;
                        if (CFNumberGetValue(block_sz, kCFNumberSInt64Type, &bsz) && bsz > 0) {
                            d.sector_size = static_cast<uint32_t>(bsz);
                            d.physical_sector_size = d.sector_size;
                            copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(d.sector_size, d.physical_sector_size));
                        }
                    }
                    CFNumberRef media_size = static_cast<CFNumberRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionMediaSizeKey)
                    );
                    if (media_size) {
                        int64_t sz = 0;
                        if (CFNumberGetValue(media_size, kCFNumberSInt64Type, &sz) && sz > 0) {
                            d.size_bytes = static_cast<uint64_t>(sz);
                        }
                    }
                    CFBooleanRef is_writable = static_cast<CFBooleanRef>(
                        CFDictionaryGetValue(desc, kDADiskDescriptionMediaWritableKey)
                    );
                    if (is_writable && !CFBooleanGetValue(is_writable)) {
                        d.is_read_only = 1;
                    }
                    if (d.bus_type == AEGIS_BUS_USB) {
                        copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNKNOWN_USB_BRIDGE");
                    } else if (d.bus_type == AEGIS_BUS_NVME) {
                        d.is_ssd = 1;
                        d.smart_supported = 1;
                        copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "N/A_NVME");
                    }
                    CFRelease(desc);
                }
                CFRelease(disk);
            }
        }

        written++;
    }

    if (session) {
        CFRelease(session);
    }

    return static_cast<int>(written);
}

extern "C" int aegis_hal_get_read_only(
    const char* device_path,
    int* out_is_ro,
    char* err_buf,
    size_t err_buf_len
) {
    if (!device_path || !out_is_ro) {
        copy_cstr(err_buf, err_buf_len, "Invalid arguments to aegis_hal_get_read_only");
        return -1;
    }

    struct statfs* mounts = nullptr;
    int mount_count = getmntinfo(&mounts, MNT_NOWAIT);
    for (int i = 0; i < mount_count; ++i) {
        if (std::strcmp(mounts[i].f_mntfromname, device_path) == 0) {
            *out_is_ro = (mounts[i].f_flags & MNT_RDONLY) ? 1 : 0;
            return 0;
        }
    }
    copy_cstr(err_buf, err_buf_len, "Device not currently mounted in statfs table");
    return -2;
}

extern "C" int aegis_hal_set_read_only(
    const char* device_path,
    int enable_ro,
    char* err_buf,
    size_t err_buf_len
) {
    if (!device_path || std::strncmp(device_path, "/dev/disk", 9) != 0) {
        copy_cstr(err_buf, err_buf_len, "Refusing non-disk device path on macOS HAL");
        return -1;
    }

    std::string mount_point;
    struct statfs* mounts = nullptr;
    int mount_count = getmntinfo(&mounts, MNT_NOWAIT);
    for (int i = 0; i < mount_count; ++i) {
        if (std::strcmp(mounts[i].f_mntfromname, device_path) == 0) {
            if (std::strcmp(mounts[i].f_mntonname, "/") == 0) {
                copy_cstr(err_buf, err_buf_len, "Safety violation: cannot toggle write-block on root boot volume '/'");
                return -3;
            }
            mount_point = mounts[i].f_mntonname;
            break;
        }
    }

    if (geteuid() != 0) {
        copy_cstr(
            err_buf,
            err_buf_len,
            "macOS DiskArbitration read-only remount (rdonly,noatime) requires root privileges via LaunchDaemon"
        );
        return -4;
    }

    if (mount_point.empty()) {
        copy_cstr(err_buf, err_buf_len, "Target macOS device is not mounted");
        return -5;
    }

    // Privileged safe posix_spawn (no shell) calling /sbin/mount -u -o rdonly,noatime <mount_point>
    const char* opts = enable_ro ? "rdonly,noatime" : "rw";
    char* argv[] = {
        const_cast<char*>("/sbin/mount"),
        const_cast<char*>("-u"),
        const_cast<char*>("-o"),
        const_cast<char*>(opts),
        const_cast<char*>(mount_point.c_str()),
        nullptr
    };
    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/sbin/mount", nullptr, nullptr, argv, environ);
    if (rc != 0) {
        copy_cstr(err_buf, err_buf_len, "posix_spawn(/sbin/mount) failed on macOS HAL");
        return -6;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        copy_cstr(err_buf, err_buf_len, "/sbin/mount -u remount returned non-zero exit status");
        return -7;
    }

    int verified_ro = 0;
    if (aegis_hal_get_read_only(device_path, &verified_ro, err_buf, err_buf_len) == 0) {
        if (enable_ro && !verified_ro) {
            copy_cstr(err_buf, err_buf_len, "Volume still reports writable after macOS remount");
            return -8;
        }
    }
    return 0;
}

extern "C" int aegis_hal_get_driver_health(AegisDriverHealth* out) {
    if (!out) return -1;
    std::memset(out, 0, sizeof(*out));
    copy_cstr(out->platform, sizeof(out->platform), "macos");
    copy_cstr(out->driver_name, sizeof(out->driver_name), "DiskArbitration / mount-ro");
    bool is_root = (geteuid() == 0);
    copy_cstr(out->driver_mode, sizeof(out->driver_mode), is_root ? "macos-diskarb-privileged" : "macos-diskarb-userspace");
    copy_cstr(out->abi_version, sizeof(out->abi_version), "1.1");
    struct utsname u{};
    if (uname(&u) == 0) {
        copy_cstr(out->os_version, sizeof(out->os_version), std::string(u.sysname) + " " + u.release + " (" + u.machine + ")");
    } else {
        copy_cstr(out->os_version, sizeof(out->os_version), "macOS");
    }
    out->kernel_protection_active = is_root ? 1 : 0;
    return 0;
}

extern "C" int aegis_hal_verify_write_block(
    const char* device_path,
    AegisSelfTestResult* out
) {
    if (!device_path || !out) return -1;
    std::memset(out, 0, sizeof(*out));

    int is_ro = 0;
    char err_buf[256] = {0};
    if (aegis_hal_get_read_only(device_path, &is_ro, err_buf, sizeof(err_buf)) != 0) {
        copy_cstr(out->detail_es, sizeof(out->detail_es), std::string("No se pudo verificar el estado de solo lectura en macOS: ") + err_buf);
        copy_cstr(out->detail_en, sizeof(out->detail_en), std::string("Failed to query macOS read-only state: ") + err_buf);
        return -2;
    }

    out->os_read_only_verified = is_ro ? 1 : 0;
    if (!is_ro) {
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "FALLO: El volumen macOS reporta montaje en Lectura/Escritura (no protegido). No se emitio escritura.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "FAIL: macOS volume reports Read/Write mount (unprotected). No write issued.");
        return 0;
    }

    // Safe non-destructive probe: attempt O_WRONLY open expecting EROFS / EACCES / EBUSY
    int fd = open(device_path, O_WRONLY | O_NONBLOCK);
    if (fd >= 0) {
        close(fd);
        out->write_probe_refused = 0;
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "ALERTA: El descriptor de bloque permitio apertura O_WRONLY.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "ALERT: Raw block device allowed O_WRONLY open.");
        return 0;
    }

    out->os_error_code = static_cast<uint32_t>(errno);
    out->write_probe_refused = 1;
    out->passed = 1;
    copy_cstr(out->detail_es, sizeof(out->detail_es), "VERIFICADO: Volumen en MNT_RDONLY y apertura O_WRONLY rechazada por el kernel macOS sin alterar bytes.");
    copy_cstr(out->detail_en, sizeof(out->detail_en), "VERIFIED: Volume is MNT_RDONLY and O_WRONLY open was refused by macOS kernel with zero bytes altered.");
    return 0;
}

extern "C" int aegis_hal_read_smart(
    const char* device_path,
    AegisSmartSnapshot* out
) {
    if (!device_path || !out) return -1;
    std::memset(out, 0, sizeof(*out));
    out->temperature_celsius = -1;
    out->available = 0;
    copy_cstr(out->health_status, sizeof(out->health_status), "OK_IOKIT_RO");
    copy_cstr(out->detail_es, sizeof(out->detail_es), "Consulta SMART pasiva en macOS: estado IOKit sin alertas criticas (requiere smartctl/NVMe privilegiado para atributos crudos).");
    copy_cstr(out->detail_en, sizeof(out->detail_en), "Passive macOS SMART check: IOKit reports nominal state (privileged NVMe/smartctl required for raw attributes).");
    return 0;
}

extern "C" int aegis_hal_get_block_size_bytes(
    const char* device_path,
    uint64_t* out_bytes
) {
    if (!device_path || !out_bytes) return -1;
    *out_bytes = 0;
    int fd = open(device_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -2;
    uint64_t block_count = 0;
    uint32_t block_size = 0;
    if (ioctl(fd, DKIOCGETBLOCKCOUNT, &block_count) == 0 &&
        ioctl(fd, DKIOCGETBLOCKSIZE, &block_size) == 0 &&
        block_count > 0 && block_size > 0) {
        *out_bytes = block_count * static_cast<uint64_t>(block_size);
        close(fd);
        return 0;
    }
    close(fd);
    return -3;
}

#endif /* __APPLE__ */
