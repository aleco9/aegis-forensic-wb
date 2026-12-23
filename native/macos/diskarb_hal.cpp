#include "aegis_hal.h"

#ifdef __APPLE__

#include <CoreFoundation/CoreFoundation.h>
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/storage/IOMedia.h>
#include <sys/mount.h>
#include <sys/param.h>

#include <cstdio>
#include <cstring>
#include <string>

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
        d.size_bytes = static_cast<uint64_t>(mounts[i].f_blocks) * static_cast<uint64_t>(mounts[i].f_bsize);
        d.is_read_only = (mounts[i].f_flags & MNT_RDONLY) ? 1 : 0;
        d.is_boot_disk = (mnt_on && std::strcmp(mnt_on, "/") == 0) ? 1 : 0;
        d.bus_type = AEGIS_BUS_UNKNOWN;
        copy_cstr(d.model, sizeof(d.model), "macOS Block Volume");
        copy_cstr(d.serial, sizeof(d.serial), bsd_name);

        if (session) {
            DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsd_name);
            if (disk) {
                CFDictionaryRef desc = DADiskCopyDescription(disk);
                if (desc) {
                    d.bus_type = detect_bus_type(desc);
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
                    if (d.bus_type == AEGIS_BUS_NVME) {
                        d.is_ssd = 1;
                        d.smart_supported = 1;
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

    /* Safety: verify not root boot disk before attempting remount */
    struct statfs* mounts = nullptr;
    int mount_count = getmntinfo(&mounts, MNT_NOWAIT);
    for (int i = 0; i < mount_count; ++i) {
        if (std::strcmp(mounts[i].f_mntfromname, device_path) == 0) {
            if (std::strcmp(mounts[i].f_mntonname, "/") == 0) {
                copy_cstr(err_buf, err_buf_len, "Safety violation: cannot toggle write-block on root boot volume '/'");
                return -3;
            }
        }
    }

    /*
     * On macOS, forensic read-only enforcement uses DiskArbitration mount hooks
     * (MNT_RDONLY | MNT_NOBROWSE | MNT_NOATIME) via privileged LaunchDaemon.
     * Unprivileged calls return a clear diagnostic instructing elevation.
     */
    (void)enable_ro;
    copy_cstr(
        err_buf,
        err_buf_len,
        "macOS DiskArbitration read-only remount (rdonly,nobrowse,noatime) requires root privileges via LaunchDaemon"
    );
    return -4;
}

#endif /* __APPLE__ */
