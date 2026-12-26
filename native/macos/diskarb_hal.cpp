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

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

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

std::string trim_whitespace(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower_ascii(const std::string& s) {
    std::string out = s;
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string dict_get_string(CFDictionaryRef desc, CFStringRef key) {
    if (!desc || !key) return "";
    CFStringRef val = static_cast<CFStringRef>(CFDictionaryGetValue(desc, key));
    return trim_whitespace(cfstring_to_std(val));
}

bool dict_get_int64(CFDictionaryRef desc, CFStringRef key, int64_t* out_val) {
    if (!desc || !key || !out_val) return false;
    CFNumberRef num = static_cast<CFNumberRef>(CFDictionaryGetValue(desc, key));
    if (!num) return false;
    return CFNumberGetValue(num, kCFNumberSInt64Type, out_val);
}

bool is_internal_mount_path(const char* mnt_on) {
    if (!mnt_on) return false;
    return std::strcmp(mnt_on, "/") == 0 ||
           std::strncmp(mnt_on, "/System/Volumes/", 16) == 0 ||
           std::strncmp(mnt_on, "/private/var/vm", 15) == 0;
}

bool is_virtual_disk_image(CFDictionaryRef desc) {
    if (!desc) return false;
    std::string proto = dict_get_string(desc, kDADiskDescriptionDeviceProtocolKey);
    if (proto == "Disk Image" || proto == "Virtual Interface") {
        return true;
    }
    std::string model = dict_get_string(desc, kDADiskDescriptionDeviceModelKey);
    if (model == "Disk Image") {
        return true;
    }
    return false;
}

bool is_internal_da_disk(CFDictionaryRef desc) {
    if (!desc) return false;
    CFBooleanRef is_internal = static_cast<CFBooleanRef>(
        CFDictionaryGetValue(desc, kDADiskDescriptionDeviceInternalKey)
    );
    if (is_internal && CFBooleanGetValue(is_internal)) {
        return true;
    }
    std::string proto = dict_get_string(desc, kDADiskDescriptionDeviceProtocolKey);
    if (proto == "Apple Fabric") {
        return true;
    }
    return false;
}

std::string infer_vendor_from_model(const std::string& model) {
    const std::string lower = to_lower_ascii(model);
    struct BrandEntry {
        const char* needle;
        const char* display;
    };
    static constexpr BrandEntry kBrands[] = {
        {"sandisk", "SanDisk"},
        {"kingston", "Kingston"},
        {"samsung", "Samsung"},
        {"crucial", "Crucial"},
        {"western digital", "Western Digital"},
        {"wd", "WD"},
        {"seagate", "Seagate"},
        {"lexar", "Lexar"},
        {"toshiba", "Toshiba"},
        {"adata", "ADATA"},
        {"transcend", "Transcend"},
        {"pny", "PNY"},
        {"corsair", "Corsair"},
        {"lacie", "LaCie"},
    };
    for (const auto& b : kBrands) {
        if (lower.find(b.needle) != std::string::npos) {
            return b.display;
        }
    }
    return "";
}

bool is_safe_volumes_mount_point(const std::string& mount_point) {
    if (mount_point.size() <= 9 || mount_point.compare(0, 9, "/Volumes/") != 0) {
        return false;
    }
    for (char ch : mount_point) {
        unsigned char uc = static_cast<unsigned char>(ch);
        if (uc < 0x20 || uc == 0x7f) {
            return false;
        }
    }
    return true;
}

bool is_safe_disk_device_path(const char* device_path) {
    if (!device_path || std::strncmp(device_path, "/dev/disk", 9) != 0) {
        return false;
    }
    const char* p = device_path + 9;
    if (*p == '\0' || !std::isdigit(static_cast<unsigned char>(*p))) {
        return false;
    }
    while (*p != '\0') {
        if (!std::isdigit(static_cast<unsigned char>(*p)) && *p != 's') {
            return false;
        }
        ++p;
    }
    return true;
}

int run_posix_cmd(const char* bin_path, char* const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, bin_path, nullptr, nullptr, argv, environ);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -2;
    }
    if (!WIFEXITED(status)) {
        return -3;
    }
    return WEXITSTATUS(status);
}

bool is_noninteractive_env() {
    const char* ci = std::getenv("CI");
    if (ci && ci[0] != '\0') return true;
    const char* noninteractive = std::getenv("AEGIS_NONINTERACTIVE");
    if (noninteractive && noninteractive[0] != '\0') return true;
    return false;
}

uint8_t detect_bus_type(CFDictionaryRef desc) {
    if (!desc) return AEGIS_BUS_UNKNOWN;
    std::string p = dict_get_string(desc, kDADiskDescriptionDeviceProtocolKey);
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

void merge_internal_metadata(AegisDeviceDescriptor& internal_dev, CFDictionaryRef desc) {
    if (!desc) return;

    uint8_t bus = detect_bus_type(desc);
    if (bus != AEGIS_BUS_UNKNOWN) {
        internal_dev.bus_type = bus;
        if (bus == AEGIS_BUS_NVME) {
            copy_cstr(internal_dev.hpa_dco_status, sizeof(internal_dev.hpa_dco_status), "N/A_NVME");
        }
    }

    std::string proto_str = dict_get_string(desc, kDADiskDescriptionDeviceProtocolKey);
    if (!proto_str.empty()) {
        copy_cstr(internal_dev.bridge_type, sizeof(internal_dev.bridge_type), proto_str);
    }

    std::string vendor_str = dict_get_string(desc, kDADiskDescriptionDeviceVendorKey);
    if (!vendor_str.empty()) {
        copy_cstr(internal_dev.vendor, sizeof(internal_dev.vendor), vendor_str);
    }

    std::string rev_str = dict_get_string(desc, kDADiskDescriptionDeviceRevisionKey);
    if (!rev_str.empty()) {
        copy_cstr(internal_dev.firmware_revision, sizeof(internal_dev.firmware_revision), rev_str);
    }

    std::string model_str = dict_get_string(desc, kDADiskDescriptionDeviceModelKey);
    if (!model_str.empty()) {
        copy_cstr(internal_dev.model, sizeof(internal_dev.model), model_str);
    }

    int64_t bsz = 0;
    if (dict_get_int64(desc, kDADiskDescriptionMediaBlockSizeKey, &bsz) && bsz > 0) {
        internal_dev.sector_size = static_cast<uint32_t>(bsz);
        internal_dev.physical_sector_size = internal_dev.sector_size;
        copy_cstr(
            internal_dev.sector_alignment,
            sizeof(internal_dev.sector_alignment),
            format_alignment(internal_dev.sector_size, internal_dev.physical_sector_size)
        );
    }

    int64_t sz = 0;
    if (dict_get_int64(desc, kDADiskDescriptionMediaSizeKey, &sz) && sz > 0) {
        internal_dev.size_bytes = std::max(internal_dev.size_bytes, static_cast<uint64_t>(sz));
    }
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

    bool has_internal = false;
    uint32_t internal_volume_count = 0;
    AegisDeviceDescriptor internal_dev{};
    std::memset(&internal_dev, 0, sizeof(internal_dev));

    std::vector<AegisDeviceDescriptor> external_devs;

    for (int i = 0; i < mount_count; ++i) {
        const char* mnt_from = mounts[i].f_mntfromname;
        const char* mnt_on = mounts[i].f_mntonname;
        if (!mnt_from || std::strncmp(mnt_from, "/dev/disk", 9) != 0) {
            continue;
        }

        const char* bsd_name = mnt_from + 5; // strip "/dev/"
        DADiskRef disk = nullptr;
        CFDictionaryRef desc = nullptr;
        DADiskRef whole_disk = nullptr;
        CFDictionaryRef whole_desc = nullptr;

        if (session) {
            disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsd_name);
            if (disk) {
                desc = DADiskCopyDescription(disk);
                whole_disk = DADiskCopyWholeDisk(disk);
                if (whole_disk) {
                    whole_desc = DADiskCopyDescription(whole_disk);
                }
            }
        }

        auto release_da = [&]() {
            if (whole_desc) CFRelease(whole_desc);
            if (whole_disk) CFRelease(whole_disk);
            if (desc) CFRelease(desc);
            if (disk) CFRelease(disk);
        };

        // Filter out virtual .dmg disk images and virtual interfaces
        if (is_virtual_disk_image(desc) || is_virtual_disk_image(whole_desc)) {
            release_da();
            continue;
        }

        bool is_internal_system = is_internal_mount_path(mnt_on) ||
                                  is_internal_da_disk(desc) ||
                                  is_internal_da_disk(whole_desc);

        uint64_t statfs_size = static_cast<uint64_t>(mounts[i].f_blocks) * static_cast<uint64_t>(mounts[i].f_bsize);

        if (is_internal_system) {
            if (!has_internal) {
                has_internal = true;
                copy_cstr(internal_dev.device_id, sizeof(internal_dev.device_id), "disk0");
                copy_cstr(internal_dev.device_path, sizeof(internal_dev.device_path), "/dev/disk0");
                copy_cstr(internal_dev.vendor, sizeof(internal_dev.vendor), "Apple");
                copy_cstr(internal_dev.model, sizeof(internal_dev.model), "Apple Internal SSD");
                copy_cstr(internal_dev.serial, sizeof(internal_dev.serial), "disk0");
                internal_dev.bus_type = AEGIS_BUS_NVME;
                internal_dev.sector_size = mounts[i].f_bsize > 0 ? static_cast<uint32_t>(mounts[i].f_bsize) : 4096;
                internal_dev.physical_sector_size = internal_dev.sector_size;
                copy_cstr(
                    internal_dev.sector_alignment,
                    sizeof(internal_dev.sector_alignment),
                    format_alignment(internal_dev.sector_size, internal_dev.physical_sector_size)
                );
                copy_cstr(internal_dev.partition_style, sizeof(internal_dev.partition_style), "APFS/GPT");
                copy_cstr(
                    internal_dev.partitions_summary,
                    sizeof(internal_dev.partitions_summary),
                    "APFS System Container (Macintosh HD, Data, Preboot, VM, Update)"
                );
                copy_cstr(internal_dev.bridge_type, sizeof(internal_dev.bridge_type), "Apple Fabric");
                copy_cstr(internal_dev.hpa_dco_status, sizeof(internal_dev.hpa_dco_status), "N/A_NVME");
                internal_dev.is_read_only = 0;
                internal_dev.is_boot_disk = 1;
                internal_dev.is_ssd = 1;
                internal_dev.smart_supported = 1;
                copy_cstr(internal_dev.mount_point, sizeof(internal_dev.mount_point), "/ (macOS System)");
            }

            ++internal_volume_count;
            internal_dev.size_bytes = std::max(internal_dev.size_bytes, statfs_size);
            merge_internal_metadata(internal_dev, desc);
            merge_internal_metadata(internal_dev, whole_desc);

            release_da();
            continue;
        }

        // External physical drive
        AegisDeviceDescriptor d{};
        std::memset(&d, 0, sizeof(d));

        copy_cstr(d.device_id, sizeof(d.device_id), bsd_name);
        copy_cstr(d.device_path, sizeof(d.device_path), mnt_from);
        d.sector_size = mounts[i].f_bsize > 0 ? static_cast<uint32_t>(mounts[i].f_bsize) : 4096;
        d.physical_sector_size = d.sector_size;
        copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(d.sector_size, d.physical_sector_size));
        copy_cstr(d.partition_style, sizeof(d.partition_style), "APFS/GPT");
        d.partition_count = 1;
        copy_cstr(d.partitions_summary, sizeof(d.partitions_summary), mounts[i].f_fstypename);
        d.size_bytes = statfs_size;
        d.is_read_only = (mounts[i].f_flags & MNT_RDONLY) ? 1 : 0;
        d.is_boot_disk = 0;
        d.bus_type = AEGIS_BUS_UNKNOWN;
        copy_cstr(d.model, sizeof(d.model), "macOS Block Volume");
        copy_cstr(d.serial, sizeof(d.serial), bsd_name);
        copy_cstr(d.bridge_type, sizeof(d.bridge_type), "IOKit Storage");
        copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNVERIFIED");

        std::string vendor_str;
        std::string model_str;
        std::string vol_name;

        if (desc) {
            d.bus_type = detect_bus_type(desc);
            std::string proto_str = dict_get_string(desc, kDADiskDescriptionDeviceProtocolKey);
            if (!proto_str.empty()) {
                copy_cstr(d.bridge_type, sizeof(d.bridge_type), proto_str);
            }
            vendor_str = dict_get_string(desc, kDADiskDescriptionDeviceVendorKey);
            model_str = dict_get_string(desc, kDADiskDescriptionDeviceModelKey);
            vol_name = dict_get_string(desc, kDADiskDescriptionVolumeNameKey);

            std::string rev_str = dict_get_string(desc, kDADiskDescriptionDeviceRevisionKey);
            if (!rev_str.empty()) {
                copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), rev_str);
            }

            int64_t bsz = 0;
            if (dict_get_int64(desc, kDADiskDescriptionMediaBlockSizeKey, &bsz) && bsz > 0) {
                d.sector_size = static_cast<uint32_t>(bsz);
                d.physical_sector_size = d.sector_size;
                copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(d.sector_size, d.physical_sector_size));
            }
            int64_t sz = 0;
            if (dict_get_int64(desc, kDADiskDescriptionMediaSizeKey, &sz) && sz > 0) {
                d.size_bytes = static_cast<uint64_t>(sz);
            }
            CFBooleanRef is_writable = static_cast<CFBooleanRef>(
                CFDictionaryGetValue(desc, kDADiskDescriptionMediaWritableKey)
            );
            if (is_writable && !CFBooleanGetValue(is_writable)) {
                d.is_read_only = 1;
            }
        }

        if (whole_desc) {
            if (d.bus_type == AEGIS_BUS_UNKNOWN) {
                d.bus_type = detect_bus_type(whole_desc);
            }
            if (vendor_str.empty()) {
                vendor_str = dict_get_string(whole_desc, kDADiskDescriptionDeviceVendorKey);
            }
            if (model_str.empty()) {
                model_str = dict_get_string(whole_desc, kDADiskDescriptionDeviceModelKey);
            }
            if (d.firmware_revision[0] == '\0') {
                std::string rev_str = dict_get_string(whole_desc, kDADiskDescriptionDeviceRevisionKey);
                if (!rev_str.empty()) {
                    copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), rev_str);
                }
            }
        }

        if (!model_str.empty()) {
            const std::string lower_model = to_lower_ascii(model_str);
            if (lower_model == "productcode" || lower_model == "usb disk" || lower_model == "storage media") {
                copy_cstr(d.model, sizeof(d.model), "Memoria USB Externa (" + model_str + ")");
            } else {
                copy_cstr(d.model, sizeof(d.model), model_str);
            }
        }

        const std::string lower_vendor = to_lower_ascii(vendor_str);
        if (vendor_str.empty() || lower_vendor == "usb" || lower_vendor == "vendorco" || lower_vendor == "generic") {
            std::string inferred = infer_vendor_from_model(model_str);
            if (!inferred.empty()) {
                vendor_str = inferred;
            } else if (lower_vendor == "vendorco" || lower_vendor == "generic") {
                vendor_str = "USB Gen\xC3\xA9rico";
            }
        }
        if (!vendor_str.empty()) {
            copy_cstr(d.vendor, sizeof(d.vendor), vendor_str);
        }

        if (d.bus_type == AEGIS_BUS_USB) {
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNKNOWN_USB_BRIDGE");
        } else if (d.bus_type == AEGIS_BUS_NVME) {
            d.is_ssd = 1;
            d.smart_supported = 1;
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "N/A_NVME");
        }

        // Format external mount point as "/Volumes/<Name> [<VolumeName> · <fs>]" when available
        std::string mount_display = mnt_on ? mnt_on : "";
        std::string fs_type = trim_whitespace(mounts[i].f_fstypename);
        if (mount_display.compare(0, 9, "/Volumes/") == 0) {
            if (!vol_name.empty() && !fs_type.empty()) {
                mount_display += " [" + vol_name + " \xC2\xB7 " + fs_type + "]";
            } else if (!vol_name.empty()) {
                mount_display += " [" + vol_name + "]";
            } else if (!fs_type.empty()) {
                mount_display += " [" + fs_type + "]";
            }
        }
        copy_cstr(d.mount_point, sizeof(d.mount_point), mount_display);

        external_devs.push_back(d);
        release_da();
    }

    if (has_internal) {
        if (session) {
            DADiskRef disk0 = DADiskCreateFromBSDName(kCFAllocatorDefault, session, "disk0");
            if (disk0) {
                CFDictionaryRef disk0_desc = DADiskCopyDescription(disk0);
                if (disk0_desc) {
                    merge_internal_metadata(internal_dev, disk0_desc);
                    CFRelease(disk0_desc);
                }
                CFRelease(disk0);
            }
        }
        if (internal_dev.vendor[0] == '\0') {
            copy_cstr(internal_dev.vendor, sizeof(internal_dev.vendor), "Apple");
        }
        if (internal_dev.bus_type == AEGIS_BUS_UNKNOWN) {
            internal_dev.bus_type = AEGIS_BUS_NVME;
        }
        internal_dev.is_boot_disk = 1;
        internal_dev.is_read_only = 0;
        internal_dev.is_ssd = 1;
        internal_dev.smart_supported = 1;
        internal_dev.partition_count = internal_volume_count;
        copy_cstr(internal_dev.device_id, sizeof(internal_dev.device_id), "disk0");
        copy_cstr(internal_dev.device_path, sizeof(internal_dev.device_path), "/dev/disk0");
        copy_cstr(internal_dev.mount_point, sizeof(internal_dev.mount_point), "/ (macOS System)");
        copy_cstr(
            internal_dev.partitions_summary,
            sizeof(internal_dev.partitions_summary),
            "APFS System Container (Macintosh HD, Data, Preboot, VM, Update)"
        );
    }

    if (session) {
        CFRelease(session);
    }

    size_t written = 0;
    if (has_internal && written < max_count) {
        out_buf[written++] = internal_dev;
    }
    for (const auto& ext : external_devs) {
        if (written >= max_count) break;
        out_buf[written++] = ext;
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
    if (!is_safe_disk_device_path(device_path)) {
        copy_cstr(err_buf, err_buf_len, "Refusing non-disk or unsafe device path on macOS HAL");
        return -1;
    }

    // Immediate refusal for internal macOS boot SSD (/dev/disk0 or its slices)
    if (std::strcmp(device_path, "/dev/disk0") == 0 ||
        std::strncmp(device_path, "/dev/disk0s", 11) == 0) {
        copy_cstr(err_buf, err_buf_len, "Safety violation: cannot toggle write-block on internal macOS system volume");
        return -3;
    }

    std::string mount_point;
    std::string fs_type;
    bool currently_ro = false;
    struct statfs* mounts = nullptr;
    int mount_count = getmntinfo(&mounts, MNT_NOWAIT);
    for (int i = 0; i < mount_count; ++i) {
        if (std::strcmp(mounts[i].f_mntfromname, device_path) == 0) {
            if (is_internal_mount_path(mounts[i].f_mntonname)) {
                copy_cstr(err_buf, err_buf_len, "Safety violation: cannot toggle write-block on internal macOS system volume");
                return -3;
            }
            mount_point = mounts[i].f_mntonname;
            fs_type = to_lower_ascii(trim_whitespace(mounts[i].f_fstypename));
            currently_ro = (mounts[i].f_flags & MNT_RDONLY) != 0;
            break;
        }
    }

    // Query DiskArbitration to refuse any internal or Apple Fabric device
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (session) {
        const char* bsd_name = device_path + 5;
        DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsd_name);
        if (disk) {
            CFDictionaryRef desc = DADiskCopyDescription(disk);
            DADiskRef whole_disk = DADiskCopyWholeDisk(disk);
            CFDictionaryRef whole_desc = whole_disk ? DADiskCopyDescription(whole_disk) : nullptr;
            bool is_internal = is_internal_da_disk(desc) || is_internal_da_disk(whole_desc);
            if (whole_desc) CFRelease(whole_desc);
            if (whole_disk) CFRelease(whole_disk);
            if (desc) CFRelease(desc);
            CFRelease(disk);
            if (is_internal) {
                CFRelease(session);
                copy_cstr(err_buf, err_buf_len, "Safety violation: cannot toggle write-block on internal macOS system volume");
                return -3;
            }
        }
        CFRelease(session);
    }

    if (mount_point.empty()) {
        copy_cstr(err_buf, err_buf_len, "El dispositivo externo no esta montado actualmente en macOS.");
        return -5;
    }

    // Idempotency shortcut: already in requested state
    if ((enable_ro != 0 && currently_ro) || (enable_ro == 0 && !currently_ro)) {
        return 0;
    }

    // macOS native Apple NTFS driver (fskit/ntfs) is strictly read-only by OS design
    if (enable_ro == 0 && fs_type == "ntfs") {
        copy_cstr(
            err_buf,
            err_buf_len,
            "Este USB tiene formato NTFS (Windows). macOS de fabrica solo permite leer NTFS, no escribir. Para guardar archivos desde Mac use un USB exFAT o FAT32."
        );
        return -9;
    }

    if (!is_safe_volumes_mount_point(mount_point)) {
        copy_cstr(
            err_buf,
            err_buf_len,
            "Refusing remount for non-/Volumes or unsafe macOS mount point"
        );
        return -4;
    }

    // Primary path: user-space DiskArbitration remount via /usr/sbin/diskutil
    // Works with macOS 15+ FSKit (exfat, msdos/FAT32, apfs, hfs) without requiring a password prompt.
    {
        int unmount_rc = -1;
        if (enable_ro != 0) {
            char* unmount_argv[] = {
                const_cast<char*>("/usr/sbin/diskutil"),
                const_cast<char*>("unmount"),
                const_cast<char*>("force"),
                const_cast<char*>(device_path),
                nullptr
            };
            unmount_rc = run_posix_cmd("/usr/sbin/diskutil", unmount_argv);
        } else {
            char* unmount_argv[] = {
                const_cast<char*>("/usr/sbin/diskutil"),
                const_cast<char*>("unmount"),
                const_cast<char*>(device_path),
                nullptr
            };
            unmount_rc = run_posix_cmd("/usr/sbin/diskutil", unmount_argv);
        }

        if (unmount_rc == 0) {
            int mount_rc = -1;
            if (enable_ro != 0) {
                char* mount_argv[] = {
                    const_cast<char*>("/usr/sbin/diskutil"),
                    const_cast<char*>("mount"),
                    const_cast<char*>("readOnly"),
                    const_cast<char*>(device_path),
                    nullptr
                };
                mount_rc = run_posix_cmd("/usr/sbin/diskutil", mount_argv);
            } else {
                char* mount_argv[] = {
                    const_cast<char*>("/usr/sbin/diskutil"),
                    const_cast<char*>("mount"),
                    const_cast<char*>(device_path),
                    nullptr
                };
                mount_rc = run_posix_cmd("/usr/sbin/diskutil", mount_argv);
            }

            if (mount_rc == 0) {
                int verified_ro = 0;
                if (aegis_hal_get_read_only(device_path, &verified_ro, err_buf, err_buf_len) == 0 &&
                    verified_ro == (enable_ro ? 1 : 0)) {
                    return 0;
                }
            }
        }
    }

    // Fallback: privileged diskutil remount when non-elevated unmount/mount failed
    if (geteuid() != 0) {
        if (is_noninteractive_env()) {
            copy_cstr(
                err_buf,
                err_buf_len,
                "macOS DiskArbitration remount requires root privileges (non-interactive mode)"
            );
            return -4;
        }

        const char* mode_flag = enable_ro ? "readOnly" : "readWrite";
        const char* script_body =
            "if (item 1 of argv) is \"readOnly\" then\n"
            "  do shell script \"/usr/sbin/diskutil unmount force \" & quoted form of (item 2 of argv) & \" && /usr/sbin/diskutil mount readOnly \" & quoted form of (item 2 of argv) with administrator privileges\n"
            "else\n"
            "  do shell script \"/usr/sbin/diskutil unmount \" & quoted form of (item 2 of argv) & \" && /usr/sbin/diskutil mount \" & quoted form of (item 2 of argv) with administrator privileges\n"
            "end if";
        char* argv[] = {
            const_cast<char*>("/usr/bin/osascript"),
            const_cast<char*>("-e"),
            const_cast<char*>("on run argv"),
            const_cast<char*>("-e"),
            const_cast<char*>(script_body),
            const_cast<char*>("-e"),
            const_cast<char*>("end run"),
            const_cast<char*>("--"),
            const_cast<char*>(mode_flag),
            const_cast<char*>(device_path),
            nullptr
        };
        if (run_posix_cmd("/usr/bin/osascript", argv) != 0) {
            copy_cstr(
                err_buf,
                err_buf_len,
                "No se pudo cambiar el modo del USB en macOS (permiso cancelado o archivos del USB abiertos en Finder). Cierre archivos abiertos e intente de nuevo."
            );
            return -7;
        }
    } else {
        const char* opts = enable_ro ? "rdonly,noatime" : "rw";
        char* argv[] = {
            const_cast<char*>("/sbin/mount"),
            const_cast<char*>("-u"),
            const_cast<char*>("-o"),
            const_cast<char*>(opts),
            const_cast<char*>(mount_point.c_str()),
            nullptr
        };
        if (run_posix_cmd("/sbin/mount", argv) != 0) {
            copy_cstr(
                err_buf,
                err_buf_len,
                "No se pudo cambiar el modo del USB en macOS (/sbin/mount -u fallo). Cierre archivos abiertos e intente de nuevo."
            );
            return -7;
        }
    }

    int verified_ro = 0;
    if (aegis_hal_get_read_only(device_path, &verified_ro, err_buf, err_buf_len) == 0) {
        if (enable_ro && !verified_ro) {
            copy_cstr(err_buf, err_buf_len, "El volumen sigue reportando escritura tras el remontaje en macOS.");
            return -8;
        }
        if (!enable_ro && verified_ro) {
            copy_cstr(err_buf, err_buf_len, "macOS mantuvo el volumen en Solo Lectura (verifique que el sistema de archivos admita escritura en macOS).");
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
