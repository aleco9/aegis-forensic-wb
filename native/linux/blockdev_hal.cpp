#include "aegis_hal.h"

#ifdef __linux__

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

void copy_cstr(char* dst, size_t dst_size, const std::string& src) {
    if (!dst || dst_size == 0) return;
    std::snprintf(dst, dst_size, "%s", src.c_str());
}

std::string read_sysfs_line(const std::string& path) {
    std::ifstream f(path);
    std::string line;
    if (f && std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
            line.pop_back();
        }
        return line;
    }
    return "";
}

uint8_t detect_linux_bus(const std::string& dev_name) {
    if (dev_name.rfind("nvme", 0) == 0) {
        return AEGIS_BUS_NVME;
    }
    char resolved[1024];
    std::string sys_dev = "/sys/block/" + dev_name + "/device";
    ssize_t len = readlink(sys_dev.c_str(), resolved, sizeof(resolved) - 1);
    if (len > 0) {
        resolved[len] = '\0';
        std::string link(resolved);
        if (link.find("usb") != std::string::npos) return AEGIS_BUS_USB;
        if (link.find("ata") != std::string::npos || link.find("sata") != std::string::npos) return AEGIS_BUS_SATA;
        if (link.find("nvme") != std::string::npos) return AEGIS_BUS_NVME;
    }
    return AEGIS_BUS_SATA;
}

bool is_root_backing_device(const std::string& dev_name) {
    std::ifstream mounts("/proc/mounts");
    std::string dev, mnt;
    while (mounts >> dev >> mnt) {
        std::string rest;
        std::getline(mounts, rest);
        if (mnt == "/" && dev.find(dev_name) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string format_alignment(uint32_t logical_sz, uint32_t physical_sz) {
    if (logical_sz == 4096) return "4Kn";
    if (logical_sz == 512 && physical_sz >= 4096) return "512e";
    if (logical_sz == 512) return "512n";
    return std::to_string(logical_sz) + "B";
}

void collect_linux_partitions(const std::string& dev_name, AegisDeviceDescriptor& d) {
    std::string sys_dir = "/sys/block/" + dev_name;
    DIR* dir = opendir(sys_dir.c_str());
    if (!dir) return;
    std::vector<std::string> parts;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        std::string child(ent->d_name);
        if (child.rfind(dev_name, 0) == 0 && child.size() > dev_name.size()) {
            std::string part_sz = read_sysfs_line(sys_dir + "/" + child + "/size");
            uint64_t bytes = part_sz.empty() ? 0 : std::strtoull(part_sz.c_str(), nullptr, 10) * 512ULL;
            parts.push_back(child + " (" + std::to_string(bytes / (1024ULL * 1024ULL)) + " MB)");
        }
    }
    closedir(dir);
    d.partition_count = static_cast<uint32_t>(parts.size());
    copy_cstr(d.partition_style, sizeof(d.partition_style), parts.empty() ? "RAW" : "GPT/MBR");
    std::string summary;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) summary += ", ";
        summary += parts[i];
    }
    copy_cstr(d.partitions_summary, sizeof(d.partitions_summary), summary.empty() ? "No partitions" : summary);
}

} // namespace

extern "C" const char* aegis_hal_platform_name(void) {
    return "linux";
}

extern "C" int aegis_hal_enumerate_devices(
    AegisDeviceDescriptor* out_buf,
    size_t max_count
) {
    if (!out_buf || max_count == 0) return 0;

    DIR* dir = opendir("/sys/block");
    if (!dir) return -1;

    size_t written = 0;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr && written < max_count) {
        std::string name(ent->d_name);
        if (name == "." || name == ".." || name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0) {
            continue;
        }

        AegisDeviceDescriptor& d = out_buf[written];
        std::memset(&d, 0, sizeof(d));

        std::string dev_path = "/dev/" + name;
        copy_cstr(d.device_id, sizeof(d.device_id), name);
        copy_cstr(d.device_path, sizeof(d.device_path), dev_path);

        std::string vendor = read_sysfs_line("/sys/block/" + name + "/device/vendor");
        std::string model = read_sysfs_line("/sys/block/" + name + "/device/model");
        std::string rev = read_sysfs_line("/sys/block/" + name + "/device/rev");
        if (rev.empty()) {
            rev = read_sysfs_line("/sys/block/" + name + "/device/firmware_rev");
        }
        std::string serial = read_sysfs_line("/sys/block/" + name + "/device/serial");
        copy_cstr(d.vendor, sizeof(d.vendor), vendor);
        copy_cstr(d.model, sizeof(d.model), model.empty() ? "Linux Block Device" : model);
        copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), rev);
        copy_cstr(d.serial, sizeof(d.serial), serial.empty() ? name : serial);

        std::string sectors_str = read_sysfs_line("/sys/block/" + name + "/size");
        uint64_t sectors = sectors_str.empty() ? 0 : std::strtoull(sectors_str.c_str(), nullptr, 10);
        std::string sec_sz_str = read_sysfs_line("/sys/block/" + name + "/queue/logical_block_size");
        uint32_t sec_sz = sec_sz_str.empty() ? 512 : static_cast<uint32_t>(std::strtoul(sec_sz_str.c_str(), nullptr, 10));
        std::string phys_sz_str = read_sysfs_line("/sys/block/" + name + "/queue/physical_block_size");
        uint32_t phys_sz = phys_sz_str.empty() ? sec_sz : static_cast<uint32_t>(std::strtoul(phys_sz_str.c_str(), nullptr, 10));
        d.sector_size = sec_sz;
        d.physical_sector_size = phys_sz;
        copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(sec_sz, phys_sz));
        d.size_bytes = sectors * 512ULL;

        std::string ro_str = read_sysfs_line("/sys/block/" + name + "/ro");
        d.is_read_only = (ro_str == "1") ? 1 : 0;

        std::string rot_str = read_sysfs_line("/sys/block/" + name + "/queue/rotational");
        d.is_ssd = (rot_str == "0") ? 1 : 0;
        d.bus_type = detect_linux_bus(name);
        d.is_boot_disk = is_root_backing_device(name) ? 1 : 0;
        d.smart_supported = (d.bus_type == AEGIS_BUS_SATA || d.bus_type == AEGIS_BUS_NVME) ? 1 : 0;

        if (d.bus_type == AEGIS_BUS_USB) {
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "USB Mass Storage / UASP");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNKNOWN_USB_BRIDGE");
        } else if (d.bus_type == AEGIS_BUS_NVME) {
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "Direct PCIe NVMe");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "N/A_NVME");
        } else {
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "Native AHCI SATA");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNVERIFIED");
        }

        collect_linux_partitions(name, d);
        written++;
    }

    closedir(dir);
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
    int fd = open(device_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        copy_cstr(err_buf, err_buf_len, std::string("open() failed: ") + std::strerror(errno));
        return -2;
    }
    int ro = 0;
    int rc = ioctl(fd, BLKROGET, &ro);
    int saved_errno = errno;
    close(fd);
    if (rc < 0) {
        copy_cstr(err_buf, err_buf_len, std::string("ioctl(BLKROGET) failed: ") + std::strerror(saved_errno));
        return -3;
    }
    *out_is_ro = ro ? 1 : 0;
    return 0;
}

extern "C" int aegis_hal_set_read_only(
    const char* device_path,
    int enable_ro,
    char* err_buf,
    size_t err_buf_len
) {
    if (!device_path) {
        copy_cstr(err_buf, err_buf_len, "Invalid device_path");
        return -1;
    }
    int fd = open(device_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        copy_cstr(err_buf, err_buf_len, std::string("open() failed (requires CAP_SYS_ADMIN/root): ") + std::strerror(errno));
        return -2;
    }
    int ro_flag = enable_ro ? 1 : 0;
    int rc = ioctl(fd, BLKROSET, &ro_flag);
    int saved_errno = errno;
    close(fd);
    if (rc < 0) {
        copy_cstr(err_buf, err_buf_len, std::string("ioctl(BLKROSET) failed: ") + std::strerror(saved_errno));
        return -3;
    }
    return 0;
}

extern "C" int aegis_hal_get_driver_health(AegisDriverHealth* out) {
    if (!out) return -1;
    std::memset(out, 0, sizeof(*out));
    copy_cstr(out->platform, sizeof(out->platform), "linux");
    copy_cstr(out->driver_name, sizeof(out->driver_name), "linux-blkroset + udev");
    bool udev_installed = (access("/etc/udev/rules.d/99-aegis-forensic-wb.rules", F_OK) == 0 ||
                           access("/lib/udev/rules.d/99-aegis-forensic-wb.rules", F_OK) == 0);
    bool is_root = (geteuid() == 0);
    copy_cstr(out->driver_mode, sizeof(out->driver_mode),
              (udev_installed && is_root) ? "linux-kernel-blkroset-active"
                                          : (udev_installed ? "linux-udev-installed" : "linux-userspace"));
    copy_cstr(out->abi_version, sizeof(out->abi_version), "1.1");
    struct utsname u{};
    if (uname(&u) == 0) {
        copy_cstr(out->os_version, sizeof(out->os_version), std::string(u.sysname) + " " + u.release + " (" + u.machine + ")");
    } else {
        copy_cstr(out->os_version, sizeof(out->os_version), "Linux");
    }
    out->kernel_protection_active = (udev_installed || is_root) ? 1 : 0;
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
        copy_cstr(out->detail_es, sizeof(out->detail_es), std::string("No se pudo verificar BLKROGET: ") + err_buf);
        copy_cstr(out->detail_en, sizeof(out->detail_en), std::string("Failed to query BLKROGET: ") + err_buf);
        return -2;
    }

    out->os_read_only_verified = is_ro ? 1 : 0;
    if (!is_ro) {
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "FALLO: El kernel Linux reporta BLKROGET=0 (escritura permitida). No se emitio escritura.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "FAIL: Linux kernel reports BLKROGET=0 (writable). No write issued.");
        return 0;
    }

    // Read-only LBA 0 verification
    int rfd = open(device_path, O_RDONLY | O_NONBLOCK);
    if (rfd >= 0) {
        uint8_t lba0[16] = {0};
        if (read(rfd, lba0, sizeof(lba0)) > 0) {
            out->lba0_read_verified = 1;
            std::snprintf(out->lba0_hex_preview, sizeof(out->lba0_hex_preview),
                          "%02X%02X%02X%02X%02X%02X%02X%02X",
                          lba0[0], lba0[1], lba0[2], lba0[3], lba0[4], lba0[5], lba0[6], lba0[7]);
        }
        close(rfd);
    }

    // Safe write-open probe expecting EROFS / EACCES
    int wfd = open(device_path, O_WRONLY | O_NONBLOCK);
    if (wfd >= 0) {
        close(wfd);
        out->write_probe_refused = 0;
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "ALERTA: open(O_WRONLY) tuvo exito pese a BLKROGET=1.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "ALERT: open(O_WRONLY) succeeded despite BLKROGET=1.");
        return 0;
    }

    out->os_error_code = static_cast<uint32_t>(errno);
    out->write_probe_refused = 1;
    out->passed = 1;
    copy_cstr(out->detail_es, sizeof(out->detail_es), "VERIFICADO: Kernel Linux confirma BLKROGET=1 y rechaza apertura O_WRONLY (EROFS/EACCES) sin alterar sectores.");
    copy_cstr(out->detail_en, sizeof(out->detail_en), "VERIFIED: Linux kernel confirms BLKROGET=1 and refuses O_WRONLY open (EROFS/EACCES) with zero bytes altered.");
    return 0;
}

extern "C" int aegis_hal_read_smart(
    const char* device_path,
    AegisSmartSnapshot* out
) {
    if (!device_path || !out) return -1;
    std::memset(out, 0, sizeof(*out));
    out->temperature_celsius = -1;

    std::string name(device_path);
    if (name.rfind("/dev/", 0) == 0) {
        name = name.substr(5);
    }
    std::string state = read_sysfs_line("/sys/block/" + name + "/device/state");
    out->available = !state.empty() ? 1 : 0;
    copy_cstr(out->health_status, sizeof(out->health_status), state.empty() ? "UNKNOWN" : state);
    copy_cstr(out->detail_es, sizeof(out->detail_es),
              state.empty() ? "Telemetria SMART pasiva no expuesta en sysfs para este dispositivo."
                            : ("Estado de dispositivo sysfs (solo lectura): " + state));
    copy_cstr(out->detail_en, sizeof(out->detail_en),
              state.empty() ? "Passive SMART telemetry not exposed in sysfs for this device."
                            : ("Read-only sysfs device state: " + state));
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
    uint64_t sz = 0;
    int rc = ioctl(fd, BLKGETSIZE64, &sz);
    close(fd);
    if (rc == 0 && sz > 0) {
        *out_bytes = sz;
        return 0;
    }
    return -3;
}

#endif /* __linux__ */
