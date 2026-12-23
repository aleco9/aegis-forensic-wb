#include "aegis_hal.h"

#ifdef __linux__

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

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
        d.sector_size = sec_sz;
        d.size_bytes = sectors * 512ULL;

        std::string ro_str = read_sysfs_line("/sys/block/" + name + "/ro");
        d.is_read_only = (ro_str == "1") ? 1 : 0;

        std::string rot_str = read_sysfs_line("/sys/block/" + name + "/queue/rotational");
        d.is_ssd = (rot_str == "0") ? 1 : 0;
        d.bus_type = detect_linux_bus(name);
        d.is_boot_disk = is_root_backing_device(name) ? 1 : 0;
        d.smart_supported = (d.bus_type == AEGIS_BUS_SATA || d.bus_type == AEGIS_BUS_NVME) ? 1 : 0;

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

#endif /* __linux__ */
