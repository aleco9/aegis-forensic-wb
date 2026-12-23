#include "aegis_hal.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

void copy_cstr(char* dst, size_t dst_size, const std::string& src) {
    if (!dst || dst_size == 0) return;
    std::snprintf(dst, dst_size, "%s", src.c_str());
}

uint8_t map_win_bus(STORAGE_BUS_TYPE bus) {
    switch (bus) {
        case BusTypeUsb: return AEGIS_BUS_USB;
        case BusTypeSata:
        case BusTypeAta: return AEGIS_BUS_SATA;
        case BusTypeNvme: return AEGIS_BUS_NVME;
        default: return AEGIS_BUS_UNKNOWN;
    }
}

DWORD get_system_disk_number() {
    char sys_dir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sys_dir, MAX_PATH) < 2) {
        return 0;
    }
    char vol_path[16];
    std::snprintf(vol_path, sizeof(vol_path), "\\\\.\\%c:", sys_dir[0]);
    HANDLE h = CreateFileA(vol_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return 0;
    }
    VOLUME_DISK_EXTENTS extents{};
    DWORD bytes = 0;
    DWORD disk_num = 0;
    if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &extents, sizeof(extents), &bytes, nullptr)) {
        if (extents.NumberOfDiskExtents > 0) {
            disk_num = extents.Extents[0].DiskNumber;
        }
    }
    CloseHandle(h);
    return disk_num;
}

} // namespace

extern "C" const char* aegis_hal_platform_name(void) {
    return "windows";
}

extern "C" int aegis_hal_enumerate_devices(
    AegisDeviceDescriptor* out_buf,
    size_t max_count
) {
    if (!out_buf || max_count == 0) return 0;

    DWORD boot_disk = get_system_disk_number();
    size_t written = 0;

    for (DWORD idx = 0; idx < 32 && written < max_count; ++idx) {
        char path[64];
        std::snprintf(path, sizeof(path), "\\\\.\\PhysicalDrive%lu", static_cast<unsigned long>(idx));

        HANDLE h = CreateFileA(
            path,
            0, /* query metadata without requiring write permission */
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) {
            continue;
        }

        AegisDeviceDescriptor& d = out_buf[written];
        std::memset(&d, 0, sizeof(d));

        char id[32];
        std::snprintf(id, sizeof(id), "PhysicalDrive%lu", static_cast<unsigned long>(idx));
        copy_cstr(d.device_id, sizeof(d.device_id), id);
        copy_cstr(d.device_path, sizeof(d.device_path), path);
        d.sector_size = 512;
        d.is_boot_disk = (idx == boot_disk) ? 1 : 0;

        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;
        BYTE prop_buf[1024] = {0};
        DWORD bytes = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), prop_buf, sizeof(prop_buf), &bytes, nullptr)) {
            auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(prop_buf);
            d.bus_type = map_win_bus(desc->BusType);
            if (desc->ProductIdOffset > 0 && desc->ProductIdOffset < sizeof(prop_buf)) {
                copy_cstr(d.model, sizeof(d.model), reinterpret_cast<const char*>(prop_buf + desc->ProductIdOffset));
            } else {
                copy_cstr(d.model, sizeof(d.model), "Windows PhysicalDrive");
            }
            if (desc->SerialNumberOffset > 0 && desc->SerialNumberOffset < sizeof(prop_buf)) {
                copy_cstr(d.serial, sizeof(d.serial), reinterpret_cast<const char*>(prop_buf + desc->SerialNumberOffset));
            } else {
                copy_cstr(d.serial, sizeof(d.serial), id);
            }
            if (d.bus_type == AEGIS_BUS_NVME) {
                d.is_ssd = 1;
                d.smart_supported = 1;
            }
        }

        GET_LENGTH_INFORMATION len_info{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len_info, sizeof(len_info), &bytes, nullptr)) {
            d.size_bytes = static_cast<uint64_t>(len_info.Length.QuadPart);
        }

        GET_DISK_ATTRIBUTES attrs{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attrs, sizeof(attrs), &bytes, nullptr)) {
            d.is_read_only = (attrs.Attributes & DISK_ATTRIBUTE_READ_ONLY) ? 1 : 0;
        }

        CloseHandle(h);
        written++;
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
        copy_cstr(err_buf, err_buf_len, "Invalid arguments");
        return -1;
    }
    HANDLE h = CreateFileA(device_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        copy_cstr(err_buf, err_buf_len, "CreateFileA failed (Administrator privileges required)");
        return -2;
    }
    GET_DISK_ATTRIBUTES attrs{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attrs, sizeof(attrs), &bytes, nullptr);
    CloseHandle(h);
    if (!ok) {
        copy_cstr(err_buf, err_buf_len, "IOCTL_DISK_GET_DISK_ATTRIBUTES failed");
        return -3;
    }
    *out_is_ro = (attrs.Attributes & DISK_ATTRIBUTE_READ_ONLY) ? 1 : 0;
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
    HANDLE h = CreateFileA(device_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        copy_cstr(err_buf, err_buf_len, "CreateFileA failed (Administrator privileges required)");
        return -2;
    }
    SET_DISK_ATTRIBUTES attrs{};
    attrs.Version = sizeof(SET_DISK_ATTRIBUTES);
    attrs.Persist = TRUE;
    attrs.AttributesMask = DISK_ATTRIBUTE_READ_ONLY;
    attrs.Attributes = enable_ro ? DISK_ATTRIBUTE_READ_ONLY : 0;
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &attrs, sizeof(attrs), nullptr, 0, &bytes, nullptr);
    CloseHandle(h);
    if (!ok) {
        copy_cstr(err_buf, err_buf_len, "IOCTL_DISK_SET_DISK_ATTRIBUTES failed");
        return -3;
    }
    return 0;
}

#endif /* _WIN32 */
