#include "aegis_hal.h"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <comdef.h>
#include <wbemidl.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

namespace {

void copy_cstr(char* dst, size_t dst_size, const std::string& src) {
    if (!dst || dst_size == 0) return;
    std::snprintf(dst, dst_size, "%s", src.c_str());
}

std::string trim_ascii(const std::string& s) {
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

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool starts_with_ci(const std::string& haystack, const std::string& prefix) {
    if (prefix.empty() || haystack.size() < prefix.size()) return false;
    return to_lower_ascii(haystack.substr(0, prefix.size())) == to_lower_ascii(prefix);
}

bool is_generic_vendor(const std::string& v) {
    std::string lv = to_lower_ascii(trim_ascii(v));
    return lv.empty() ||
           lv == "(standard disk drives)" ||
           lv == "(unidades de disco estándar)" ||
           lv == "(unidades de disco estandar)" ||
           lv == "generic" ||
           lv == "unknown";
}

std::string infer_brand_from_model(const std::string& model) {
    std::string trimmed = trim_ascii(model);
    if (trimmed.empty()) return "";
    size_t space = trimmed.find(' ');
    std::string first = (space == std::string::npos) ? trimmed : trimmed.substr(0, space);
    std::string lf = to_lower_ascii(first);
    if (lf == "storage" || lf == "usb" || lf == "generic" || lf == "disk" || lf == "windows") {
        return "";
    }
    return first;
}

std::string combine_vendor_and_model(const std::string& vendor, const std::string& product) {
    std::string v = trim_ascii(vendor);
    std::string p = trim_ascii(product);
    if (v.empty() || is_generic_vendor(v)) return p;
    if (p.empty()) return v;
    if (starts_with_ci(p, v)) return p;
    return v + " " + p;
}

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !*wstr) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return "";
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, &out[0], needed, nullptr, nullptr);
    return out;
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

uint8_t map_wmi_interface(const std::string& iface, const std::string& model) {
    std::string li = to_lower_ascii(iface);
    std::string lm = to_lower_ascii(model);
    if (lm.find("nvme") != std::string::npos) return AEGIS_BUS_NVME;
    if (li.find("usb") != std::string::npos) return AEGIS_BUS_USB;
    if (li.find("nvme") != std::string::npos) return AEGIS_BUS_NVME;
    if (li.find("ide") != std::string::npos || li.find("sata") != std::string::npos || li.find("ata") != std::string::npos) {
        return AEGIS_BUS_SATA;
    }
    return AEGIS_BUS_UNKNOWN;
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

struct WmiDiskInfo {
    uint64_t size_bytes = 0;
    uint32_t sector_size = 0;
    std::string vendor;
    std::string model;
    std::string serial;
    std::string firmware_revision;
    std::string interface_type;
    std::string media_type;
    std::string mount_points;
};

std::string get_wmi_bstr_prop(IWbemClassObject* obj, const wchar_t* name) {
    VARIANT vt;
    VariantInit(&vt);
    std::string res;
    if (SUCCEEDED(obj->Get(name, 0, &vt, nullptr, nullptr))) {
        if (vt.vt == VT_BSTR && vt.bstrVal != nullptr) {
            res = trim_ascii(wide_to_utf8(vt.bstrVal));
        }
    }
    VariantClear(&vt);
    return res;
}

uint64_t get_wmi_u64_prop(IWbemClassObject* obj, const wchar_t* name) {
    VARIANT vt;
    VariantInit(&vt);
    uint64_t res = 0;
    if (SUCCEEDED(obj->Get(name, 0, &vt, nullptr, nullptr))) {
        if (vt.vt == VT_BSTR && vt.bstrVal != nullptr) {
            std::string s = trim_ascii(wide_to_utf8(vt.bstrVal));
            if (!s.empty()) {
                res = std::strtoull(s.c_str(), nullptr, 10);
            }
        } else if (vt.vt == VT_UI8) {
            res = vt.ullVal;
        } else if (vt.vt == VT_I8 && vt.llVal > 0) {
            res = static_cast<uint64_t>(vt.llVal);
        } else if (vt.vt == VT_UI4) {
            res = vt.ulVal;
        } else if (vt.vt == VT_I4 && vt.lVal > 0) {
            res = static_cast<uint64_t>(vt.lVal);
        }
    }
    VariantClear(&vt);
    return res;
}

// Queries mounted drive letters (e.g. "C:, D:") for each PhysicalDrive index without elevation
std::map<DWORD, std::string> query_drive_letters_by_disk() {
    std::map<DWORD, std::string> result;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        char letter = static_cast<char>('A' + i);
        char vol_path[16];
        std::snprintf(vol_path, sizeof(vol_path), "\\\\.\\%c:", letter);
        HANDLE h = CreateFileA(vol_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        VOLUME_DISK_EXTENTS extents{};
        DWORD bytes = 0;
        if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &extents, sizeof(extents), &bytes, nullptr)) {
            if (extents.NumberOfDiskExtents > 0) {
                DWORD disk_num = extents.Extents[0].DiskNumber;
                std::string label;
                label.push_back(letter);
                label.append(":\\");
                if (!result[disk_num].empty()) {
                    result[disk_num].append(", ");
                }
                result[disk_num].append(label);
            }
        }
        CloseHandle(h);
    }
    return result;
}

// Zero-elevation native COM WMI query for Win32_DiskDrive (spawns zero child processes)
std::map<DWORD, WmiDiskInfo> query_wmi_disk_drives() {
    std::map<DWORD, WmiDiskInfo> out;

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool should_uninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        return out;
    }

    IWbemLocator* locator = nullptr;
    hr = CoCreateInstance(
        CLSID_WbemLocator,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IWbemLocator,
        reinterpret_cast<LPVOID*>(&locator)
    );
    if (FAILED(hr) || !locator) {
        if (should_uninit) CoUninitialize();
        return out;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);

    if (SUCCEEDED(hr) && services) {
        CoSetProxyBlanket(
            services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            nullptr,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            nullptr,
            EOAC_NONE
        );

        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString(
            L"SELECT Index, Model, Caption, Manufacturer, SerialNumber, FirmwareRevision, Size, BytesPerSector, InterfaceType, MediaType FROM Win32_DiskDrive"
        );
        IEnumWbemClassObject* enumerator = nullptr;
        hr = services->ExecQuery(
            lang,
            query,
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr,
            &enumerator
        );
        SysFreeString(lang);
        SysFreeString(query);

        if (SUCCEEDED(hr) && enumerator) {
            IWbemClassObject* obj = nullptr;
            ULONG returned = 0;
            while (enumerator->Next(WBEM_INFINITE, 1, &obj, &returned) == S_OK && returned > 0) {
                DWORD idx = static_cast<DWORD>(get_wmi_u64_prop(obj, L"Index"));
                WmiDiskInfo info;
                info.size_bytes = get_wmi_u64_prop(obj, L"Size");
                info.sector_size = static_cast<uint32_t>(get_wmi_u64_prop(obj, L"BytesPerSector"));
                info.model = get_wmi_bstr_prop(obj, L"Model");
                if (info.model.empty()) {
                    info.model = get_wmi_bstr_prop(obj, L"Caption");
                }
                info.vendor = get_wmi_bstr_prop(obj, L"Manufacturer");
                if (is_generic_vendor(info.vendor)) {
                    info.vendor = infer_brand_from_model(info.model);
                }
                info.serial = get_wmi_bstr_prop(obj, L"SerialNumber");
                info.firmware_revision = get_wmi_bstr_prop(obj, L"FirmwareRevision");
                info.interface_type = get_wmi_bstr_prop(obj, L"InterfaceType");
                info.media_type = get_wmi_bstr_prop(obj, L"MediaType");
                out[idx] = info;
                obj->Release();
            }
            enumerator->Release();
        }
        services->Release();
    }

    locator->Release();
    if (should_uninit) {
        CoUninitialize();
    }
    return out;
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
    auto wmi_disks = query_wmi_disk_drives();
    auto drive_letters = query_drive_letters_by_disk();
    size_t written = 0;

    for (DWORD idx = 0; idx < 32 && written < max_count; ++idx) {
        char path[64];
        std::snprintf(path, sizeof(path), "\\\\.\\PhysicalDrive%lu", static_cast<unsigned long>(idx));

        // Try GENERIC_READ first so IOCTL_DISK_GET_LENGTH_INFO & geometry succeed when elevated;
        // fall back to metadata-only access (0) when running without Administrator privileges.
        HANDLE h = CreateFileA(
            path,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) {
            h = CreateFileA(
                path,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr
            );
        }

        auto wmi_it = wmi_disks.find(idx);
        if (h == INVALID_HANDLE_VALUE && wmi_it == wmi_disks.end()) {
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

        std::string ioctl_vendor;
        std::string ioctl_product;
        std::string ioctl_rev;
        std::string ioctl_serial;

        if (h != INVALID_HANDLE_VALUE) {
            STORAGE_PROPERTY_QUERY query{};
            query.PropertyId = StorageDeviceProperty;
            query.QueryType = PropertyStandardQuery;
            BYTE prop_buf[1024] = {0};
            DWORD bytes = 0;
            if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), prop_buf, sizeof(prop_buf), &bytes, nullptr)) {
                auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(prop_buf);
                d.bus_type = map_win_bus(desc->BusType);
                if (desc->VendorIdOffset > 0 && desc->VendorIdOffset < sizeof(prop_buf)) {
                    ioctl_vendor = trim_ascii(reinterpret_cast<const char*>(prop_buf + desc->VendorIdOffset));
                }
                if (desc->ProductIdOffset > 0 && desc->ProductIdOffset < sizeof(prop_buf)) {
                    ioctl_product = trim_ascii(reinterpret_cast<const char*>(prop_buf + desc->ProductIdOffset));
                }
                if (desc->ProductRevisionOffset > 0 && desc->ProductRevisionOffset < sizeof(prop_buf)) {
                    ioctl_rev = trim_ascii(reinterpret_cast<const char*>(prop_buf + desc->ProductRevisionOffset));
                }
                if (desc->SerialNumberOffset > 0 && desc->SerialNumberOffset < sizeof(prop_buf)) {
                    ioctl_serial = trim_ascii(reinterpret_cast<const char*>(prop_buf + desc->SerialNumberOffset));
                }
            }

            // Detect SSD/Flash accurately via SeekPenalty descriptor
            STORAGE_PROPERTY_QUERY seek_query{};
            seek_query.PropertyId = StorageDeviceSeekPenaltyProperty;
            seek_query.QueryType = PropertyStandardQuery;
            DEVICE_SEEK_PENALTY_DESCRIPTOR seek_desc{};
            if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &seek_query, sizeof(seek_query), &seek_desc, sizeof(seek_desc), &bytes, nullptr)) {
                if (!seek_desc.IncursSeekPenalty) {
                    d.is_ssd = 1;
                }
            }

            GET_LENGTH_INFORMATION len_info{};
            if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len_info, sizeof(len_info), &bytes, nullptr)) {
                if (len_info.Length.QuadPart > 0) {
                    d.size_bytes = static_cast<uint64_t>(len_info.Length.QuadPart);
                }
            }

            if (d.size_bytes == 0 || d.sector_size == 0) {
                DISK_GEOMETRY_EX geom{};
                if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &geom, sizeof(geom), &bytes, nullptr)) {
                    if (d.size_bytes == 0 && geom.DiskSize.QuadPart > 0) {
                        d.size_bytes = static_cast<uint64_t>(geom.DiskSize.QuadPart);
                    }
                    if (geom.Geometry.BytesPerSector > 0) {
                        d.sector_size = geom.Geometry.BytesPerSector;
                    }
                }
            }

            GET_DISK_ATTRIBUTES attrs{};
            if (DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attrs, sizeof(attrs), &bytes, nullptr)) {
                d.is_read_only = (attrs.Attributes & DISK_ATTRIBUTE_READ_ONLY) ? 1 : 0;
            }

            CloseHandle(h);
        }

        // Enrich with zero-elevation WMI data (fixes 0 B capacity and missing vendor/model/firmware)
        std::string final_vendor = is_generic_vendor(ioctl_vendor) ? "" : ioctl_vendor;
        std::string final_model = combine_vendor_and_model(final_vendor, ioctl_product);
        std::string final_rev = ioctl_rev;
        std::string final_serial = ioctl_serial;

        if (wmi_it != wmi_disks.end()) {
            const WmiDiskInfo& wmi = wmi_it->second;
            if (d.size_bytes == 0 && wmi.size_bytes > 0) {
                d.size_bytes = wmi.size_bytes;
            }
            if (wmi.sector_size > 0 && d.sector_size == 512) {
                d.sector_size = wmi.sector_size;
            }
            if (final_vendor.empty() && !is_generic_vendor(wmi.vendor)) {
                final_vendor = wmi.vendor;
            }
            if (final_model.empty() || to_lower_ascii(final_model) == "storage media") {
                if (!wmi.model.empty()) {
                    final_model = combine_vendor_and_model(final_vendor, wmi.model);
                }
            }
            if (final_rev.empty() && !wmi.firmware_revision.empty()) {
                final_rev = wmi.firmware_revision;
            }
            if (final_serial.empty() && !wmi.serial.empty()) {
                final_serial = wmi.serial;
            }
            if (d.bus_type == AEGIS_BUS_UNKNOWN) {
                d.bus_type = map_wmi_interface(wmi.interface_type, final_model);
            }
        }

        if (final_vendor.empty()) {
            final_vendor = infer_brand_from_model(final_model);
        }
        if (final_model.empty()) {
            final_model = "Windows PhysicalDrive";
        }
        if (final_serial.empty()) {
            final_serial = id;
        }
        if (d.bus_type == AEGIS_BUS_NVME) {
            d.is_ssd = 1;
            d.smart_supported = 1;
        } else if (d.bus_type == AEGIS_BUS_SATA) {
            d.smart_supported = 1;
        }

        copy_cstr(d.vendor, sizeof(d.vendor), final_vendor);
        copy_cstr(d.model, sizeof(d.model), final_model);
        copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), final_rev);
        copy_cstr(d.serial, sizeof(d.serial), final_serial);

        auto mnt_it = drive_letters.find(idx);
        if (mnt_it != drive_letters.end()) {
            copy_cstr(d.mount_point, sizeof(d.mount_point), mnt_it->second);
        }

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
