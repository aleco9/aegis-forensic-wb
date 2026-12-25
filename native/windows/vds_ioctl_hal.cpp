#include "aegis_hal.h"
#include "kmdf_filter/aegis_diskflt.h"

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
#include <vector>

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
           lv == "unknown" ||
           lv == "usb" ||
           lv == "usb flash" ||
           lv == "usb mass storage" ||
           lv == "scsi" ||
           lv == "sata" ||
           lv == "ata" ||
           lv == "nvme" ||
           lv == "flash";
}

std::string infer_brand_from_model(const std::string& model) {
    std::string trimmed = trim_ascii(model);
    if (trimmed.empty()) return "";
    std::string lm = to_lower_ascii(trimmed);

    static const std::pair<const char*, const char*> KNOWN_BRANDS[] = {
        {"sandisk", "SanDisk"},
        {"kingston", "Kingston"},
        {"samsung", "Samsung"},
        {"western digital", "Western Digital"},
        {"wd ", "Western Digital"},
        {"wdc", "Western Digital"},
        {"seagate", "Seagate"},
        {"crucial", "Crucial"},
        {"micron", "Micron"},
        {"toshiba", "Toshiba"},
        {"kioxia", "Kioxia"},
        {"sony", "Sony"},
        {"lexar", "Lexar"},
        {"pny", "PNY"},
        {"corsair", "Corsair"},
        {"transcend", "Transcend"},
        {"sabrent", "Sabrent"},
        {"intel", "Intel"},
        {"sk hynix", "SK hynix"},
        {"hynix", "SK hynix"},
        {"adata", "ADATA"},
        {"verbatim", "Verbatim"},
        {"patriot", "Patriot"},
        {"silicon power", "Silicon Power"},
        {"teamgroup", "TeamGroup"},
        {"hp ", "HP"},
        {"dell", "Dell"},
        {"apple", "Apple"},
        {"gigabyte", "Gigabyte"},
        {"asus", "ASUS"},
        {"msi", "MSI"},
    };

    for (const auto& kv : KNOWN_BRANDS) {
        if (lm.find(kv.first) != std::string::npos) {
            return kv.second;
        }
    }

    if (starts_with_ci(trimmed, "usb ")) {
        trimmed = trim_ascii(trimmed.substr(4));
    }
    size_t space = trimmed.find(' ');
    std::string first = (space == std::string::npos) ? trimmed : trimmed.substr(0, space);
    if (is_generic_vendor(first)) return "";
    std::string lf = to_lower_ascii(first);
    if (lf == "storage" || lf == "disk" || lf == "windows") {
        return "";
    }
    return first;
}

std::string combine_vendor_and_model(const std::string& vendor, const std::string& product) {
    std::string v = trim_ascii(vendor);
    std::string p = trim_ascii(product);
    if (starts_with_ci(p, "usb ")) {
        std::string stripped = trim_ascii(p.substr(4));
        if (!stripped.empty()) {
            p = stripped;
        }
    }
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

std::string format_alignment(uint32_t logical_sz, uint32_t physical_sz) {
    if (logical_sz == 4096) return "4Kn";
    if (logical_sz == 512 && physical_sz >= 4096) return "512e";
    if (logical_sz == 512) return "512n";
    return std::to_string(logical_sz) + "B";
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

DWORD get_disk_number_for_drive_letter(char letter) {
    if (!std::isalpha(static_cast<unsigned char>(letter))) {
        return static_cast<DWORD>(-1);
    }
    char vol_path[16];
    std::snprintf(vol_path, sizeof(vol_path), "\\\\.\\%c:", letter);
    HANDLE h = CreateFileA(vol_path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return static_cast<DWORD>(-1);
    }
    VOLUME_DISK_EXTENTS extents{};
    DWORD bytes = 0;
    DWORD disk_num = static_cast<DWORD>(-1);
    if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &extents, sizeof(extents), &bytes, nullptr)) {
        if (extents.NumberOfDiskExtents > 0) {
            disk_num = extents.Extents[0].DiskNumber;
        }
    }
    CloseHandle(h);
    return disk_num;
}

DWORD get_system_disk_number() {
    char sys_dir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sys_dir, MAX_PATH) < 2) {
        return 0;
    }
    DWORD d = get_disk_number_for_drive_letter(sys_dir[0]);
    return (d == static_cast<DWORD>(-1)) ? 0 : d;
}

DWORD get_executable_disk_number() {
    char exe_path[MAX_PATH] = {0};
    if (GetModuleFileNameA(nullptr, exe_path, MAX_PATH) < 2) {
        return static_cast<DWORD>(-1);
    }
    return get_disk_number_for_drive_letter(exe_path[0]);
}

bool parse_physical_drive_index(const char* device_path, DWORD* out_idx) {
    if (!device_path || !out_idx) return false;
    const char* p = std::strstr(device_path, "PhysicalDrive");
    if (!p) return false;
    p += 13;
    if (!std::isdigit(static_cast<unsigned char>(*p))) return false;
    *out_idx = static_cast<DWORD>(std::strtoul(p, nullptr, 10));
    return true;
}

struct LogicalVolumeInfo {
    char letter = 0;
    std::string label;
    std::string fs_name;
    bool is_read_only_volume = false;
};

std::map<DWORD, std::vector<LogicalVolumeInfo>> query_volumes_by_disk() {
    std::map<DWORD, std::vector<LogicalVolumeInfo>> result;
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
                LogicalVolumeInfo info;
                info.letter = letter;

                char root_path[8];
                std::snprintf(root_path, sizeof(root_path), "%c:\\", letter);
                char vol_name[MAX_PATH] = {0};
                char fs_name[64] = {0};
                DWORD fs_flags = 0;
                if (GetVolumeInformationA(
                        root_path,
                        vol_name,
                        sizeof(vol_name),
                        nullptr,
                        nullptr,
                        &fs_flags,
                        fs_name,
                        sizeof(fs_name))) {
                    info.label = trim_ascii(vol_name);
                    info.fs_name = trim_ascii(fs_name);
                    info.is_read_only_volume = (fs_flags & FILE_READ_ONLY_VOLUME) != 0;
                }
                result[disk_num].push_back(info);
            }
        }
        CloseHandle(h);
    }
    return result;
}

std::string format_volumes_display(const std::vector<LogicalVolumeInfo>& vols) {
    std::string out;
    for (const auto& v : vols) {
        if (!out.empty()) out.append(", ");
        out.push_back(v.letter);
        out.append(":\\");
        if (!v.label.empty() || !v.fs_name.empty()) {
            out.append(" [");
            if (!v.label.empty()) {
                out.append(v.label);
                if (!v.fs_name.empty()) {
                    out.append(" · ");
                    out.append(v.fs_name);
                }
            } else {
                out.append(v.fs_name);
            }
            out.append("]");
        }
    }
    return out;
}

bool query_handle_read_only(HANDLE h) {
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD bytes = 0;

    AegisKmdfStatusPayload kmdf_st{};
    if (DeviceIoControl(h, AEGIS_IOCTL_FILTER_GET_STATUS, nullptr, 0, &kmdf_st, sizeof(kmdf_st), &bytes, nullptr) &&
        bytes >= sizeof(AegisKmdfStatusPayload) &&
        kmdf_st.abi_version == AEGIS_KMDF_ABI_VERSION) {
        if (kmdf_st.is_write_blocked != 0) {
            return true;
        }
    }

    GET_DISK_ATTRIBUTES attrs{};
    if (DeviceIoControl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attrs, sizeof(attrs), &bytes, nullptr)) {
        if ((attrs.Attributes & DISK_ATTRIBUTE_READ_ONLY) != 0) {
            return true;
        }
    }

    if (!DeviceIoControl(h, IOCTL_DISK_IS_WRITABLE, nullptr, 0, nullptr, 0, &bytes, nullptr)) {
        if (GetLastError() == ERROR_WRITE_PROTECT) {
            return true;
        }
    }

    return false;
}

void query_partition_layout(HANDLE h, AegisDeviceDescriptor& d) {
    BYTE layout_buf[4096] = {0};
    DWORD bytes = 0;
    if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, layout_buf, sizeof(layout_buf), &bytes, nullptr)) {
        copy_cstr(d.partition_style, sizeof(d.partition_style), "UNKNOWN");
        return;
    }
    auto* layout = reinterpret_cast<DRIVE_LAYOUT_INFORMATION_EX*>(layout_buf);
    if (layout->PartitionStyle == PARTITION_STYLE_GPT) {
        copy_cstr(d.partition_style, sizeof(d.partition_style), "GPT");
    } else if (layout->PartitionStyle == PARTITION_STYLE_MBR) {
        copy_cstr(d.partition_style, sizeof(d.partition_style), "MBR");
    } else {
        copy_cstr(d.partition_style, sizeof(d.partition_style), "RAW");
    }

    uint32_t valid_parts = 0;
    std::string summary;
    DWORD max_entries = layout->PartitionCount;
    if (max_entries > 16) max_entries = 16;
    for (DWORD i = 0; i < max_entries; ++i) {
        const auto& p = layout->PartitionEntry[i];
        if (p.PartitionLength.QuadPart <= 0) continue;
        valid_parts++;
        if (valid_parts <= 4) {
            if (!summary.empty()) summary += ", ";
            uint64_t mb = static_cast<uint64_t>(p.PartitionLength.QuadPart) / (1024ULL * 1024ULL);
            summary += "P" + std::to_string(p.PartitionNumber) + " (" + std::to_string(mb) + " MB)";
        }
    }
    d.partition_count = valid_parts;
    copy_cstr(d.partitions_summary, sizeof(d.partitions_summary),
              summary.empty() ? "No active partitions" : summary);
}

void set_usb_storage_policy_registry(bool enable_write_protect) {
    HKEY hkey = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExA(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\StorageDevicePolicies",
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            nullptr,
            &hkey,
            &disp) == ERROR_SUCCESS) {
        DWORD val = enable_write_protect ? 1u : 0u;
        RegSetValueExA(hkey, "WriteProtect", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(val));
        RegCloseKey(hkey);
    }
}

bool is_kmdf_service_registered() {
    HKEY hkey = nullptr;
    if (RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\aegis_diskflt",
            0,
            KEY_READ,
            &hkey) == ERROR_SUCCESS) {
        RegCloseKey(hkey);
        return true;
    }
    return false;
}

void refresh_mounted_volumes_for_disk(DWORD disk_num) {
    auto vols_map = query_volumes_by_disk();
    auto it = vols_map.find(disk_num);
    if (it == vols_map.end()) return;

    for (const auto& v : it->second) {
        char vol_path[16];
        std::snprintf(vol_path, sizeof(vol_path), "\\\\.\\%c:", v.letter);
        HANDLE vh = CreateFileA(
            vol_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr
        );
        if (vh == INVALID_HANDLE_VALUE) continue;
        DWORD bytes = 0;
        BOOL locked = DeviceIoControl(vh, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
        DeviceIoControl(vh, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
        if (locked) {
            DeviceIoControl(vh, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &bytes, nullptr);
        }
        CloseHandle(vh);

        char root_path[8];
        std::snprintf(root_path, sizeof(root_path), "%c:\\", v.letter);
        char vol_name[MAX_PATH] = {0};
        char fs_name[64] = {0};
        DWORD fs_flags = 0;
        GetVolumeInformationA(root_path, vol_name, sizeof(vol_name), nullptr, nullptr, &fs_flags, fs_name, sizeof(fs_name));
    }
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
    DWORD exe_disk = get_executable_disk_number();
    auto wmi_disks = query_wmi_disk_drives();
    auto volumes_by_disk = query_volumes_by_disk();
    size_t written = 0;

    for (DWORD idx = 0; idx < 32 && written < max_count; ++idx) {
        char path[64];
        std::snprintf(path, sizeof(path), "\\\\.\\PhysicalDrive%lu", static_cast<unsigned long>(idx));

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
        d.physical_sector_size = 512;
        d.is_boot_disk = (idx == boot_disk || (exe_disk != static_cast<DWORD>(-1) && idx == exe_disk)) ? 1 : 0;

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

            // Physical vs logical sector alignment (512n / 512e / 4Kn)
            STORAGE_PROPERTY_QUERY align_q{};
            align_q.PropertyId = StorageAccessAlignmentProperty;
            align_q.QueryType = PropertyStandardQuery;
            STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR align_desc{};
            if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &align_q, sizeof(align_q), &align_desc, sizeof(align_desc), &bytes, nullptr)) {
                if (align_desc.BytesPerLogicalSector > 0) {
                    d.sector_size = align_desc.BytesPerLogicalSector;
                }
                if (align_desc.BytesPerPhysicalSector > 0) {
                    d.physical_sector_size = align_desc.BytesPerPhysicalSector;
                }
            }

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

            AegisKmdfStatusPayload kmdf_st{};
            if (DeviceIoControl(h, AEGIS_IOCTL_FILTER_GET_STATUS, nullptr, 0, &kmdf_st, sizeof(kmdf_st), &bytes, nullptr) &&
                bytes >= sizeof(AegisKmdfStatusPayload) &&
                kmdf_st.abi_version == AEGIS_KMDF_ABI_VERSION) {
                d.kernel_filter_active = 1;
            }

            query_partition_layout(h, d);
            d.is_read_only = query_handle_read_only(h) ? 1 : 0;

            CloseHandle(h);
        }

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
        if (d.physical_sector_size < d.sector_size) {
            d.physical_sector_size = d.sector_size;
        }
        copy_cstr(d.sector_alignment, sizeof(d.sector_alignment), format_alignment(d.sector_size, d.physical_sector_size));

        if (d.bus_type == AEGIS_BUS_USB) {
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "USB Mass Storage / UASP Bridge");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNKNOWN_USB_BRIDGE");
        } else if (d.bus_type == AEGIS_BUS_NVME) {
            d.is_ssd = 1;
            d.smart_supported = 1;
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "Direct PCIe NVMe");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "N/A_NVME");
        } else if (d.bus_type == AEGIS_BUS_SATA) {
            d.smart_supported = 1;
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "Native AHCI SATA");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNVERIFIED");
        } else {
            copy_cstr(d.bridge_type, sizeof(d.bridge_type), "Windows Storage Stack");
            copy_cstr(d.hpa_dco_status, sizeof(d.hpa_dco_status), "UNVERIFIED");
        }

        copy_cstr(d.vendor, sizeof(d.vendor), final_vendor);
        copy_cstr(d.model, sizeof(d.model), final_model);
        copy_cstr(d.firmware_revision, sizeof(d.firmware_revision), final_rev);
        copy_cstr(d.serial, sizeof(d.serial), final_serial);

        auto mnt_it = volumes_by_disk.find(idx);
        if (mnt_it != volumes_by_disk.end()) {
            copy_cstr(d.mount_point, sizeof(d.mount_point), format_volumes_display(mnt_it->second));
            if (!d.is_read_only && !mnt_it->second.empty()) {
                bool all_vols_ro = true;
                for (const auto& v : mnt_it->second) {
                    if (!v.is_read_only_volume) {
                        all_vols_ro = false;
                        break;
                    }
                }
                if (all_vols_ro) {
                    d.is_read_only = 1;
                }
            }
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
    bool ro = query_handle_read_only(h);
    CloseHandle(h);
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

    HANDLE h = CreateFileA(
        device_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        char msg[256];
        std::snprintf(
            msg,
            sizeof(msg),
            "Se requieren privilegios de Administrador para bloquear %s (Win32 error %lu)",
            device_path,
            static_cast<unsigned long>(e)
        );
        copy_cstr(err_buf, err_buf_len, msg);
        return -2;
    }

    bool is_usb_bus = false;
    {
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        BYTE buf[512] = {0};
        DWORD b = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &b, nullptr)) {
            auto* desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf);
            is_usb_bus = (desc->BusType == BusTypeUsb);
        }
    }

    // Attempt KMDF filter policy IOCTL first if aegis_diskflt.sys is attached
    {
        AegisKmdfSetPolicyPayload kmdf_req{};
        kmdf_req.magic = AEGIS_KMDF_POLICY_MAGIC;
        kmdf_req.enable_write_block = enable_ro ? 1U : 0U;
        DWORD kb = 0;
        DeviceIoControl(h, AEGIS_IOCTL_FILTER_SET_POLICY, &kmdf_req, sizeof(kmdf_req), nullptr, 0, &kb, nullptr);
    }

    if (is_usb_bus && !enable_ro) {
        set_usb_storage_policy_registry(false);
    }

    SET_DISK_ATTRIBUTES attrs{};
    attrs.Version = sizeof(SET_DISK_ATTRIBUTES);
    attrs.Persist = TRUE;
    attrs.AttributesMask = DISK_ATTRIBUTE_READ_ONLY;
    attrs.Attributes = enable_ro ? DISK_ATTRIBUTE_READ_ONLY : 0;

    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &attrs, sizeof(attrs), nullptr, 0, &bytes, nullptr);
    if (!ok) {
        attrs.Persist = FALSE;
        ok = DeviceIoControl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &attrs, sizeof(attrs), nullptr, 0, &bytes, nullptr);
    }
    DWORD set_err = ok ? 0 : GetLastError();

    DeviceIoControl(h, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &bytes, nullptr);

    DWORD disk_num = 0;
    if (parse_physical_drive_index(device_path, &disk_num)) {
        refresh_mounted_volumes_for_disk(disk_num);
    }

    if (is_usb_bus && enable_ro) {
        set_usb_storage_policy_registry(true);
    }

    bool verified_ro = query_handle_read_only(h);
    CloseHandle(h);

    if (!ok) {
        char msg[256];
        std::snprintf(
            msg,
            sizeof(msg),
            "IOCTL_DISK_SET_DISK_ATTRIBUTES fallo en %s (Win32 error %lu)",
            device_path,
            static_cast<unsigned long>(set_err)
        );
        copy_cstr(err_buf, err_buf_len, msg);
        return -3;
    }

    if (enable_ro && !verified_ro) {
        copy_cstr(
            err_buf,
            err_buf_len,
            "Windows acepto IOCTL pero el volumen aun reporta escritura habilitada (verifique privilegios de Administrador y reconecte el medio)"
        );
        return -4;
    }

    return 0;
}

extern "C" int aegis_hal_get_driver_health(AegisDriverHealth* out) {
    if (!out) return -1;
    std::memset(out, 0, sizeof(*out));
    copy_cstr(out->platform, sizeof(out->platform), "windows");
    bool kmdf_reg = is_kmdf_service_registered();
    copy_cstr(out->driver_name, sizeof(out->driver_name), kmdf_reg ? "aegis_diskflt.sys + Win32 IOCTL" : "Win32 Disk IOCTL + USBSTOR");
    copy_cstr(out->driver_mode, sizeof(out->driver_mode), kmdf_reg ? "kmdf-registered" : "win32-ioctl-uac");
    copy_cstr(out->abi_version, sizeof(out->abi_version), "1.1");

    // Read Windows build string from Registry (no deprecation warnings)
    HKEY hkey = nullptr;
    std::string os_str = "Windows 10/11";
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        char prod[128] = {0};
        char build[64] = {0};
        DWORD sz1 = sizeof(prod);
        DWORD sz2 = sizeof(build);
        if (RegQueryValueExA(hkey, "ProductName", nullptr, nullptr, reinterpret_cast<LPBYTE>(prod), &sz1) == ERROR_SUCCESS) {
            os_str = prod;
        }
        if (RegQueryValueExA(hkey, "CurrentBuild", nullptr, nullptr, reinterpret_cast<LPBYTE>(build), &sz2) == ERROR_SUCCESS) {
            os_str += " (Build ";
            os_str += build;
            os_str += ")";
        }
        RegCloseKey(hkey);
    }
    copy_cstr(out->os_version, sizeof(out->os_version), os_str);
    out->kernel_protection_active = 1;
    return 0;
}

extern "C" int aegis_hal_verify_write_block(
    const char* device_path,
    AegisSelfTestResult* out
) {
    if (!device_path || !out) return -1;
    std::memset(out, 0, sizeof(*out));

    HANDLE h = CreateFileA(device_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        out->os_error_code = GetLastError();
        copy_cstr(out->detail_es, sizeof(out->detail_es), "No se pudo abrir el dispositivo fisico en lectura (ejecute como Administrador).");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "Failed to open physical device for read verification (run as Administrator).");
        return -2;
    }

    bool ro = query_handle_read_only(h);
    out->os_read_only_verified = ro ? 1 : 0;

    // Non-destructive read of LBA 0 (512 bytes)
    BYTE lba0[512] = {0};
    DWORD nread = 0;
    if (ReadFile(h, lba0, sizeof(lba0), &nread, nullptr) && nread >= 8) {
        out->lba0_read_verified = 1;
        std::snprintf(out->lba0_hex_preview, sizeof(out->lba0_hex_preview),
                      "%02X%02X%02X%02X%02X%02X%02X%02X",
                      lba0[0], lba0[1], lba0[2], lba0[3], lba0[4], lba0[5], lba0[6], lba0[7]);
    }

    if (!ro) {
        CloseHandle(h);
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "FALLO: Windows reporta el disco como ESCRIBIBLE. Ninguna escritura fue emitida.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "FAIL: Windows reports the disk is WRITABLE. No write was issued.");
        return 0;
    }

    DWORD bytes = 0;
    BOOL writable = DeviceIoControl(h, IOCTL_DISK_IS_WRITABLE, nullptr, 0, nullptr, 0, &bytes, nullptr);
    DWORD werr = writable ? 0 : GetLastError();
    CloseHandle(h);

    if (!writable && werr == ERROR_WRITE_PROTECT) {
        out->write_probe_refused = 1;
        out->os_error_code = werr;
        out->passed = 1;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "VERIFICADO: Kernel Windows confirma ERROR_WRITE_PROTECT (19) en IOCTL_DISK_IS_WRITABLE sin alterar sectores.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "VERIFIED: Windows kernel confirms ERROR_WRITE_PROTECT (19) on IOCTL_DISK_IS_WRITABLE with zero bytes altered.");
    } else {
        out->write_probe_refused = 0;
        out->os_error_code = werr;
        out->passed = 0;
        copy_cstr(out->detail_es, sizeof(out->detail_es), "ALERTA: IOCTL_DISK_IS_WRITABLE no devolvio ERROR_WRITE_PROTECT.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "ALERT: IOCTL_DISK_IS_WRITABLE did not return ERROR_WRITE_PROTECT.");
    }
    return 0;
}

extern "C" int aegis_hal_read_smart(
    const char* device_path,
    AegisSmartSnapshot* out
) {
    if (!device_path || !out) return -1;
    std::memset(out, 0, sizeof(*out));
    out->temperature_celsius = -1;

    HANDLE h = CreateFileA(device_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        copy_cstr(out->health_status, sizeof(out->health_status), "UNAVAILABLE");
        copy_cstr(out->detail_es, sizeof(out->detail_es), "Se requieren privilegios de Administrador para leer SMART en Windows.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "Administrator privileges required to query Windows SMART telemetry.");
        return -2;
    }

    DWORD bytes = 0;
    STORAGE_PREDICT_FAILURE pred{};
    if (DeviceIoControl(h, IOCTL_STORAGE_PREDICT_FAILURE, nullptr, 0, &pred, sizeof(pred), &bytes, nullptr)) {
        out->available = 1;
        out->predict_failure = pred.PredictFailure ? 1 : 0;
        copy_cstr(out->health_status, sizeof(out->health_status),
                  pred.PredictFailure ? "PREDICT_FAILURE" : "HEALTHY");
    } else {
        copy_cstr(out->health_status, sizeof(out->health_status), "NOT_SUPPORTED");
    }

    STORAGE_PROPERTY_QUERY temp_q{};
    temp_q.PropertyId = StorageDeviceTemperatureProperty;
    temp_q.QueryType = PropertyStandardQuery;
    BYTE temp_buf[512] = {0};
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &temp_q, sizeof(temp_q), temp_buf, sizeof(temp_buf), &bytes, nullptr) &&
        bytes >= sizeof(STORAGE_TEMPERATURE_DATA_DESCRIPTOR)) {
        auto* td = reinterpret_cast<STORAGE_TEMPERATURE_DATA_DESCRIPTOR*>(temp_buf);
        if (td->InfoCount > 0) {
            out->temperature_celsius = static_cast<int32_t>(td->TemperatureInfo[0].Temperature);
            out->available = 1;
        }
    }

    CloseHandle(h);
    if (out->available) {
        std::string tstr = (out->temperature_celsius >= 0)
            ? (" · Temp: " + std::to_string(out->temperature_celsius) + " C")
            : "";
        copy_cstr(out->detail_es, sizeof(out->detail_es),
                  std::string("SMART (Solo Lectura): ") + out->health_status + tstr);
        copy_cstr(out->detail_en, sizeof(out->detail_en),
                  std::string("SMART (Read-Only): ") + out->health_status + tstr);
    } else {
        copy_cstr(out->detail_es, sizeof(out->detail_es), "Puente USB o controlador no expone telemetria SMART estandar.");
        copy_cstr(out->detail_en, sizeof(out->detail_en), "USB bridge or controller does not expose standard SMART telemetry.");
    }
    return 0;
}

extern "C" int aegis_hal_get_block_size_bytes(
    const char* device_path,
    uint64_t* out_bytes
) {
    if (!device_path || !out_bytes) return -1;
    *out_bytes = 0;
    HANDLE h = CreateFileA(device_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -2;
    GET_LENGTH_INFORMATION len{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len, sizeof(len), &bytes, nullptr);
    CloseHandle(h);
    if (ok && len.Length.QuadPart > 0) {
        *out_bytes = static_cast<uint64_t>(len.Length.QuadPart);
        return 0;
    }
    return -3;
}

#endif /* _WIN32 */
