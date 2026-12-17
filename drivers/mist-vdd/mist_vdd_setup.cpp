// MistVDD Setup & Control Utility (zero external dependencies)
// Usage:
//   mist_vdd_setup.exe install <path-to-MistVdd.inf>
//   mist_vdd_setup.exe uninstall
//   mist_vdd_setup.exe status
// License: MIT

#define INITGUID
#include <windows.h>
#include <setupapi.h>
#include <newdev.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "mist_vdd_ioctl.h"

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "newdev.lib")
#pragma comment(lib, "cfgmgr32.lib")

static bool HasMistVddHardwareId(HDEVINFO devInfo, SP_DEVINFO_DATA* devData) {
    wchar_t buf[512] = {};
    DWORD regType = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(
            devInfo, devData, SPDRP_HARDWAREID, &regType,
            reinterpret_cast<PBYTE>(buf), sizeof(buf) - sizeof(wchar_t), nullptr)) {
        return false;
    }
    for (const wchar_t* p = buf; *p != L'\0'; p += wcslen(p) + 1) {
        if (_wcsicmp(p, MIST_VDD_HARDWARE_ID_W) == 0) {
            return true;
        }
    }
    return false;
}

static bool DeviceExists() {
    HDEVINFO devInfo = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, 0);
    if (devInfo == INVALID_HANDLE_VALUE) return false;
    SP_DEVINFO_DATA devData = {};
    devData.cbSize = sizeof(devData);
    bool found = false;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(devInfo, i, &devData); ++i) {
        if (HasMistVddHardwareId(devInfo, &devData)) {
            found = true;
            break;
        }
    }
    SetupDiDestroyDeviceInfoList(devInfo);
    return found;
}

static int DoInstall(const wchar_t* infPath) {
    wchar_t fullInf[MAX_PATH] = {};
    if (!GetFullPathNameW(infPath, MAX_PATH, fullInf, nullptr)) {
        fwprintf(stderr, L"[mist_vdd_setup] invalid INF path: %ls\n", infPath);
        return 1;
    }
    if (GetFileAttributesW(fullInf) == INVALID_FILE_ATTRIBUTES) {
        fwprintf(stderr, L"[mist_vdd_setup] INF not found: %ls\n", fullInf);
        return 1;
    }

    if (!DeviceExists()) {
        GUID classGuid = GUID_DEVCLASS_DISPLAY;
        wchar_t className[MAX_CLASS_NAME_LEN] = L"Display";
        SetupDiGetINFClassW(fullInf, &classGuid, className, MAX_CLASS_NAME_LEN, nullptr);

        HDEVINFO devInfo = SetupDiCreateDeviceInfoList(&classGuid, nullptr);
        if (devInfo == INVALID_HANDLE_VALUE) {
            fwprintf(stderr, L"[mist_vdd_setup] SetupDiCreateDeviceInfoList failed (%lu)\n", GetLastError());
            return 2;
        }

        SP_DEVINFO_DATA devData = {};
        devData.cbSize = sizeof(devData);
        if (!SetupDiCreateDeviceInfoW(
                devInfo, className, &classGuid, L"MistStream Virtual Display Adapter",
                nullptr, DICD_GENERATE_ID, &devData)) {
            fwprintf(stderr, L"[mist_vdd_setup] SetupDiCreateDeviceInfoW failed (%lu)\n", GetLastError());
            SetupDiDestroyDeviceInfoList(devInfo);
            return 3;
        }

        // Double-null-terminated REG_MULTI_SZ hardware ID
        wchar_t hwId[64] = {};
        wcscpy_s(hwId, MIST_VDD_HARDWARE_ID_W);
        DWORD hwIdBytes = static_cast<DWORD>((wcslen(hwId) + 2) * sizeof(wchar_t));
        if (!SetupDiSetDeviceRegistryPropertyW(
                devInfo, &devData, SPDRP_HARDWAREID,
                reinterpret_cast<const BYTE*>(hwId), hwIdBytes)) {
            fwprintf(stderr, L"[mist_vdd_setup] SetupDiSetDeviceRegistryPropertyW failed (%lu)\n", GetLastError());
            SetupDiDestroyDeviceInfoList(devInfo);
            return 4;
        }

        if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, devInfo, &devData)) {
            fwprintf(stderr, L"[mist_vdd_setup] DIF_REGISTERDEVICE failed (%lu)\n", GetLastError());
            SetupDiDestroyDeviceInfoList(devInfo);
            return 5;
        }
        SetupDiDestroyDeviceInfoList(devInfo);
        wprintf(L"[mist_vdd_setup] created Root\\MistVdd device node\n");
    } else {
        wprintf(L"[mist_vdd_setup] updating existing Root\\MistVdd device node\n");
    }

    BOOL rebootRequired = FALSE;
    if (!UpdateDriverForPlugAndPlayDevicesW(
            nullptr, MIST_VDD_HARDWARE_ID_W, fullInf, INSTALLFLAG_FORCE, &rebootRequired)) {
        DWORD err = GetLastError();
        fwprintf(stderr, L"[mist_vdd_setup] UpdateDriverForPlugAndPlayDevicesW failed (0x%08lX)\n", err);
        return 6;
    }

    wprintf(L"[mist_vdd_setup] MistVDD installed successfully! (rebootRequired=%d)\n", rebootRequired ? 1 : 0);
    return 0;
}

static int DoUninstall() {
    HDEVINFO devInfo = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, 0);
    if (devInfo == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"[mist_vdd_setup] SetupDiGetClassDevsW failed (%lu)\n", GetLastError());
        return 1;
    }

    int removed = 0;
    SP_DEVINFO_DATA devData = {};
    devData.cbSize = sizeof(devData);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(devInfo, i, &devData); ++i) {
        if (!HasMistVddHardwareId(devInfo, &devData)) continue;
        SP_REMOVEDEVICE_PARAMS rdp = {};
        rdp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        rdp.ClassInstallHeader.InstallFunction = DIF_REMOVE;
        rdp.Scope = DI_REMOVEDEVICE_GLOBAL;
        SetupDiSetClassInstallParamsW(devInfo, &devData, &rdp.ClassInstallHeader, sizeof(rdp));
        if (SetupDiCallClassInstaller(DIF_REMOVE, devInfo, &devData)) {
            removed++;
        } else {
            fwprintf(stderr, L"[mist_vdd_setup] DIF_REMOVE failed (%lu)\n", GetLastError());
        }
    }
    SetupDiDestroyDeviceInfoList(devInfo);
    wprintf(L"[mist_vdd_setup] removed %d Root\\MistVdd device(s)\n", removed);
    return 0;
}

static int DoStatus() {
    HDEVINFO devInfo = SetupDiGetClassDevsW(
        &GUID_DEVINTERFACE_MIST_VDD, nullptr, nullptr,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devInfo == INVALID_HANDLE_VALUE) {
        wprintf(L"[mist_vdd_setup] MistVDD not present\n");
        return 1;
    }

    SP_DEVICE_INTERFACE_DATA ifData = {};
    ifData.cbSize = sizeof(ifData);
    if (!SetupDiEnumDeviceInterfaces(devInfo, nullptr, &GUID_DEVINTERFACE_MIST_VDD, 0, &ifData)) {
        SetupDiDestroyDeviceInfoList(devInfo);
        wprintf(L"[mist_vdd_setup] MistVDD interface not active\n");
        return 1;
    }

    DWORD reqSize = 0;
    SetupDiGetDeviceInterfaceDetailW(devInfo, &ifData, nullptr, 0, &reqSize, nullptr);
    auto* detail = static_cast<PSP_DEVICE_INTERFACE_DETAIL_DATA_W>(calloc(1, reqSize));
    if (!detail) {
        SetupDiDestroyDeviceInfoList(devInfo);
        return 2;
    }
    detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
    if (!SetupDiGetDeviceInterfaceDetailW(devInfo, &ifData, detail, reqSize, nullptr, nullptr)) {
        free(detail);
        SetupDiDestroyDeviceInfoList(devInfo);
        return 2;
    }

    HANDLE h = CreateFileW(
        detail->DevicePath, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    free(detail);
    SetupDiDestroyDeviceInfoList(devInfo);

    if (h == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"[mist_vdd_setup] CreateFileW failed (%lu)\n", GetLastError());
        return 3;
    }

    MistVddStatus st = {};
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_MIST_VDD_PING, nullptr, 0, &st, sizeof(st), &ret, nullptr);
    CloseHandle(h);
    if (!ok) {
        fwprintf(stderr, L"[mist_vdd_setup] IOCTL_MIST_VDD_PING failed (%lu)\n", GetLastError());
        return 4;
    }

    wprintf(
        L"[mist_vdd_setup] MistVDD ONLINE: abi=v%u active=%u mode=%ux%u@%uHz gen=%u diag=0x%08X\n",
        st.version, st.active, st.width, st.height, st.refresh_hz, st.generation, st.reserved);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        wprintf(L"Usage:\n  mist_vdd_setup.exe install <MistVdd.inf>\n  mist_vdd_setup.exe uninstall\n  mist_vdd_setup.exe status\n");
        return 1;
    }
    if (_wcsicmp(argv[1], L"install") == 0 && argc >= 3) {
        return DoInstall(argv[2]);
    }
    if (_wcsicmp(argv[1], L"uninstall") == 0) {
        return DoUninstall();
    }
    if (_wcsicmp(argv[1], L"status") == 0) {
        return DoStatus();
    }
    fwprintf(stderr, L"Unknown command: %ls\n", argv[1]);
    return 1;
}
