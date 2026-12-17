// MistStream Virtual Display Driver (MistVDD) — Shared IOCTL ABI
// License: MIT
#pragma once

#include <stdint.h>

#ifndef CTL_CODE
#define FILE_DEVICE_UNKNOWN 0x00000022
#define METHOD_BUFFERED     0
#define FILE_ANY_ACCESS     0
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

// {7E6A91C4-5B2F-4D88-9A1E-3F8C2D4A1B09}
#ifdef DEFINE_GUID
DEFINE_GUID(
    GUID_DEVINTERFACE_MIST_VDD,
    0x7e6a91c4, 0x5b2f, 0x4d88, 0x9a, 0x1e, 0x3f, 0x8c, 0x2d, 0x4a, 0x1b, 0x09
);
#endif

#define MIST_VDD_HARDWARE_ID_W L"Root\\MistVdd"
#define MIST_VDD_ABI_VERSION   1u

#define MIST_VDD_FLAG_ENABLE              (1u << 0)
#define MIST_VDD_FLAG_SET_RENDER_ADAPTER  (1u << 1)

#define IOCTL_MIST_VDD_PING \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_MIST_VDD_SET_DISPLAY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_MIST_VDD_REMOVE_ALL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 1)
typedef struct MistVddDisplayReq {
    uint32_t width;      // Even pixel width, clamped to 640..3840
    uint32_t height;     // Even pixel height, clamped to 480..2160
    uint32_t refresh_hz; // Refresh rate in Hz, clamped to 30..240
    uint32_t flags;      // bit0: ENABLE, bit1: SET_RENDER_ADAPTER (uses reserved0/1 as LUID)
    uint32_t reserved0;  // preferred render adapter LUID LowPart when bit1 set
    int32_t  reserved1;  // preferred render adapter LUID HighPart when bit1 set
} MistVddDisplayReq;

typedef struct MistVddStatus {
    uint32_t version;             // MIST_VDD_ABI_VERSION
    uint32_t active;              // 1 if virtual monitor is currently arrived, 0 otherwise
    uint32_t width;               // Active target width
    uint32_t height;              // Active target height
    uint32_t refresh_hz;          // Active target refresh rate
    uint32_t generation;          // Incremented on each display arrival / mode update
    uint32_t os_adapter_luid_low; // IDARG_OUT_MONITORARRIVAL.OsAdapterLuid.LowPart
    int32_t  os_adapter_luid_high;// IDARG_OUT_MONITORARRIVAL.OsAdapterLuid.HighPart
    uint32_t os_target_id;        // IDARG_OUT_MONITORARRIVAL.OsTargetId
    uint32_t reserved;
} MistVddStatus;
#pragma pack(pop)
