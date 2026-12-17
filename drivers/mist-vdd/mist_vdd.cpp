// MistStream Virtual Display Driver (MistVDD)
// UMDF 2.27 + IddCx 1.4 - Pure user-mode indirect display driver
// Features:
//   - Arbitrary even resolution (640x480 .. 3840x2160) & refresh rate (30 .. 240 Hz)
//   - Zero ghost monitors on boot (monitor arrives on demand via IOCTL)
//   - Built-in 5-second watchdog (auto-departs virtual monitor if Host crashes/exits)
//   - S3 Sleep / Hibernate safe (clean swapchain teardown in EvtDeviceD0Exit)
//   - Zero-copy frame consumer (DWM renders on host GPU; DXGI DD captures directly)
// License: MIT

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <bugcodes.h>
#include <wudfwdm.h>
// UMDF 2.27 intentionally pads _WDF_REQUEST_PARAMETERS in its x64 headers.
#pragma warning(push)
#pragma warning(disable : 4324)
#include <wdf.h>
#pragma warning(pop)
#include <iddcx.h>

#include <dxgi1_6.h>
#include <d3d11_2.h>
#include <wrl/client.h>
#include <initguid.h>
#include <avrt.h>

#include <array>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <memory>
#include <new>
#include <utility>
#include <vector>

#include "mist_vdd_ioctl.h"

using Microsoft::WRL::ComPtr;

namespace {

static void MistLog(const wchar_t* fmt, ...) {
    wchar_t buf[512];
    va_list args;
    va_start(args, fmt);
    int n = _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, args);
    va_end(args);
    if (n > 0) {
        OutputDebugStringW(buf);
    }
}

// Build a valid 128-byte EDID 1.4 block for MistVDD:
//   - Manufacturer ID "MST" (MistStream), Product 0x0001 -> PnP MONITOR\MST0001
//   - Physical size computed for ~96 DPI so Windows DPI scaling behaves naturally
//   - Exact target (w, h) in DTD #0 and exact target refresh_hz tagged in serial field
static std::array<BYTE, 128> BuildEdid128(uint32_t width, uint32_t height, uint32_t refreshHz) {
    std::array<BYTE, 128> e{};

    // Fixed EDID header
    e[0] = 0x00; e[1] = 0xFF; e[2] = 0xFF; e[3] = 0xFF;
    e[4] = 0xFF; e[5] = 0xFF; e[6] = 0xFF; e[7] = 0x00;

    // Manufacturer ID "MST": M=13, S=19, T=20 -> (13<<10)|(19<<5)|20 = 0x3674 (big-endian)
    e[8] = 0x36;
    e[9] = 0x74;
    // Product code 0x0001 (little-endian)
    e[10] = 0x01;
    e[11] = 0x00;
    // Serial number (32-bit LE): tag 'M','S' in high 16 bits + requested Hz in low 16 bits
    e[12] = static_cast<BYTE>(refreshHz & 0xFFu);
    e[13] = static_cast<BYTE>((refreshHz >> 8) & 0xFFu);
    e[14] = 0x53; // 'S'
    e[15] = 0x4D; // 'M'
    // Manufacture week 1, year 2026 (2026 - 1990 = 36)
    e[16] = 1;
    e[17] = 36;
    // EDID version 1.4
    e[18] = 1;
    e[19] = 4;

    // Basic display parameters: digital input, 8 bits/color, HDMI-a interface
    e[20] = 0xA2;
    uint32_t cmW = (width * 254u + 4800u) / 9600u;
    uint32_t cmH = (height * 254u + 4800u) / 9600u;
    if (cmW < 10) cmW = 10;
    if (cmW > 255) cmW = 255;
    if (cmH < 10) cmH = 10;
    if (cmH > 255) cmH = 255;
    e[21] = static_cast<BYTE>(cmW);
    e[22] = static_cast<BYTE>(cmH);
    e[23] = 120;  // gamma 2.20 ((2.20 - 1.0) * 100)
    e[24] = 0x0A; // RGB 4:4:4, preferred timing mode in DTD #0, continuous frequency

    // Standard sRGB chromaticity coordinates
    e[25] = 0xEE; e[26] = 0x91; e[27] = 0xA3; e[28] = 0x54; e[29] = 0x4C;
    e[30] = 0x99; e[31] = 0x26; e[32] = 0x0F; e[33] = 0x50; e[34] = 0x54;

    // Standard timings unused (0x01 0x01)
    for (size_t i = 38; i < 54; i += 2) {
        e[i] = 0x01;
        e[i + 1] = 0x01;
    }

    // Descriptor 0 (bytes 54..71): Detailed Timing Descriptor (DTD) for (width, height, refreshHz)
    uint32_t hBlank = 160;
    uint32_t vBlank = 45;
    uint64_t pclk10k = (static_cast<uint64_t>(width + hBlank) * (height + vBlank) * refreshHz) / 10000ULL;
    if (pclk10k < 1) pclk10k = 1;
    if (pclk10k > 65535) pclk10k = 65535;
    e[54] = static_cast<BYTE>(pclk10k & 0xFFu);
    e[55] = static_cast<BYTE>((pclk10k >> 8) & 0xFFu);
    e[56] = static_cast<BYTE>(width & 0xFFu);
    e[57] = static_cast<BYTE>(hBlank & 0xFFu);
    e[58] = static_cast<BYTE>(((width >> 4) & 0xF0u) | ((hBlank >> 8) & 0x0Fu));
    e[59] = static_cast<BYTE>(height & 0xFFu);
    e[60] = static_cast<BYTE>(vBlank & 0xFFu);
    e[61] = static_cast<BYTE>(((height >> 4) & 0xF0u) | ((vBlank >> 8) & 0x0Fu));
    // Sync offsets & pulse widths (CVT-RB style)
    e[62] = 48;   // H front porch
    e[63] = 32;   // H sync width
    e[64] = 0x35; // V front porch = 3, V sync width = 5
    e[65] = 0x00;
    // Physical image size in mm
    uint32_t mmW = cmW * 10u;
    uint32_t mmH = cmH * 10u;
    e[66] = static_cast<BYTE>(mmW & 0xFFu);
    e[67] = static_cast<BYTE>(mmH & 0xFFu);
    e[68] = static_cast<BYTE>(((mmW >> 4) & 0xF0u) | ((mmH >> 8) & 0x0Fu));
    e[69] = 0; // H border
    e[70] = 0; // V border
    e[71] = 0x1E; // Non-interlaced, digital separate sync (+H +V)

    // Descriptor 1 (bytes 72..89): Monitor Name ("MistStream\n")
    e[75] = 0xFC;
    const char nameStr[13] = { 'M','i','s','t','S','t','r','e','a','m','\n',' ',' ' };
    RtlCopyMemory(&e[77], nameStr, 13);

    // Descriptor 2 (bytes 90..107): Display Range Limits (30..240 Hz)
    e[93] = 0xFD;
    e[95] = 30;   // min V rate (Hz)
    e[96] = 240;  // max V rate (Hz)
    e[97] = 15;   // min H rate (kHz)
    e[98] = 255;  // max H rate (kHz)
    e[99] = 255;  // max pixel clock (2550 MHz)
    e[100] = 0x00;
    e[101] = 0x0A;
    for (size_t i = 102; i < 108; ++i) e[i] = 0x20;

    // Descriptor 3 (bytes 108..125): Monitor Serial ("MISTVDD-001\n")
    e[111] = 0xFF;
    const char serStr[13] = { 'M','I','S','T','V','D','D','-','0','0','1','\n',' ' };
    RtlCopyMemory(&e[113], serStr, 13);

    // Checksum byte
    uint32_t sum = 0;
    for (size_t i = 0; i < 127; ++i) sum += e[i];
    e[127] = static_cast<BYTE>((256u - (sum & 0xFFu)) & 0xFFu);
    return e;
}

static bool SameLuid(LUID a, LUID b) {
    return a.LowPart == b.LowPart && a.HighPart == b.HighPart;
}

static bool IsUsableHardwareAdapter(const DXGI_ADAPTER_DESC1& desc, const LUID* excludedLuid) {
    if (excludedLuid && SameLuid(desc.AdapterLuid, *excludedLuid)) {
        return false;
    }
    // Skip WARP / software adapters and Microsoft Basic Render Driver
    if ((desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0) {
        return false;
    }
    if (desc.VendorId == 0x1414 && desc.DeviceId == 0x008c) {
        return false;
    }
    return true;
}

// Pick an alternate hardware GPU (excluding `excludedLuid`) for swapchain recovery.
// Note: UMDF runs in Session 0 where IDXGIAdapter::EnumOutputs is unavailable, so
// primary-display GPU selection is performed by the interactive-session Host and passed
// via IOCTL_MIST_VDD_SET_DISPLAY (or left as {0, 0} for OS/DWM default).
static bool PickAlternateHardwareRenderAdapter(LUID* outLuid, const LUID& excludedLuid) {
    ComPtr<IDXGIFactory1> factory;
    if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)))) {
        return false;
    }

    for (UINT i = 0; ; ++i) {
        ComPtr<IDXGIAdapter1> adapter;
        if (FAILED(factory->EnumAdapters1(i, &adapter))) {
            break;
        }
        DXGI_ADAPTER_DESC1 desc{};
        if (SUCCEEDED(adapter->GetDesc1(&desc)) && IsUsableHardwareAdapter(desc, &excludedLuid)) {
            *outLuid = desc.AdapterLuid;
            return true;
        }
    }
    return false;
}

// Deterministic container ID for MistVDD virtual monitor
// {A2C4E810-3D7B-49A1-8E52-1F6C90B4D327}
constexpr GUID kMistMonitorContainerId = {
    0xa2c4e810, 0x3d7b, 0x49a1, { 0x8e, 0x52, 0x1f, 0x6c, 0x90, 0xb4, 0xd3, 0x27 }
};

constexpr ULONGLONG kWatchdogTimeoutMs = 5000;
constexpr ULONG kWatchdogPeriodMs = 1000;
constexpr size_t kMaxRetiredSwapChains = 4;
constexpr unsigned kWarpAfterFailures = 3;
constexpr unsigned kStopAfterFailures = 5;

struct ModeSpec {
    uint32_t width;
    uint32_t height;
    uint32_t refresh_hz;
};

static uint32_t ClampEven(uint32_t v, uint32_t lo, uint32_t hi) {
    if (v < lo) v = lo;
    if (v > hi) v = hi;
    v &= ~1u;
    if (v < lo) v = lo;
    return v;
}

static uint32_t ClampU32(uint32_t v, uint32_t lo, uint32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void FillSignalInfo(
    DISPLAYCONFIG_VIDEO_SIGNAL_INFO& info,
    uint32_t width,
    uint32_t height,
    uint32_t refreshHz,
    uint32_t vSyncDivider
) {
    RtlZeroMemory(&info, sizeof(info));
    info.pixelRate = static_cast<UINT64>(width) * static_cast<UINT64>(height) * static_cast<UINT64>(refreshHz);
    info.hSyncFreq.Numerator = refreshHz * height;
    info.hSyncFreq.Denominator = 1;
    info.vSyncFreq.Numerator = refreshHz;
    info.vSyncFreq.Denominator = 1;
    info.activeSize.cx = width;
    info.activeSize.cy = height;
    info.totalSize.cx = width;
    info.totalSize.cy = height;
    info.AdditionalSignalInfo.vSyncFreqDivider = vSyncDivider;
    info.AdditionalSignalInfo.videoStandard = 255; // D3DKMDT_VSS_OTHER
    info.scanLineOrdering = DISPLAYCONFIG_SCANLINE_ORDERING_PROGRESSIVE;
}

static IDDCX_MONITOR_MODE MakeMonitorMode(uint32_t width, uint32_t height, uint32_t refreshHz) {
    IDDCX_MONITOR_MODE m{};
    m.Size = sizeof(IDDCX_MONITOR_MODE);
    m.Origin = IDDCX_MONITOR_MODE_ORIGIN_DRIVER;
    // Per IddCx.h: MonitorVideoSignalInfo.AdditionalSignalInfo.vSyncFreqDivider MUST be 0
    FillSignalInfo(m.MonitorVideoSignalInfo, width, height, refreshHz, 0);
    return m;
}

static IDDCX_TARGET_MODE MakeTargetMode(uint32_t width, uint32_t height, uint32_t refreshHz) {
    IDDCX_TARGET_MODE t{};
    t.Size = sizeof(IDDCX_TARGET_MODE);
    // Per IddCx.h: TargetVideoSignalInfo.AdditionalSignalInfo.vSyncFreqDivider cannot be 0
    FillSignalInfo(t.TargetVideoSignalInfo.targetVideoSignalInfo, width, height, refreshHz, 1);
    t.RequiredBandwidth = 0;
    return t;
}

static std::vector<ModeSpec> BuildModeList(uint32_t reqW, uint32_t reqH, uint32_t reqHz) {
    std::vector<ModeSpec> list;
    auto pushUnique = [&](uint32_t w, uint32_t h, uint32_t hz) {
        for (const auto& m : list) {
            if (m.width == w && m.height == h && m.refresh_hz == hz) return;
        }
        list.push_back({ w, h, hz });
    };

    // Index 0 is always the exact requested mode (PreferredMonitorModeIdx = 0)
    pushUnique(reqW, reqH, reqHz);
    if (reqHz != 60) {
        pushUnique(reqW, reqH, 60);
    }
    if (reqHz != 120) {
        pushUnique(reqW, reqH, 120);
    }
    // Common fallback presets
    pushUnique(1920, 1080, 120);
    pushUnique(1920, 1080, 60);
    pushUnique(2560, 1440, 120);
    pushUnique(2560, 1440, 60);
    return list;
}

// ============================================================================
// Direct3D Device & SwapChain Worker
// ============================================================================

class Direct3DDevice {
public:
    explicit Direct3DDevice(LUID adapterLuid) : m_luid(adapterLuid) {}

    HRESULT Init() {
        HRESULT hr = CreateDXGIFactory2(0, IID_PPV_ARGS(&m_dxgiFactory));
        if (FAILED(hr)) return hr;

        hr = m_dxgiFactory->EnumAdapterByLuid(m_luid, IID_PPV_ARGS(&m_adapter));
        if (FAILED(hr)) {
            // Strictly bind to the RenderAdapterLuid assigned by IddCx.
            // Falling back to EnumAdapters1(0) on hybrid iGPU+dGPU systems hands
            // a wrong-adapter IDXGIDevice to IddCxSwapChainSetDevice.
            return hr;
        }

        hr = D3D11CreateDevice(
            m_adapter.Get(),
            D3D_DRIVER_TYPE_UNKNOWN,
            nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            nullptr,
            0,
            D3D11_SDK_VERSION,
            &m_device,
            nullptr,
            &m_deviceContext
        );
        if (FAILED(hr)) return hr;

        hr = m_device.As(&m_dxgiDevice);
        return hr;
    }

    IDXGIDevice* GetDxgiDevice() const { return m_dxgiDevice.Get(); }

private:
    LUID m_luid{};
    ComPtr<IDXGIFactory5> m_dxgiFactory;
    ComPtr<IDXGIAdapter1> m_adapter;
    ComPtr<ID3D11Device> m_device;
    ComPtr<ID3D11DeviceContext> m_deviceContext;
    ComPtr<IDXGIDevice> m_dxgiDevice;
};

class SwapChainProcessor {
public:
    SwapChainProcessor(
        IDDCX_MONITOR monitor,
        IDDCX_SWAPCHAIN swapChain,
        std::shared_ptr<Direct3DDevice> device,
        HANDLE nextSurfaceEvent
    ) {
        auto state = std::make_shared<State>();
        state->monitor = monitor;
        state->swapChain = swapChain;
        state->device = std::move(device);
        HANDLE process = GetCurrentProcess();
        if (!DuplicateHandle(process, nextSurfaceEvent, process, &state->nextSurfaceEvent,
                             SYNCHRONIZE, FALSE, 0) ||
            !(state->startEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr)) ||
            !(state->terminateEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr)) ||
            !(state->frameExitedEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr))) {
            m_startError = GetLastError();
            return;
        }

        auto* threadArg = new std::shared_ptr<State>(state);
        WdfObjectReference(monitor);
        WdfObjectReference(swapChain);
        m_thread = CreateThread(nullptr, 0, &SwapChainProcessor::RunThread, threadArg, 0, nullptr);
        if (!m_thread) {
            m_startError = GetLastError();
            WdfObjectDereference(swapChain);
            WdfObjectDereference(monitor);
            delete threadArg;
            return;
        }
        m_state = std::move(state);
    }

    ~SwapChainProcessor() {
        RequestStop();
        if (m_thread) CloseHandle(m_thread);
    }

    bool IsRunning() const { return m_thread != nullptr; }
    DWORD StartError() const { return m_startError; }
    bool HasExited() const { return WaitForSingleObject(m_thread, 0) == WAIT_OBJECT_0; }

    void AcceptSwapChain() { SetEvent(m_state->startEvent); }

    void RequestStop() {
        if (m_state) SetEvent(m_state->terminateEvent);
    }

    bool IsStopRequested() const {
        return WaitForSingleObject(m_state->terminateEvent, 0) == WAIT_OBJECT_0;
    }

    void WaitForFrameExit(DWORD timeout) const {
        WaitForSingleObject(m_state->frameExitedEvent, timeout);
    }

    void Stop(ULONGLONG deadline) {
        RequestStop();
        const ULONGLONG now = GetTickCount64();
        if (m_thread && now < deadline) {
            WaitForSingleObject(m_thread, static_cast<DWORD>(deadline - now));
        }
    }

private:
    struct State {
        IDDCX_MONITOR monitor{ nullptr };
        IDDCX_SWAPCHAIN swapChain{ nullptr };
        std::shared_ptr<Direct3DDevice> device;
        HANDLE nextSurfaceEvent{ nullptr };
        HANDLE startEvent{ nullptr };
        HANDLE terminateEvent{ nullptr };
        HANDLE frameExitedEvent{ nullptr };

        ~State() {
            if (frameExitedEvent) CloseHandle(frameExitedEvent);
            if (terminateEvent) CloseHandle(terminateEvent);
            if (startEvent) CloseHandle(startEvent);
            if (nextSurfaceEvent) CloseHandle(nextSurfaceEvent);
        }
    };

    static DWORD CALLBACK RunThread(LPVOID arg) {
        std::unique_ptr<std::shared_ptr<State>> holder(static_cast<std::shared_ptr<State>*>(arg));
        const auto& state = *holder;
        // A rejected assignment can stop this thread without transferring ownership.
        HANDLE startOrStop[] = { state->startEvent, state->terminateEvent };
        const bool accepted = WaitForMultipleObjects(_countof(startOrStop), startOrStop, FALSE, INFINITE) == WAIT_OBJECT_0;
        if (accepted && WaitForSingleObject(state->terminateEvent, 0) != WAIT_OBJECT_0) {
            Run(state);
        }

        // Delete can reenter IddCx cleanup. Callback waits end before reaching it.
        SetEvent(state->frameExitedEvent);
        if (accepted) WdfObjectDelete(state->swapChain);
        WdfObjectDereference(state->swapChain);
        WdfObjectDereference(state->monitor);
        return 0;
    }

    static void Run(const std::shared_ptr<State>& state) {
        DWORD avTask = 0;
        HANDLE avHandle = AvSetMmThreadCharacteristicsW(L"Distribution", &avTask);

        IDARG_IN_SWAPCHAINSETDEVICE setDevice{};
        setDevice.pDevice = state->device->GetDxgiDevice();

        HRESULT hr = IddCxSwapChainSetDevice(state->swapChain, &setDevice);
        if (SUCCEEDED(hr)) {
            HANDLE waitHandles[2] = { state->nextSurfaceEvent, state->terminateEvent };
            for (;;) {
                if (WaitForSingleObject(state->terminateEvent, 0) == WAIT_OBJECT_0) {
                    break;
                }

                IDARG_OUT_RELEASEANDACQUIREBUFFER buffer{};
                hr = IddCxSwapChainReleaseAndAcquireBuffer(state->swapChain, &buffer);

                if (hr == E_PENDING) {
                    DWORD waitRes = WaitForMultipleObjects(2, waitHandles, FALSE, 100);
                    if (waitRes == WAIT_OBJECT_0 + 1) {
                        break;
                    }
                    continue;
                } else if (SUCCEEDED(hr)) {
                    if (buffer.MetaData.pSurface) {
                        buffer.MetaData.pSurface->Release();
                        buffer.MetaData.pSurface = nullptr;
                    }
                    hr = IddCxSwapChainFinishedProcessingFrame(state->swapChain);
                    if (FAILED(hr)) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }

        if (avHandle) {
            AvRevertMmThreadCharacteristics(avHandle);
        }

    }

    std::shared_ptr<State> m_state;
    HANDLE m_thread{ nullptr };
    DWORD m_startError{ ERROR_SUCCESS };
};

// ============================================================================
// WDF Contexts
// ============================================================================

struct MistAdapterContext {
    WDFDEVICE parentDevice;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MistAdapterContext, GetMistAdapterContext)

using SwapChainPtr = std::shared_ptr<SwapChainProcessor>;

struct MonitorSwapChains {
    SwapChainPtr active;
    std::array<SwapChainPtr, kMaxRetiredSwapChains> retired;
};

struct MistMonitorContext {
    SRWLOCK swapLock;
    MonitorSwapChains chains;
    LIST_ENTRY departedLink;
    IDDCX_MONITOR monitor;
    WDFDEVICE parentDevice;
    IDDCX_ADAPTER adapter;
    HANDLE cursorEvent;
    unsigned assignFailures;
    bool departing;
    bool chainsInitialized;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MistMonitorContext, GetMistMonitorContext)

struct MistDeviceContext {
    CRITICAL_SECTION opLock;   // Serializes monitor IOCTLs, watchdog and D0 transitions. Display/swapchain callbacks never take it.
    SRWLOCK stateLock;         // Protects POD state fields only (safe to take anywhere)

    WDFDEVICE wdfDevice;
    IDDCX_ADAPTER adapter;
    bool adapterReady;

    // Power and resume fields are protected by opLock.
    bool inD0;
    uint32_t resumeW;
    uint32_t resumeH;
    uint32_t resumeHz;
    ULONGLONG resumeUntil;
    LIST_ENTRY departedMonitors;

    IDDCX_MONITOR monitor;
    bool monitorActive;

    uint32_t width;
    uint32_t height;
    uint32_t refreshHz;
    uint32_t arrivedWidth;
    uint32_t arrivedHeight;
    uint32_t arrivedRefreshHz;
    uint32_t generation;
    uint32_t lastDiag;
    LUID osAdapterLuid;
    LUID preferredRenderLuid;
    UINT osTargetId;
    ULONGLONG lastPingTick;

    WDFTIMER watchdogTimer;
    volatile LONG watchdogRunning;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(MistDeviceContext, GetMistDeviceContext)

static void FillStatusLocked(const MistDeviceContext* ctx, MistVddStatus* out) {
    RtlZeroMemory(out, sizeof(*out));
    out->version = MIST_VDD_ABI_VERSION;
    out->active = ctx->monitorActive ? 1u : 0u;
    out->width = ctx->width;
    out->height = ctx->height;
    out->refresh_hz = ctx->refreshHz;
    out->generation = ctx->generation;
    out->os_adapter_luid_low = ctx->osAdapterLuid.LowPart;
    out->os_adapter_luid_high = ctx->osAdapterLuid.HighPart;
    out->os_target_id = ctx->osTargetId;
    out->reserved = ctx->lastDiag;
}

// Caller holds swapLock. An exited worker has already released its WDF references.
static void ReapRetiredLocked(MistMonitorContext* monCtx) {
    auto& retired = monCtx->chains.retired;
    size_t live = 0;
    for (size_t i = 0; i < retired.size(); ++i) {
        if (!retired[i] || retired[i]->HasExited()) {
            retired[i].reset();
        } else {
            if (i != live) retired[live] = std::move(retired[i]);
            ++live;
        }
    }

    // If Unassign found all four slots busy, keep the stopped processor
    // in the active slot until it exits or this reap makes space for it.
    auto& active = monCtx->chains.active;
    if (active && active->IsStopRequested()) {
        if (active->HasExited()) {
            active.reset();
        } else if (live < retired.size()) {
            retired[live] = std::move(active);
        }
    }
}

static bool NeedsRetiredSlotLocked(const MistMonitorContext* monCtx) {
    return monCtx->chains.active && monCtx->chains.retired.back();
}

static MonitorSwapChains DetachMonitorSwapChains(MistMonitorContext* monCtx) {
    MonitorSwapChains detached;
    AcquireSRWLockExclusive(&monCtx->swapLock);
    monCtx->departing = true;
    detached = std::move(monCtx->chains);
    if (detached.active) detached.active->RequestStop();
    ReleaseSRWLockExclusive(&monCtx->swapLock);
    return detached;
}

VOID MistVddMonitorCleanup(_In_ WDFOBJECT monitorObject) {
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (!monCtx || !monCtx->chainsInitialized) return;

    // Departure can enter here synchronously. Workers signal frame exit before
    // releasing WDF objects, so cleanup never waits for the worker to join.
    AcquireSRWLockExclusive(&monCtx->swapLock);
    monCtx->departing = true;
    if (monCtx->chains.active) monCtx->chains.active->RequestStop();
    HANDLE cursorEvent = std::exchange(monCtx->cursorEvent, nullptr);
    ReleaseSRWLockExclusive(&monCtx->swapLock);
    if (cursorEvent) CloseHandle(cursorEvent);
}

VOID MistVddMonitorDestroy(_In_ WDFOBJECT monitorObject) {
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (monCtx && monCtx->chainsInitialized) {
        monCtx->chains.~MonitorSwapChains();
    }
}

static void ReapDepartedMonitorsOpLocked(MistDeviceContext* ctx) {
    auto* head = &ctx->departedMonitors;
    for (auto* entry = head->Flink; entry != head;) {
        auto* monCtx = CONTAINING_RECORD(entry, MistMonitorContext, departedLink);
        auto* current = entry;
        entry = entry->Flink;
        AcquireSRWLockExclusive(&monCtx->swapLock);
        ReapRetiredLocked(monCtx);
        const auto& active = monCtx->chains.active;
        const bool done = (!active || active->HasExited()) && !monCtx->chains.retired.front();
        ReleaseSRWLockExclusive(&monCtx->swapLock);
        if (done) {
            RemoveEntryList(current);
            WdfObjectDereference(monCtx->monitor);
        }
    }
}

// Caller MUST hold ctx->opLock (and MUST NOT hold ctx->stateLock)
static void DepartMonitorOpLocked(MistDeviceContext* ctx) {
    IDDCX_MONITOR monToDepart = nullptr;

    AcquireSRWLockExclusive(&ctx->stateLock);
    if (ctx->monitorActive && ctx->monitor) {
        monToDepart = ctx->monitor;
        ctx->monitor = nullptr;
        ctx->monitorActive = false;
        ctx->osAdapterLuid = {};
        ctx->osTargetId = 0;
        ctx->arrivedWidth = 0;
        ctx->arrivedHeight = 0;
        ctx->arrivedRefreshHz = 0;
        ctx->generation++;
    }
    ReleaseSRWLockExclusive(&ctx->stateLock);

    if (monToDepart) {
        auto* monCtx = GetMistMonitorContext(monToDepart);
        AcquireSRWLockExclusive(&monCtx->swapLock);
        monCtx->departing = true;
        if (monCtx->chains.active) monCtx->chains.active->RequestStop();
        ReleaseSRWLockExclusive(&monCtx->swapLock);
        // Transfer the device context's monitor reference to the reap list.
        InsertTailList(&ctx->departedMonitors, &monCtx->departedLink);
        (void)IddCxMonitorDeparture(monToDepart);
    }
}

static bool ModeListContains(const std::vector<ModeSpec>& modes, uint32_t w, uint32_t h, uint32_t hz) {
    for (const auto& m : modes) {
        if (m.width == w && m.height == h && m.refresh_hz == hz) {
            return true;
        }
    }
    return false;
}

// Caller MUST hold ctx->opLock (and MUST NOT hold ctx->stateLock)
static NTSTATUS ArriveOrUpdateMonitorOpLocked(
    MistDeviceContext* ctx,
    uint32_t reqW,
    uint32_t reqH,
    uint32_t reqHz,
    LUID preferredRenderLuid
) {
    IDDCX_ADAPTER adapter = nullptr;
    IDDCX_MONITOR existingMon = nullptr;
    bool alreadyActive = false;
    bool sameMode = false;
    uint32_t arrivedW = 0;
    uint32_t arrivedH = 0;
    uint32_t arrivedHz = 0;

    AcquireSRWLockExclusive(&ctx->stateLock);
    adapter = ctx->adapter;
    bool ready = ctx->adapterReady;
    alreadyActive = ctx->monitorActive && (ctx->monitor != nullptr);
    if (alreadyActive) {
        existingMon = ctx->monitor;
        WdfObjectReference(existingMon);
        arrivedW = ctx->arrivedWidth;
        arrivedH = ctx->arrivedHeight;
        arrivedHz = ctx->arrivedRefreshHz;
    }
    const bool sameRender = SameLuid(ctx->preferredRenderLuid, preferredRenderLuid);
    sameMode = alreadyActive &&
               sameRender &&
               (ctx->width == reqW) &&
               (ctx->height == reqH) &&
               (ctx->refreshHz == reqHz);
    ctx->lastPingTick = GetTickCount64();
    ReleaseSRWLockExclusive(&ctx->stateLock);

    if (!adapter || !ready) {
        if (existingMon) WdfObjectDereference(existingMon);
        return STATUS_DEVICE_NOT_READY;
    }

    if (sameMode) {
        if (existingMon) WdfObjectDereference(existingMon);
        return STATUS_SUCCESS;
    }

    // Fast path: if the requested mode is already covered by the arrived monitor's
    // description modes and render adapter has not changed, update target modes in-place.
    if (alreadyActive && existingMon) {
        if (sameRender) {
            auto initialModes = BuildModeList(arrivedW, arrivedH, arrivedHz);
            if (ModeListContains(initialModes, reqW, reqH, reqHz)) {
                auto updatedSpecs = BuildModeList(reqW, reqH, reqHz);
                std::vector<IDDCX_TARGET_MODE> targetModes;
                targetModes.reserve(updatedSpecs.size());
                for (const auto& m : updatedSpecs) {
                    targetModes.push_back(MakeTargetMode(m.width, m.height, m.refresh_hz));
                }
                IDARG_IN_UPDATEMODES updateIn{};
                updateIn.Reason = IDDCX_UPDATE_REASON_OTHER;
                updateIn.TargetModeCount = static_cast<UINT>(targetModes.size());
                updateIn.pTargetModes = targetModes.data();

                NTSTATUS updStatus = IddCxMonitorUpdateModes(existingMon, &updateIn);
                if (NT_SUCCESS(updStatus)) {
                    AcquireSRWLockExclusive(&ctx->stateLock);
                    ctx->width = reqW;
                    ctx->height = reqH;
                    ctx->refreshHz = reqHz;
                    ctx->generation++;
                    ctx->lastDiag = 0;
                    ctx->lastPingTick = GetTickCount64();
                    ReleaseSRWLockExclusive(&ctx->stateLock);
                    WdfObjectDereference(existingMon);
                    return STATUS_SUCCESS;
                }
            }
        }
        WdfObjectDereference(existingMon);
        existingMon = nullptr;

        DepartMonitorOpLocked(ctx);
        // Allow IddCx / PnP to finish tearing down ConnectorIndex 0 before re-arrival.
        Sleep(200);
    }

    // Apply (or reset to {0, 0} OS default) preferred render adapter before monitor creation.
    // This binds to the Session 1 primary display GPU and clears any prior WARP fallback.
    if (IDD_IS_FUNCTION_AVAILABLE(IddCxAdapterSetRenderAdapter)) {
        IDARG_IN_ADAPTERSETRENDERADAPTER setRender{};
        setRender.PreferredRenderAdapter = preferredRenderLuid;
        IddCxAdapterSetRenderAdapter(adapter, &setRender);
        MistLog(
            L"[MistVDD] preferred render adapter set to LUID=0x%X:%08X\n",
            static_cast<unsigned>(preferredRenderLuid.HighPart),
            static_cast<unsigned>(preferredRenderLuid.LowPart)
        );
    }

    AcquireSRWLockExclusive(&ctx->stateLock);
    ctx->width = reqW;
    ctx->height = reqH;
    ctx->refreshHz = reqHz;
    ctx->preferredRenderLuid = preferredRenderLuid;
    ctx->lastDiag = 0;
    ReleaseSRWLockExclusive(&ctx->stateLock);

    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, MistMonitorContext);
    attr.EvtCleanupCallback = MistVddMonitorCleanup;
    attr.EvtDestroyCallback = MistVddMonitorDestroy;

    auto edid = BuildEdid128(reqW, reqH, reqHz);

    IDDCX_MONITOR_INFO monInfo{};
    monInfo.Size = sizeof(IDDCX_MONITOR_INFO);
    // Must be a valid WDDM connector type (HDMI matches official Microsoft IddSampleDriver).
    monInfo.MonitorType = DISPLAYCONFIG_OUTPUT_TECHNOLOGY_HDMI;
    monInfo.ConnectorIndex = 0;
    monInfo.MonitorDescription.Size = sizeof(IDDCX_MONITOR_DESCRIPTION);
    monInfo.MonitorDescription.Type = IDDCX_MONITOR_DESCRIPTION_TYPE_EDID;
    monInfo.MonitorDescription.DataSize = static_cast<UINT>(edid.size());
    monInfo.MonitorDescription.pData = edid.data();
    monInfo.MonitorContainerId = kMistMonitorContainerId;

    IDARG_IN_MONITORCREATE createIn{};
    createIn.ObjectAttributes = &attr;
    createIn.pMonitorInfo = &monInfo;

    IDARG_OUT_MONITORCREATE createOut{};
    NTSTATUS status = IddCxMonitorCreate(adapter, &createIn, &createOut);
    if (!NT_SUCCESS(status)) {
        MistLog(L"[MistVDD] IddCxMonitorCreate failed: 0x%08X\n", static_cast<unsigned>(status));
        AcquireSRWLockExclusive(&ctx->stateLock);
        ctx->lastDiag = (1u << 28) | (static_cast<uint32_t>(status) & 0x0FFFFFFFu);
        ReleaseSRWLockExclusive(&ctx->stateLock);
        return status;
    }

    auto* monCtx = GetMistMonitorContext(createOut.MonitorObject);
    InitializeSRWLock(&monCtx->swapLock);
    monCtx->monitor = createOut.MonitorObject;
    monCtx->parentDevice = ctx->wdfDevice;
    monCtx->adapter = adapter;
    new (&monCtx->chains) MonitorSwapChains{};
    monCtx->chainsInitialized = true;

    IDARG_OUT_MONITORARRIVAL arrivalOut{};
    status = IddCxMonitorArrival(createOut.MonitorObject, &arrivalOut);
    if (!NT_SUCCESS(status)) {
        MistLog(L"[MistVDD] IddCxMonitorArrival failed: 0x%08X\n", static_cast<unsigned>(status));
        AcquireSRWLockExclusive(&ctx->stateLock);
        ctx->lastDiag = (2u << 28) | (static_cast<uint32_t>(status) & 0x0FFFFFFFu);
        ReleaseSRWLockExclusive(&ctx->stateLock);
        WdfObjectDelete(createOut.MonitorObject);
        return status;
    }

    // Enable hardware cursor plane so DWM keeps the cursor separate from the desktop
    // texture and DXGI Desktop Duplication reports PointerPosition.Visible cleanly.
    HANDLE cursorEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (cursorEvent) {
        IDARG_IN_SETUP_HWCURSOR cursorIn{};
        cursorIn.CursorInfo.Size = sizeof(IDDCX_CURSOR_CAPS);
        cursorIn.CursorInfo.ColorXorCursorSupport = IDDCX_XOR_CURSOR_SUPPORT_FULL;
        cursorIn.CursorInfo.AlphaCursorSupport = TRUE;
        cursorIn.CursorInfo.MaxX = 128;
        cursorIn.CursorInfo.MaxY = 128;
        cursorIn.hNewCursorDataAvailable = cursorEvent;

        NTSTATUS curSt = IddCxMonitorSetupHardwareCursor(createOut.MonitorObject, &cursorIn);
        if (NT_SUCCESS(curSt)) {
            AcquireSRWLockExclusive(&monCtx->swapLock);
            monCtx->cursorEvent = cursorEvent;
            ReleaseSRWLockExclusive(&monCtx->swapLock);
            MistLog(L"[MistVDD] hardware cursor plane enabled (128x128 alpha+xor)\n");
        } else {
            CloseHandle(cursorEvent);
            MistLog(L"[MistVDD] IddCxMonitorSetupHardwareCursor failed: 0x%08X (non-fatal)\n", static_cast<unsigned>(curSt));
        }
    }

    MistLog(
        L"[MistVDD] monitor arrived %ux%u@%uHz (OsTargetId=%u, LUID=0x%X:%08X)\n",
        reqW, reqH, reqHz, arrivalOut.OsTargetId,
        static_cast<unsigned>(arrivalOut.OsAdapterLuid.HighPart),
        static_cast<unsigned>(arrivalOut.OsAdapterLuid.LowPart)
    );

    WdfObjectReference(createOut.MonitorObject);
    AcquireSRWLockExclusive(&ctx->stateLock);
    ctx->monitor = createOut.MonitorObject;
    ctx->monitorActive = true;
    ctx->arrivedWidth = reqW;
    ctx->arrivedHeight = reqH;
    ctx->arrivedRefreshHz = reqHz;
    ctx->osAdapterLuid = arrivalOut.OsAdapterLuid;
    ctx->osTargetId = arrivalOut.OsTargetId;
    ctx->generation++;
    ctx->lastDiag = 0;
    ctx->lastPingTick = GetTickCount64();
    ReleaseSRWLockExclusive(&ctx->stateLock);

    return STATUS_SUCCESS;
}

// ============================================================================
// WDF & IddCx Callbacks
// ============================================================================

static void ClearResumeModeOpLocked(MistDeviceContext* ctx) {
    ctx->resumeW = ctx->resumeH = ctx->resumeHz = 0;
    ctx->resumeUntil = 0;
}

static void RestoreMonitorOpLocked(MistDeviceContext* ctx) {
    if (!ctx->resumeW) return;

    if (GetTickCount64() >= ctx->resumeUntil) {
        MistLog(L"[MistVDD] timed out restoring monitor after D0 entry\n");
        ClearResumeModeOpLocked(ctx);
        return;
    }

    AcquireSRWLockShared(&ctx->stateLock);
    const bool adapterReady = ctx->adapterReady;
    const LUID preferredRenderLuid = ctx->preferredRenderLuid;
    ReleaseSRWLockShared(&ctx->stateLock);
    if (adapterReady &&
        NT_SUCCESS(ArriveOrUpdateMonitorOpLocked(ctx, ctx->resumeW, ctx->resumeH, ctx->resumeHz, preferredRenderLuid))) {
        ClearResumeModeOpLocked(ctx);
    }
}

VOID MistVddWatchdogTimerFunc(_In_ WDFTIMER timer) {
    WDFDEVICE device = static_cast<WDFDEVICE>(WdfTimerGetParentObject(timer));
    auto* ctx = GetMistDeviceContext(device);
    if (!ctx) return;

    if (TryEnterCriticalSection(&ctx->opLock)) {
        ReapDepartedMonitorsOpLocked(ctx);
        if (ctx->inD0) {
            AcquireSRWLockShared(&ctx->stateLock);
            IDDCX_MONITOR monitor = ctx->monitor;
            const bool expired = monitor && GetTickCount64() - ctx->lastPingTick > kWatchdogTimeoutMs;
            ReleaseSRWLockShared(&ctx->stateLock);

            bool recoveryExhausted = false;
            if (monitor) {
                auto* monCtx = GetMistMonitorContext(monitor);
                AcquireSRWLockExclusive(&monCtx->swapLock);
                ReapRetiredLocked(monCtx);
                recoveryExhausted = monCtx->assignFailures >= kStopAfterFailures;
                ReleaseSRWLockExclusive(&monCtx->swapLock);
            }

            if (expired || recoveryExhausted) {
                ClearResumeModeOpLocked(ctx);
                DepartMonitorOpLocked(ctx);
            } else {
                RestoreMonitorOpLocked(ctx);
            }
        }
        LeaveCriticalSection(&ctx->opLock);
    }

    if (InterlockedCompareExchange(&ctx->watchdogRunning, 1, 1) == 1) {
        WdfTimerStart(timer, WDF_REL_TIMEOUT_IN_MS(kWatchdogPeriodMs));
    }
}

VOID MistVddDeviceIoControl(
    _In_ WDFDEVICE device,
    _In_ WDFREQUEST request,
    _In_ size_t outputBufferLength,
    _In_ size_t inputBufferLength,
    _In_ ULONG ioControlCode
) {
    auto* ctx = GetMistDeviceContext(device);
    if (!ctx) {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_STATE);
        return;
    }

    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytesWritten = 0;

    switch (ioControlCode) {
    case IOCTL_MIST_VDD_PING: {
        AcquireSRWLockExclusive(&ctx->stateLock);
        ctx->lastPingTick = GetTickCount64();
        MistVddStatus st{};
        FillStatusLocked(ctx, &st);
        ReleaseSRWLockExclusive(&ctx->stateLock);

        if (outputBufferLength >= sizeof(MistVddStatus)) {
            void* outBuf = nullptr;
            status = WdfRequestRetrieveOutputBuffer(request, sizeof(MistVddStatus), &outBuf, nullptr);
            if (NT_SUCCESS(status) && outBuf) {
                RtlCopyMemory(outBuf, &st, sizeof(st));
                bytesWritten = sizeof(st);
            }
        } else {
            status = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_MIST_VDD_SET_DISPLAY: {
        if (inputBufferLength < sizeof(MistVddDisplayReq)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        void* inBuf = nullptr;
        status = WdfRequestRetrieveInputBuffer(request, sizeof(MistVddDisplayReq), &inBuf, nullptr);
        if (!NT_SUCCESS(status) || !inBuf) {
            break;
        }

        MistVddDisplayReq req{};
        RtlCopyMemory(&req, inBuf, sizeof(req));

        EnterCriticalSection(&ctx->opLock);
        if ((req.flags & MIST_VDD_FLAG_ENABLE) == 0) {
            ClearResumeModeOpLocked(ctx);
            DepartMonitorOpLocked(ctx);
            status = STATUS_SUCCESS;
        } else if (!ctx->inD0) {
            status = STATUS_DEVICE_NOT_READY;
        } else {
            ClearResumeModeOpLocked(ctx);
            uint32_t w = ClampEven(req.width, 640, 3840);
            uint32_t h = ClampEven(req.height, 480, 2160);
            uint32_t hz = ClampU32(req.refresh_hz, 30, 240);
            LUID preferredRenderLuid{};
            if ((req.flags & MIST_VDD_FLAG_SET_RENDER_ADAPTER) != 0) {
                preferredRenderLuid.LowPart = req.reserved0;
                preferredRenderLuid.HighPart = req.reserved1;
            }
            status = ArriveOrUpdateMonitorOpLocked(ctx, w, h, hz, preferredRenderLuid);
        }

        MistVddStatus st{};
        AcquireSRWLockShared(&ctx->stateLock);
        FillStatusLocked(ctx, &st);
        ReleaseSRWLockShared(&ctx->stateLock);
        LeaveCriticalSection(&ctx->opLock);

        if (NT_SUCCESS(status) && outputBufferLength >= sizeof(MistVddStatus)) {
            void* outBuf = nullptr;
            NTSTATUS outSt = WdfRequestRetrieveOutputBuffer(request, sizeof(MistVddStatus), &outBuf, nullptr);
            if (NT_SUCCESS(outSt) && outBuf) {
                RtlCopyMemory(outBuf, &st, sizeof(st));
                bytesWritten = sizeof(st);
            }
        }
        break;
    }

    case IOCTL_MIST_VDD_REMOVE_ALL: {
        EnterCriticalSection(&ctx->opLock);
        ClearResumeModeOpLocked(ctx);
        DepartMonitorOpLocked(ctx);

        MistVddStatus st{};
        AcquireSRWLockShared(&ctx->stateLock);
        FillStatusLocked(ctx, &st);
        ReleaseSRWLockShared(&ctx->stateLock);
        LeaveCriticalSection(&ctx->opLock);

        status = STATUS_SUCCESS;
        if (outputBufferLength >= sizeof(MistVddStatus)) {
            void* outBuf = nullptr;
            NTSTATUS outSt = WdfRequestRetrieveOutputBuffer(request, sizeof(MistVddStatus), &outBuf, nullptr);
            if (NT_SUCCESS(outSt) && outBuf) {
                RtlCopyMemory(outBuf, &st, sizeof(st));
                bytesWritten = sizeof(st);
            }
        }
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfRequestCompleteWithInformation(request, status, bytesWritten);
}

NTSTATUS MistVddAdapterInitFinished(
    _In_ IDDCX_ADAPTER adapterObject,
    _In_ const IDARG_IN_ADAPTER_INIT_FINISHED* pInArgs
) {
    auto* adCtx = GetMistAdapterContext(adapterObject);
    if (adCtx && adCtx->parentDevice && NT_SUCCESS(pInArgs->AdapterInitStatus)) {
        // Leave PreferredRenderAdapter at OS/DWM default ({0, 0}) during Session 0 init.
        // The interactive-session Host supplies the active primary-display GPU LUID on
        // IOCTL_MIST_VDD_SET_DISPLAY so hybrid laptops stay on the iGPU and desktops stay on
        // the dGPU without relying on Session 0 DXGI output enumeration.
        auto* ctx = GetMistDeviceContext(adCtx->parentDevice);
        if (ctx) {
            AcquireSRWLockExclusive(&ctx->stateLock);
            ctx->adapterReady = true;
            ReleaseSRWLockExclusive(&ctx->stateLock);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS MistVddAdapterCommitModes(
    _In_ IDDCX_ADAPTER /*adapterObject*/,
    _In_ const IDARG_IN_COMMITMODES* /*pInArgs*/
) {
    return STATUS_SUCCESS;
}

NTSTATUS MistVddParseMonitorDescription(
    _In_ const IDARG_IN_PARSEMONITORDESCRIPTION* pInArgs,
    _Out_ IDARG_OUT_PARSEMONITORDESCRIPTION* pOutArgs
) {
    uint32_t w = 1920, h = 1080, hz = 120;
    if (pInArgs->MonitorDescription.pData && pInArgs->MonitorDescription.DataSize >= 128) {
        const auto* e = static_cast<const BYTE*>(pInArgs->MonitorDescription.pData);
        uint32_t parsedW = static_cast<uint32_t>(e[56]) | ((static_cast<uint32_t>(e[58]) & 0xF0u) << 4);
        uint32_t parsedH = static_cast<uint32_t>(e[59]) | ((static_cast<uint32_t>(e[61]) & 0xF0u) << 4);
        if (parsedW >= 640 && parsedW <= 3840 && parsedH >= 480 && parsedH <= 2160) {
            w = ClampEven(parsedW, 640, 3840);
            h = ClampEven(parsedH, 480, 2160);
        }
        if (e[14] == 0x53 && e[15] == 0x4D) {
            uint32_t parsedHz = static_cast<uint32_t>(e[12]) | (static_cast<uint32_t>(e[13]) << 8);
            hz = ClampU32(parsedHz, 30, 240);
        }
    }

    auto modes = BuildModeList(w, h, hz);
    pOutArgs->MonitorModeBufferOutputCount = static_cast<UINT>(modes.size());
    pOutArgs->PreferredMonitorModeIdx = 0;

    if (pInArgs->MonitorModeBufferInputCount == 0 || !pInArgs->pMonitorModes) {
        return STATUS_SUCCESS;
    }
    if (pInArgs->MonitorModeBufferInputCount < modes.size()) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < modes.size(); ++i) {
        pInArgs->pMonitorModes[i] = MakeMonitorMode(modes[i].width, modes[i].height, modes[i].refresh_hz);
    }
    return STATUS_SUCCESS;
}

NTSTATUS MistVddMonitorGetDefaultDescriptionModes(
    _In_ IDDCX_MONITOR monitorObject,
    _In_ const IDARG_IN_GETDEFAULTDESCRIPTIONMODES* pInArgs,
    _Out_ IDARG_OUT_GETDEFAULTDESCRIPTIONMODES* pOutArgs
) {
    uint32_t w = 1920, h = 1080, hz = 120;
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (monCtx && monCtx->parentDevice) {
        auto* devCtx = GetMistDeviceContext(monCtx->parentDevice);
        if (devCtx) {
            AcquireSRWLockShared(&devCtx->stateLock);
            w = devCtx->width;
            h = devCtx->height;
            hz = devCtx->refreshHz;
            ReleaseSRWLockShared(&devCtx->stateLock);
        }
    }

    auto modes = BuildModeList(w, h, hz);
    pOutArgs->DefaultMonitorModeBufferOutputCount = static_cast<UINT>(modes.size());
    pOutArgs->PreferredMonitorModeIdx = 0;

    if (pInArgs->DefaultMonitorModeBufferInputCount == 0 || !pInArgs->pDefaultMonitorModes) {
        return STATUS_SUCCESS;
    }
    if (pInArgs->DefaultMonitorModeBufferInputCount < modes.size()) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < modes.size(); ++i) {
        pInArgs->pDefaultMonitorModes[i] = MakeMonitorMode(modes[i].width, modes[i].height, modes[i].refresh_hz);
    }
    return STATUS_SUCCESS;
}

NTSTATUS MistVddMonitorQueryTargetModes(
    _In_ IDDCX_MONITOR monitorObject,
    _In_ const IDARG_IN_QUERYTARGETMODES* pInArgs,
    _Out_ IDARG_OUT_QUERYTARGETMODES* pOutArgs
) {
    uint32_t w = 1920, h = 1080, hz = 120;
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (monCtx && monCtx->parentDevice) {
        auto* devCtx = GetMistDeviceContext(monCtx->parentDevice);
        if (devCtx) {
            AcquireSRWLockShared(&devCtx->stateLock);
            w = devCtx->width;
            h = devCtx->height;
            hz = devCtx->refreshHz;
            ReleaseSRWLockShared(&devCtx->stateLock);
        }
    }

    auto modes = BuildModeList(w, h, hz);
    pOutArgs->TargetModeBufferOutputCount = static_cast<UINT>(modes.size());

    if (pInArgs->TargetModeBufferInputCount == 0 || !pInArgs->pTargetModes) {
        return STATUS_SUCCESS;
    }
    if (pInArgs->TargetModeBufferInputCount < modes.size()) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < modes.size(); ++i) {
        pInArgs->pTargetModes[i] = MakeTargetMode(modes[i].width, modes[i].height, modes[i].refresh_hz);
    }
    return STATUS_SUCCESS;
}

static void NoteAssignFailure(MistMonitorContext* monCtx, LUID failedLuid, HRESULT hr, bool renderFailure) {
    AcquireSRWLockExclusive(&monCtx->swapLock);
    const unsigned failures = monCtx->departing ? 0 : ++monCtx->assignFailures;
    ReleaseSRWLockExclusive(&monCtx->swapLock);

    if (failures == 0) return;
    MistLog(L"[MistVDD] swapchain startup failure %u: 0x%08X\n", failures, static_cast<unsigned>(hr));
    if (failures == kStopAfterFailures) {
        MistLog(L"[MistVDD] swapchain recovery exhausted; watchdog will remove the monitor\n");
    }
    if (!renderFailure || failures >= kStopAfterFailures ||
        !IDD_IS_FUNCTION_AVAILABLE(IddCxAdapterSetRenderAdapter)) return;

    LUID preferred{};
    const bool tryAlternateGpu = failures == 1 &&
        PickAlternateHardwareRenderAdapter(&preferred, failedLuid);
    if (!tryAlternateGpu) {
        if (failures < kWarpAfterFailures) return;
        ComPtr<IDXGIFactory4> factory;
        ComPtr<IDXGIAdapter> warp;
        DXGI_ADAPTER_DESC desc{};
        if (FAILED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))) ||
            FAILED(factory->EnumWarpAdapter(IID_PPV_ARGS(&warp))) ||
            FAILED(warp->GetDesc(&desc)) || SameLuid(desc.AdapterLuid, failedLuid)) return;
        preferred = desc.AdapterLuid;
    }

    IDARG_IN_ADAPTERSETRENDERADAPTER args{};
    args.PreferredRenderAdapter = preferred;
    IddCxAdapterSetRenderAdapter(monCtx->adapter, &args);
}

NTSTATUS MistVddMonitorAssignSwapChain(
    _In_ IDDCX_MONITOR monitorObject,
    _In_ const IDARG_IN_SETSWAPCHAIN* pInArgs
) {
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (!monCtx || !monCtx->chainsInitialized) return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;

    AcquireSRWLockExclusive(&monCtx->swapLock);
    ReapRetiredLocked(monCtx);
    const bool cannotAssign = monCtx->departing || monCtx->assignFailures >= kStopAfterFailures;
    const auto oldest = !cannotAssign && NeedsRetiredSlotLocked(monCtx)
        ? monCtx->chains.retired.front() : SwapChainPtr{};
    ReleaseSRWLockExclusive(&monCtx->swapLock);
    if (cannotAssign) return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;

    if (oldest) {
        oldest->WaitForFrameExit(1000);
        AcquireSRWLockExclusive(&monCtx->swapLock);
        ReapRetiredLocked(monCtx);
        const bool stillBlocked = monCtx->departing || monCtx->assignFailures >= kStopAfterFailures ||
            NeedsRetiredSlotLocked(monCtx);
        ReleaseSRWLockExclusive(&monCtx->swapLock);
        if (stillBlocked) return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;
    }

    SwapChainPtr processor;
    try {
        auto dev = std::make_shared<Direct3DDevice>(pInArgs->RenderAdapterLuid);
        const HRESULT hr = dev->Init();
        if (FAILED(hr)) {
            NoteAssignFailure(monCtx, pInArgs->RenderAdapterLuid, hr, true);
            return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;
        }
        processor = std::make_shared<SwapChainProcessor>(
            monitorObject, pInArgs->hSwapChain, std::move(dev), pInArgs->hNextSurfaceAvailable);
    } catch (const std::bad_alloc&) {
        NoteAssignFailure(monCtx, pInArgs->RenderAdapterLuid, E_OUTOFMEMORY, false);
        return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;
    }

    if (!processor->IsRunning()) {
        NoteAssignFailure(monCtx, pInArgs->RenderAdapterLuid, HRESULT_FROM_WIN32(processor->StartError()), false);
        return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;
    }

    AcquireSRWLockExclusive(&monCtx->swapLock);
    ReapRetiredLocked(monCtx);
    if (monCtx->departing || monCtx->assignFailures >= kStopAfterFailures ||
        NeedsRetiredSlotLocked(monCtx)) {
        ReleaseSRWLockExclusive(&monCtx->swapLock);
        return STATUS_GRAPHICS_INDIRECT_DISPLAY_ABANDON_SWAPCHAIN;
    }
    if (monCtx->chains.active) {
        monCtx->chains.active->RequestStop();
        ReapRetiredLocked(monCtx);
    }
    monCtx->chains.active = processor;
    monCtx->assignFailures = 0;
    processor->AcceptSwapChain();
    ReleaseSRWLockExclusive(&monCtx->swapLock);

    return STATUS_SUCCESS;
}

NTSTATUS MistVddMonitorUnassignSwapChain(_In_ IDDCX_MONITOR monitorObject) {
    auto* monCtx = GetMistMonitorContext(monitorObject);
    if (!monCtx || !monCtx->chainsInitialized) return STATUS_SUCCESS;

    AcquireSRWLockExclusive(&monCtx->swapLock);
    if (monCtx->departing) {
        // The departure path already signaled the worker and keeps its handle.
        ReleaseSRWLockExclusive(&monCtx->swapLock);
        return STATUS_SUCCESS;
    }
    const auto previous = monCtx->chains.active;
    if (previous) previous->RequestStop();
    ReapRetiredLocked(monCtx);
    ReleaseSRWLockExclusive(&monCtx->swapLock);
    if (previous) previous->WaitForFrameExit(1000);
    return STATUS_SUCCESS;
}

NTSTATUS MistVddDeviceD0Entry(
    _In_ WDFDEVICE device,
    _In_ WDF_POWER_DEVICE_STATE /*previousState*/
) {
    auto* ctx = GetMistDeviceContext(device);
    if (!ctx) return STATUS_SUCCESS;

    if (ctx->adapter == nullptr) {
        IDDCX_ADAPTER_CAPS caps{};
        caps.Size = sizeof(IDDCX_ADAPTER_CAPS);
        caps.Flags = IDDCX_ADAPTER_FLAGS_USE_SMALLEST_MODE;
        caps.MaxDisplayPipelineRate = 3840ULL * 2160ULL * 240ULL * 4ULL;
        caps.MaxMonitorsSupported = 1;
        caps.StaticDesktopReencodeFrameCount = 0;

        IDDCX_ENDPOINT_VERSION ver{};
        ver.Size = sizeof(IDDCX_ENDPOINT_VERSION);
        ver.MajorVer = 1;
        ver.MinorVer = 0;
        ver.Build = 6;
        ver.SKU = 0;

        caps.EndPointDiagnostics.Size = sizeof(IDDCX_ENDPOINT_DIAGNOSTIC_INFO);
        caps.EndPointDiagnostics.TransmissionType = IDDCX_TRANSMISSION_TYPE_WIRED_OTHER;
        caps.EndPointDiagnostics.pEndPointFriendlyName = L"MistStream Virtual Display";
        caps.EndPointDiagnostics.pEndPointModelName = L"MistVDD";
        caps.EndPointDiagnostics.pEndPointManufacturerName = L"MistStream";
        caps.EndPointDiagnostics.pHardwareVersion = &ver;
        caps.EndPointDiagnostics.pFirmwareVersion = &ver;
        caps.EndPointDiagnostics.GammaSupport = IDDCX_FEATURE_IMPLEMENTATION_NONE;

        WDF_OBJECT_ATTRIBUTES adapterAttr;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&adapterAttr, MistAdapterContext);
        adapterAttr.ParentObject = device;

        IDARG_IN_ADAPTER_INIT initIn{};
        initIn.WdfDevice = device;
        initIn.pCaps = &caps;
        initIn.ObjectAttributes = &adapterAttr;

        IDARG_OUT_ADAPTER_INIT initOut{};
        NTSTATUS status = IddCxAdapterInitAsync(&initIn, &initOut);
        if (!NT_SUCCESS(status)) {
            return status;
        }

        auto* adCtx = GetMistAdapterContext(initOut.AdapterObject);
        if (adCtx) {
            adCtx->parentDevice = device;
        }

        AcquireSRWLockExclusive(&ctx->stateLock);
        ctx->adapter = initOut.AdapterObject;
        ReleaseSRWLockExclusive(&ctx->stateLock);
    }

    EnterCriticalSection(&ctx->opLock);
    ctx->inD0 = true;
    if (ctx->resumeW) {
        ctx->resumeUntil = GetTickCount64() + kWatchdogTimeoutMs;
        RestoreMonitorOpLocked(ctx);
    }
    LeaveCriticalSection(&ctx->opLock);

    if (ctx->watchdogTimer) {
        InterlockedExchange(&ctx->watchdogRunning, 1);
        WdfTimerStart(ctx->watchdogTimer, WDF_REL_TIMEOUT_IN_MS(kWatchdogPeriodMs));
    }

    return STATUS_SUCCESS;
}

NTSTATUS MistVddDeviceD0Exit(
    _In_ WDFDEVICE device,
    _In_ WDF_POWER_DEVICE_STATE /*targetState*/
) {
    auto* ctx = GetMistDeviceContext(device);
    if (!ctx) return STATUS_SUCCESS;

    InterlockedExchange(&ctx->watchdogRunning, 0);
    if (ctx->watchdogTimer) {
        WdfTimerStop(ctx->watchdogTimer, TRUE);
    }

    // Save the active mode before departure. The worker finishes asynchronously.
    EnterCriticalSection(&ctx->opLock);
    ctx->inD0 = false;
    AcquireSRWLockShared(&ctx->stateLock);
    if (ctx->monitorActive) {
        if (GetTickCount64() - ctx->lastPingTick > kWatchdogTimeoutMs) {
            ClearResumeModeOpLocked(ctx);
        } else {
            ctx->resumeW = ctx->width;
            ctx->resumeH = ctx->height;
            ctx->resumeHz = ctx->refreshHz;
        }
    }
    ReleaseSRWLockShared(&ctx->stateLock);
    DepartMonitorOpLocked(ctx);
    LeaveCriticalSection(&ctx->opLock);

    return STATUS_SUCCESS;
}

VOID MistVddDeviceCleanup(_In_ WDFOBJECT deviceObject) {
    auto* ctx = GetMistDeviceContext(deviceObject);
    if (!ctx) return;

    InterlockedExchange(&ctx->watchdogRunning, 0);
    if (ctx->watchdogTimer) {
        WdfTimerStop(ctx->watchdogTimer, TRUE);
    }

    // Never call IddCxMonitorDeparture inside EvtCleanupCallback; monitor departure
    // already happened in D0Exit. Here we only ensure any residual swapchain is stopped.
    IDDCX_MONITOR residualMon = nullptr;
    AcquireSRWLockExclusive(&ctx->stateLock);
    residualMon = ctx->monitor;
    ctx->monitor = nullptr;
    ctx->monitorActive = false;
    ReleaseSRWLockExclusive(&ctx->stateLock);

    if (residualMon) {
        auto* monCtx = GetMistMonitorContext(residualMon);
        InsertTailList(&ctx->departedMonitors, &monCtx->departedLink);
    }
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (!IsListEmpty(&ctx->departedMonitors)) {
        auto* entry = RemoveHeadList(&ctx->departedMonitors);
        auto* monCtx = CONTAINING_RECORD(entry, MistMonitorContext, departedLink);
        const auto detached = DetachMonitorSwapChains(monCtx);
        if (detached.active) detached.active->Stop(deadline);
        for (const auto& retired : detached.retired) {
            if (retired) retired->Stop(deadline);
        }
        WdfObjectDereference(monCtx->monitor);
    }

    DeleteCriticalSection(&ctx->opLock);
}

NTSTATUS MistVddDeviceAdd(
    _In_ WDFDRIVER /*driver*/,
    _Inout_ PWDFDEVICE_INIT deviceInit
) {
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDeviceD0Entry = MistVddDeviceD0Entry;
    pnpCallbacks.EvtDeviceD0Exit = MistVddDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(deviceInit, &pnpCallbacks);

    IDD_CX_CLIENT_CONFIG iddConfig;
    IDD_CX_CLIENT_CONFIG_INIT(&iddConfig);
    iddConfig.EvtIddCxDeviceIoControl = MistVddDeviceIoControl;
    iddConfig.EvtIddCxParseMonitorDescription = MistVddParseMonitorDescription;
    iddConfig.EvtIddCxAdapterInitFinished = MistVddAdapterInitFinished;
    iddConfig.EvtIddCxAdapterCommitModes = MistVddAdapterCommitModes;
    iddConfig.EvtIddCxMonitorGetDefaultDescriptionModes = MistVddMonitorGetDefaultDescriptionModes;
    iddConfig.EvtIddCxMonitorQueryTargetModes = MistVddMonitorQueryTargetModes;
    iddConfig.EvtIddCxMonitorAssignSwapChain = MistVddMonitorAssignSwapChain;
    iddConfig.EvtIddCxMonitorUnassignSwapChain = MistVddMonitorUnassignSwapChain;

    NTSTATUS status = IddCxDeviceInitConfig(deviceInit, &iddConfig);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES devAttr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&devAttr, MistDeviceContext);
    devAttr.EvtCleanupCallback = MistVddDeviceCleanup;

    WDFDEVICE device = nullptr;
    status = WdfDeviceCreate(&deviceInit, &devAttr, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    auto* ctx = GetMistDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    InitializeCriticalSection(&ctx->opLock);
    InitializeListHead(&ctx->departedMonitors);
    InitializeSRWLock(&ctx->stateLock);
    ctx->wdfDevice = device;
    ctx->width = 1920;
    ctx->height = 1080;
    ctx->refreshHz = 120;
    ctx->lastPingTick = GetTickCount64();

    status = IddCxDeviceInitialize(device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_MIST_VDD, nullptr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // WDF forbids periodic timers at PASSIVE_LEVEL; use a one-shot timer re-armed in callback.
    WDF_TIMER_CONFIG timerCfg;
    WDF_TIMER_CONFIG_INIT(&timerCfg, MistVddWatchdogTimerFunc);
    timerCfg.AutomaticSerialization = FALSE;

    WDF_OBJECT_ATTRIBUTES timerAttr;
    WDF_OBJECT_ATTRIBUTES_INIT(&timerAttr);
    timerAttr.ParentObject = device;
    timerAttr.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfTimerCreate(&timerCfg, &timerAttr, &ctx->watchdogTimer);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
}

} // namespace

extern "C" NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT driverObject,
    _In_ PUNICODE_STRING registryPath
) {
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, MistVddDeviceAdd);

    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);

    return WdfDriverCreate(
        driverObject,
        registryPath,
        &attributes,
        &config,
        WDF_NO_HANDLE
    );
}
