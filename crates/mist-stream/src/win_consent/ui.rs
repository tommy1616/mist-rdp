use super::{
    ConsentRequest, EXIT_APPROVED_FULL, EXIT_APPROVED_VIEW_ONLY, EXIT_DENIED, EXIT_TIMEOUT,
};
use std::cell::RefCell;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{COLORREF, ERROR_SUCCESS, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForSystem, GetDpiForWindow,
    SetThreadDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN,
    VK_ESCAPE, VK_LEFT, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

const TIMER: usize = 1;
const FALLBACK_CORNER_RADIUS: i32 = 14;
const WM_MOUSELEAVE: u32 = 0x02a3;

const fn rgb(hex: u32) -> COLORREF {
    COLORREF(((hex & 0xff0000) >> 16) | (hex & 0x00ff00) | ((hex & 0xff) << 16))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ConsentPalette {
    is_dark: bool,
    background: COLORREF,
    surface: COLORREF,
    border: COLORREF,
    track: COLORREF,
    ink: COLORREF,
    secondary: COLORREF,
    accent: COLORREF,
    accent_hover: COLORREF,
    accent_pressed: COLORREF,
    mint: COLORREF,
    selected: COLORREF,
    hover_surface: COLORREF,
    close_hover: COLORREF,
    radio_border: COLORREF,
    radio_dot: COLORREF,
    badge_fill: COLORREF,
    badge_border: COLORREF,
    badge_glyph: COLORREF,
    badge_wave: COLORREF,
    warning: COLORREF,
    danger: COLORREF,
    deny_fill: COLORREF,
    deny_border: COLORREF,
    deny_hover_fill: COLORREF,
    deny_hover_border: COLORREF,
    deny_pressed_fill: COLORREF,
    allow_text: COLORREF,
    focus_on_allow: COLORREF,
    focus_on_other: COLORREF,
}

impl ConsentPalette {
    pub(super) const fn light() -> Self {
        Self {
            is_dark: false,
            background: rgb(0xf8fafc),
            surface: rgb(0xffffff),
            border: rgb(0xdce3e9),
            track: rgb(0xe2e8f0),
            ink: rgb(0x0f172a),
            secondary: rgb(0x64748b),
            accent: rgb(0x0f8e86),
            accent_hover: rgb(0x0b7871),
            accent_pressed: rgb(0x09655f),
            mint: rgb(0x39c5bb),
            selected: rgb(0xecf8f7),
            hover_surface: rgb(0xf4f7f9),
            close_hover: rgb(0xf1f5f9),
            radio_border: rgb(0x94a3b8),
            radio_dot: rgb(0xffffff),
            badge_fill: rgb(0x0f8e86),
            badge_border: rgb(0x0f8e86),
            badge_glyph: rgb(0xffffff),
            badge_wave: rgb(0x39c5bb),
            warning: rgb(0xc97d16),
            danger: rgb(0xd64545),
            deny_fill: rgb(0xffffff),
            deny_border: rgb(0xcbd5e1),
            deny_hover_fill: rgb(0xfef2f2),
            deny_hover_border: rgb(0xe5a0a0),
            deny_pressed_fill: rgb(0xfde2e2),
            allow_text: rgb(0xffffff),
            focus_on_allow: rgb(0xffffff),
            focus_on_other: rgb(0x09655f),
        }
    }

    pub(super) const fn dark() -> Self {
        Self {
            is_dark: true,
            background: rgb(0x151e28),
            surface: rgb(0x1d2835),
            border: rgb(0x2b394a),
            track: rgb(0x2a3746),
            ink: rgb(0xf1f5f9),
            secondary: rgb(0xa3b3c6),
            accent: rgb(0x2db4ab),
            accent_hover: rgb(0x42d4ca),
            accent_pressed: rgb(0x239991),
            mint: rgb(0x39c5bb),
            selected: rgb(0x19323b),
            hover_surface: rgb(0x233040),
            close_hover: rgb(0x233040),
            radio_border: rgb(0x64748b),
            radio_dot: rgb(0x051a1c),
            badge_fill: rgb(0x19323b),
            badge_border: rgb(0x2db4ab),
            badge_glyph: rgb(0xf1f5f9),
            badge_wave: rgb(0x45e2d2),
            warning: rgb(0xfbbf24),
            danger: rgb(0xf87171),
            deny_fill: rgb(0x212d3b),
            deny_border: rgb(0x5c343a),
            deny_hover_fill: rgb(0x35232a),
            deny_hover_border: rgb(0x94464d),
            deny_pressed_fill: rgb(0x42262e),
            allow_text: rgb(0x051a1c),
            focus_on_allow: rgb(0x051a1c),
            focus_on_other: rgb(0x5cead8),
        }
    }

    pub(super) fn detect_system() -> Self {
        if system_uses_dark_theme() {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

fn parse_apps_use_light_theme(value: Option<u32>) -> bool {
    matches!(value, Some(0))
}

fn system_uses_dark_theme() -> bool {
    let mut value = 1u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    let read = (status == ERROR_SUCCESS && size == std::mem::size_of::<u32>() as u32)
        .then_some(value);
    parse_apps_use_light_theme(read)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Control {
    Full,
    View,
    Deny,
    Allow,
    Close,
}

const CONTROLS: [Control; 5] = [
    Control::Full,
    Control::View,
    Control::Deny,
    Control::Allow,
    Control::Close,
];

struct ConsentLayout {
    dpi: u32,
    bounds: RECT,
    info: RECT,
    controls: [RECT; CONTROLS.len()],
    countdown: RECT,
    progress: RECT,
}

impl ConsentLayout {
    fn compute(dpi: u32) -> Self {
        let dpi = if dpi == 0 { 96 } else { dpi };
        let rect = |l, t, r, b| scaled_rect(dpi, l, t, r, b);
        Self {
            dpi,
            bounds: rect(0, 0, 448, 376),
            info: rect(20, 68, 428, 138),
            controls: [
                rect(20, 150, 428, 202),
                rect(20, 210, 428, 262),
                rect(224, 320, 310, 356),
                rect(318, 320, 428, 356),
                rect(396, 20, 428, 52),
            ],
            countdown: rect(20, 273, 428, 296),
            progress: rect(20, 300, 428, 305),
        }
    }

    fn px(&self, value: i32) -> i32 {
        scale(self.dpi, value)
    }

    fn rect(&self, l: i32, t: i32, r: i32, b: i32) -> RECT {
        scaled_rect(self.dpi, l, t, r, b)
    }

    fn control(&self, control: Control) -> RECT {
        self.controls[control as usize]
    }

    fn hit_test(&self, point: POINT) -> Option<Control> {
        CONTROLS
            .into_iter()
            .find(|&control| contains(self.control(control), point))
    }

    fn can_drag(&self, point: POINT) -> bool {
        contains(self.bounds, point)
            && self.hit_test(point).is_none()
            && ![self.info, self.countdown, self.progress]
                .into_iter()
                .any(|rect| contains(rect, point))
    }
}

fn scale(dpi: u32, value: i32) -> i32 {
    ((i64::from(value) * i64::from(dpi) + 48) / 96) as i32
}

fn scaled_rect(dpi: u32, left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left: scale(dpi, left),
        top: scale(dpi, top),
        right: scale(dpi, right),
        bottom: scale(dpi, bottom),
    }
}

fn contains(rect: RECT, point: POINT) -> bool {
    point.x >= rect.left && point.x < rect.right && point.y >= rect.top && point.y < rect.bottom
}

fn message_point(param: LPARAM) -> POINT {
    POINT {
        x: param.0 as i16 as i32,
        y: (param.0 >> 16) as i16 as i32,
    }
}

struct Interaction {
    mode: Control,
    focus: Control,
    hover: Option<Control>,
    pressed: Option<Control>,
}

impl Default for Interaction {
    fn default() -> Self {
        Self {
            mode: Control::Full,
            focus: Control::Allow,
            hover: None,
            pressed: None,
        }
    }
}

impl Interaction {
    fn activate(&mut self, control: Control) -> Option<i32> {
        match control {
            Control::Full | Control::View => {
                self.mode = control;
                None
            }
            Control::Deny | Control::Close => Some(EXIT_DENIED),
            Control::Allow => Some(if self.mode == Control::View {
                EXIT_APPROVED_VIEW_ONLY
            } else {
                EXIT_APPROVED_FULL
            }),
        }
    }

    fn mouse_down(&mut self, control: Control) {
        self.focus = control;
        self.hover = Some(control);
        self.pressed = Some(control);
    }

    fn mouse_up(&mut self, hit: Option<Control>) -> Option<i32> {
        self.hover = hit;
        let pressed = self.pressed.take();
        pressed
            .filter(|&control| Some(control) == hit)
            .and_then(|control| self.activate(control))
    }

    fn key(&mut self, key: u16, shift: bool, repeated: bool) -> Option<i32> {
        match key {
            0x31 | 0x32 => {
                self.mode = if key == 0x31 {
                    Control::Full
                } else {
                    Control::View
                };
                self.focus = self.mode;
            }
            key if [VK_UP.0, VK_DOWN.0, VK_LEFT.0, VK_RIGHT.0].contains(&key) && !repeated => {
                self.mode = if self.mode == Control::Full {
                    Control::View
                } else {
                    Control::Full
                };
                self.focus = self.mode;
            }
            key if key == VK_TAB.0 => {
                let offset = if shift { CONTROLS.len() - 1 } else { 1 };
                self.focus = CONTROLS[(self.focus as usize + offset) % CONTROLS.len()];
            }
            key if key == VK_SPACE.0 && !repeated => return self.activate(self.focus),
            key if key == VK_RETURN.0 && !repeated => {
                return self.activate(match self.focus {
                    Control::Deny | Control::Close => self.focus,
                    _ => Control::Allow,
                });
            }
            key if key == VK_ESCAPE.0 => return Some(EXIT_DENIED),
            _ => {}
        }
        None
    }

    fn is_pressed(&self, control: Control) -> bool {
        self.pressed == Some(control) && self.hover == Some(control)
    }
}

struct Countdown {
    seconds: u64,
    deadline: Instant,
}

impl Countdown {
    fn new(seconds: u32, start: Instant) -> Self {
        let seconds = u64::from(seconds.clamp(5, 120));
        Self {
            seconds,
            deadline: start + Duration::from_secs(seconds),
        }
    }

    fn frame(&self, now: Instant, width: i32, palette: &ConsentPalette) -> CountdownFrame {
        let remaining = self.deadline.saturating_duration_since(now);
        let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
        let fraction = (remaining.as_secs_f64() / self.seconds as f64).clamp(0.0, 1.0);
        let fill_width = (f64::from(width.max(0)) * fraction).round() as i32;
        let (text, fill) = match secs {
            0..=5 => (palette.danger, palette.danger),
            6..=10 => (palette.warning, palette.warning),
            _ => (palette.secondary, palette.mint),
        };
        CountdownFrame {
            secs,
            fill_width,
            text,
            fill,
        }
    }
}

#[derive(Clone, Copy)]
struct CountdownFrame {
    secs: u64,
    fill_width: i32,
    text: COLORREF,
    fill: COLORREF,
}

struct Dialog {
    req: ConsentRequest,
    palette: ConsentPalette,
    layout: ConsentLayout,
    input: Interaction,
    countdown: Countdown,
    painted_countdown: Option<CountdownFrame>,
    fonts: ConsentFonts,
    dwm_rounded: bool,
    keyboard_focus: bool,
    tracking_mouse: bool,
    result: i32,
}

impl Dialog {
    #[cfg(test)]
    fn new(req: ConsentRequest, dpi: u32, start: Instant) -> Self {
        Self::with_palette(req, dpi, start, ConsentPalette::detect_system())
    }

    fn with_palette(req: ConsentRequest, dpi: u32, start: Instant, palette: ConsentPalette) -> Self {
        let layout = ConsentLayout::compute(dpi);
        Self {
            countdown: Countdown::new(req.timeout_secs, start),
            req,
            palette,
            fonts: ConsentFonts::new(&layout),
            layout,
            input: Interaction::default(),
            painted_countdown: None,
            dwm_rounded: false,
            keyboard_focus: false,
            tracking_mouse: false,
            result: EXIT_DENIED,
        }
    }

    fn set_dpi(&mut self, dpi: u32) {
        let layout = ConsentLayout::compute(dpi);
        if layout.dpi != self.layout.dpi {
            self.fonts = ConsentFonts::new(&layout);
            self.layout = layout;
        }
    }

    fn key(&mut self, key: u16, shift: bool, repeated: bool) -> Option<i32> {
        if [
            VK_TAB.0, VK_UP.0, VK_DOWN.0, VK_LEFT.0, VK_RIGHT.0, 0x31, 0x32,
        ]
        .contains(&key)
        {
            self.keyboard_focus = true;
        }
        self.input.key(key, shift, repeated)
    }

    fn clear_keyboard_focus(&mut self) -> bool {
        std::mem::take(&mut self.keyboard_focus)
    }

    fn countdown_frame(&self, now: Instant) -> CountdownFrame {
        self.countdown.frame(
            now,
            self.layout.progress.right - self.layout.progress.left,
            &self.palette,
        )
    }

    fn countdown_needs_paint(&self, frame: CountdownFrame) -> bool {
        self.painted_countdown.is_none_or(|painted| {
            painted.secs != frame.secs || painted.fill_width != frame.fill_width
        })
    }

    fn complete(&mut self, code: i32) {
        self.result = if Instant::now() >= self.countdown.deadline {
            EXIT_TIMEOUT
        } else {
            code
        };
    }
}

thread_local! {
    static DIALOG: RefCell<Option<Dialog>> = const { RefCell::new(None) };
}

fn with_dialog<T>(f: impl FnOnce(&mut Dialog) -> T) -> Option<T> {
    DIALOG.with(|slot| slot.try_borrow_mut().ok()?.as_mut().map(f))
}

fn repaint(hwnd: HWND) {
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
    }
}

fn finish(hwnd: HWND, code: i32) {
    with_dialog(|dialog| dialog.complete(code));
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn enable_dwm_corners(hwnd: HWND, palette: &ConsentPalette) -> bool {
    unsafe {
        if palette.is_dark {
            let dark: i32 = 1;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark).cast(),
                std::mem::size_of_val(&dark) as u32,
            );
        }
        let corner = DWMWCP_ROUND;
        if DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner).cast(),
            std::mem::size_of_val(&corner) as u32,
        )
        .is_ok()
        {
            let border = palette.border;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border).cast(),
                std::mem::size_of_val(&border) as u32,
            );
            true
        } else {
            false
        }
    }
}

fn apply_fallback_region(hwnd: HWND, layout: &ConsentLayout) {
    let diameter = layout.px(FALLBACK_CORNER_RADIUS * 2);
    unsafe {
        let region = CreateRoundRectRgn(
            0,
            0,
            layout.bounds.right,
            layout.bounds.bottom,
            diameter,
            diameter,
        );
        // On success, the system owns the region for the lifetime of the window.
        if !region.is_invalid() && SetWindowRgn(hwnd, Some(region), true) == 0 {
            let _ = DeleteObject(region.into());
        }
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => unsafe {
            let mut paint = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut paint);
            with_dialog(|dialog| paint_window(hdc, dialog));
            let _ = EndPaint(hwnd, &paint);
        },
        WM_ERASEBKGND => return LRESULT(1),
        WM_DPICHANGED => {
            let dpi = (wp.0 & 0xffff) as u32;
            let layout = ConsentLayout::compute(dpi);
            let suggested = unsafe { *(lp.0 as *const RECT) };
            let use_fallback = with_dialog(|dialog| {
                dialog.set_dpi(dpi);
                !dialog.dwm_rounded
            })
            .unwrap_or(false);
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    suggested.left,
                    suggested.top,
                    layout.bounds.right,
                    layout.bounds.bottom,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            if use_fallback {
                apply_fallback_region(hwnd, &layout);
            }
            repaint(hwnd);
        }
        WM_NCHITTEST => {
            let mut point = message_point(lp);
            unsafe {
                let _ = ScreenToClient(hwnd, &mut point);
            }
            let drag = with_dialog(|dialog| dialog.layout.can_drag(point)).unwrap_or(false);
            return LRESULT(if drag {
                HTCAPTION as isize
            } else {
                HTCLIENT as isize
            });
        }
        WM_SETCURSOR => {
            let mut point = POINT::default();
            unsafe {
                let pointer = GetCursorPos(&mut point).is_ok()
                    && ScreenToClient(hwnd, &mut point).as_bool()
                    && with_dialog(|dialog| dialog.layout.hit_test(point).is_some())
                        .unwrap_or(false);
                if let Ok(cursor) = LoadCursorW(None, if pointer { IDC_HAND } else { IDC_ARROW }) {
                    SetCursor(Some(cursor));
                    return LRESULT(1);
                }
            }
        }
        WM_MOUSEMOVE => {
            let track = with_dialog(|dialog| {
                dialog.input.hover = dialog.layout.hit_test(message_point(lp));
                !dialog.tracking_mouse
            })
            .unwrap_or(false);
            if track {
                let mut mouse = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    ..Default::default()
                };
                let tracking = unsafe { TrackMouseEvent(&mut mouse).is_ok() };
                with_dialog(|dialog| dialog.tracking_mouse = tracking);
            }
            repaint(hwnd);
        }
        WM_MOUSELEAVE => {
            with_dialog(|dialog| {
                dialog.input.hover = None;
                dialog.tracking_mouse = false;
            });
            repaint(hwnd);
        }
        WM_LBUTTONDOWN => {
            let (pressed, cleared_focus) = with_dialog(|dialog| {
                let cleared_focus = dialog.clear_keyboard_focus();
                let hit = dialog.layout.hit_test(message_point(lp));
                if let Some(control) = hit {
                    dialog.input.mouse_down(control);
                }
                (hit.is_some(), cleared_focus)
            })
            .unwrap_or_default();
            if pressed {
                unsafe {
                    SetCapture(hwnd);
                }
            }
            if pressed || cleared_focus {
                repaint(hwnd);
            }
        }
        WM_LBUTTONUP => {
            let Some(code) = with_dialog(|dialog| {
                dialog.input.pressed?;
                let hit = dialog.layout.hit_test(message_point(lp));
                Some(dialog.input.mouse_up(hit))
            })
            .flatten() else {
                return LRESULT(0);
            };
            unsafe {
                let _ = ReleaseCapture();
            }
            if let Some(code) = code {
                finish(hwnd, code);
            } else {
                repaint(hwnd);
            }
        }
        WM_CAPTURECHANGED | WM_CANCELMODE => {
            with_dialog(|dialog| {
                dialog.input.pressed = None;
                dialog.input.hover = None;
            });
            repaint(hwnd);
            if msg == WM_CANCELMODE {
                unsafe {
                    return DefWindowProcW(hwnd, msg, wp, lp);
                }
            }
        }
        WM_NCLBUTTONDOWN | WM_KILLFOCUS => {
            if with_dialog(Dialog::clear_keyboard_focus) == Some(true) {
                repaint(hwnd);
            }
            unsafe {
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
        }
        WM_KEYDOWN => {
            let shift = unsafe { GetKeyState(VK_SHIFT.0.into()) } < 0;
            let repeated = lp.0 & (1 << 30) != 0;
            if let Some(code) =
                with_dialog(|dialog| dialog.key(wp.0 as u16, shift, repeated)).flatten()
            {
                finish(hwnd, code);
            } else {
                repaint(hwnd);
            }
        }
        WM_TIMER if wp.0 == TIMER => {
            if let Some((expired, needs_paint)) = with_dialog(|dialog| {
                let frame = dialog.countdown_frame(Instant::now());
                (frame.secs == 0, dialog.countdown_needs_paint(frame))
            }) {
                if expired {
                    finish(hwnd, EXIT_TIMEOUT);
                } else if needs_paint {
                    repaint(hwnd);
                }
            }
        }
        WM_CLOSE => finish(hwnd, EXIT_DENIED),
        WM_DESTROY => unsafe {
            let _ = KillTimer(Some(hwnd), TIMER);
            PostQuitMessage(0);
        },
        _ => unsafe {
            return DefWindowProcW(hwnd, msg, wp, lp);
        },
    }
    LRESULT(0)
}

pub(super) fn run(req: ConsentRequest) -> i32 {
    unsafe {
        let previous_dpi = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let result = show_dialog(req);
        if !previous_dpi.0.is_null() {
            let _ = SetThreadDpiAwarenessContext(previous_dpi);
        }
        result
    }
}

fn show_dialog(req: ConsentRequest) -> i32 {
    unsafe {
        let Ok(module) = GetModuleHandleW(None) else {
            return EXIT_DENIED;
        };
        let instance: HINSTANCE = module.into();
        let name = w!("MistRdpConsentDlgWnd");
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW,
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: name,
            ..Default::default()
        };
        let _ = RegisterClassExW(&class);
        let mut work_area = RECT::default();
        if SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&raw mut work_area).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_err()
        {
            work_area.right = GetSystemMetrics(SM_CXSCREEN);
            work_area.bottom = GetSystemMetrics(SM_CYSCREEN);
        }
        let center = |layout: &ConsentLayout| {
            (
                work_area.left
                    + ((work_area.right - work_area.left - layout.bounds.right) / 2).max(0),
                work_area.top
                    + ((work_area.bottom - work_area.top - layout.bounds.bottom) / 2).max(0),
            )
        };
        let initial = ConsentLayout::compute(GetDpiForSystem());
        let (x, y) = center(&initial);
        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_APPWINDOW,
            name,
            w!("MistRDP 遠端連線請求"),
            WS_POPUP | WS_CLIPCHILDREN,
            x,
            y,
            initial.bounds.right,
            initial.bounds.bottom,
            None,
            None,
            Some(instance),
            None,
        ) else {
            return EXIT_DENIED;
        };
        let dpi = GetDpiForWindow(hwnd);
        let layout = ConsentLayout::compute(dpi);
        let (x, y) = center(&layout);
        let _ = SetWindowPos(
            hwnd,
            None,
            x,
            y,
            layout.bounds.right,
            layout.bounds.bottom,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let palette = ConsentPalette::detect_system();
        let dwm_rounded = enable_dwm_corners(hwnd, &palette);
        if !dwm_rounded {
            apply_fallback_region(hwnd, &layout);
        }
        // A popup without a functioning timeout must never accept a connection.
        if SetTimer(Some(hwnd), TIMER, 50, None) == 0 {
            let _ = DestroyWindow(hwnd);
            let mut quit = MSG::default();
            let _ = PeekMessageW(&mut quit, None, WM_QUIT, WM_QUIT, PM_REMOVE);
            return EXIT_DENIED;
        }
        let mut dialog = Dialog::with_palette(req, dpi, Instant::now(), palette);
        dialog.dwm_rounded = dwm_rounded;
        DIALOG.with(|slot| *slot.borrow_mut() = Some(dialog));
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = SetForegroundWindow(hwnd);

        let mut message = MSG::default();
        let status = loop {
            let status = GetMessageW(&mut message, None, 0, 0).0;
            if status <= 0 {
                break status;
            }
            DispatchMessageW(&message);
        };
        if status < 0 && IsWindow(Some(hwnd)).as_bool() {
            let _ = DestroyWindow(hwnd);
        }
        DIALOG.with(|slot| {
            slot.borrow_mut()
                .take()
                .map_or(EXIT_DENIED, |dialog| dialog.result)
        })
    }
}

struct DibSurface {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    #[cfg(test)]
    pixels: *mut u8,
}

impl DibSurface {
    fn new(target: Option<HDC>, width: i32, height: i32) -> Option<Self> {
        unsafe {
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let dc = CreateCompatibleDC(target);
            if dc.is_invalid() {
                return None;
            }
            let mut pixels = std::ptr::null_mut();
            let Ok(bitmap) = CreateDIBSection(target, &info, DIB_RGB_COLORS, &mut pixels, None, 0)
            else {
                let _ = DeleteDC(dc);
                return None;
            };
            let previous = SelectObject(dc, bitmap.into());
            if pixels.is_null() || previous.is_invalid() {
                let _ = DeleteDC(dc);
                let _ = DeleteObject(bitmap.into());
                return None;
            }
            Some(Self {
                dc,
                bitmap,
                previous,
                #[cfg(test)]
                pixels: pixels.cast(),
            })
        }
    }
}

impl Drop for DibSurface {
    fn drop(&mut self) {
        unsafe {
            let _ = SelectObject(self.dc, self.previous);
            let _ = DeleteDC(self.dc);
            let _ = DeleteObject(self.bitmap.into());
        }
    }
}

fn paint_window(hdc: HDC, dialog: &mut Dialog) {
    if hdc.is_invalid() {
        return;
    }
    let width = dialog.layout.bounds.right;
    let height = dialog.layout.bounds.bottom;
    let frame = dialog.countdown_frame(Instant::now());
    dialog.painted_countdown = Some(frame);
    if let Some(buffer) = DibSurface::new(Some(hdc), width, height) {
        paint_consent_dc(buffer.dc, dialog, frame);
        unsafe {
            if BitBlt(hdc, 0, 0, width, height, Some(buffer.dc), 0, 0, SRCCOPY).is_ok() {
                return;
            }
        }
    }
    paint_consent_dc(hdc, dialog, frame);
}

struct Painter<'a> {
    dc: HDC,
    layout: &'a ConsentLayout,
}

impl Painter<'_> {
    fn rounded(&self, rect: RECT, radius: i32, fill: Option<COLORREF>, border: COLORREF) {
        self.rounded_with_stroke(rect, radius, fill, border, 1);
    }

    fn rounded_with_stroke(
        &self,
        rect: RECT,
        radius: i32,
        fill: Option<COLORREF>,
        border: COLORREF,
        stroke: i32,
    ) {
        let diameter = self
            .layout
            .px(radius * 2)
            .min(rect.right - rect.left)
            .min(rect.bottom - rect.top);
        unsafe {
            let brush = match fill {
                Some(color) => {
                    SetDCBrushColor(self.dc, color);
                    DC_BRUSH
                }
                None => NULL_BRUSH,
            };
            let old_brush = SelectObject(self.dc, GetStockObject(brush));
            self.with_pen(border, stroke, || {
                let _ = RoundRect(
                    self.dc,
                    rect.left,
                    rect.top,
                    rect.right,
                    rect.bottom,
                    diameter,
                    diameter,
                );
            });
            let _ = SelectObject(self.dc, old_brush);
        }
    }

    fn line(&self, points: &[(i32, i32)], color: COLORREF) {
        let points: Vec<_> = points
            .iter()
            .map(|&(x, y)| POINT {
                x: self.layout.px(x),
                y: self.layout.px(y),
            })
            .collect();
        self.with_pen(color, self.layout.px(2).max(1), || unsafe {
            let _ = Polyline(self.dc, &points);
        });
    }

    fn with_pen(&self, color: COLORREF, stroke: i32, draw: impl FnOnce()) {
        unsafe {
            let pen = if stroke > 1 {
                CreatePen(PS_SOLID, stroke, color)
            } else {
                HPEN::default()
            };
            let selected = if pen.is_invalid() {
                SetDCPenColor(self.dc, color);
                GetStockObject(DC_PEN)
            } else {
                pen.into()
            };
            let previous = SelectObject(self.dc, selected);
            draw();
            if !previous.is_invalid() {
                let _ = SelectObject(self.dc, previous);
            }
            if !pen.is_invalid() {
                let _ = DeleteObject(pen.into());
            }
        }
    }

    fn text(
        &self,
        text: &str,
        mut rect: RECT,
        font: HFONT,
        color: COLORREF,
        align: DRAW_TEXT_FORMAT,
    ) {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        unsafe {
            let old_font = SelectObject(self.dc, font.into());
            SetTextColor(self.dc, color);
            DrawTextW(
                self.dc,
                &mut wide,
                &mut rect,
                align | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
            if !old_font.is_invalid() {
                let _ = SelectObject(self.dc, old_font);
            }
        }
    }
}

struct ConsentFonts {
    title: HFONT,
    strong: HFONT,
    body: HFONT,
    mono: HFONT,
}

impl ConsentFonts {
    fn new(layout: &ConsentLayout) -> Self {
        let family = w!("Microsoft JhengHei UI");
        Self {
            title: create_font(layout, 20, FW_BOLD, family),
            strong: create_font(layout, 14, FW_BOLD, family),
            body: create_font(layout, 12, FW_NORMAL, family),
            mono: create_font(layout, 14, FW_NORMAL, w!("Consolas")),
        }
    }
}

impl Drop for ConsentFonts {
    fn drop(&mut self) {
        for font in [self.title, self.strong, self.body, self.mono] {
            if !font.is_invalid() {
                unsafe {
                    let _ = DeleteObject(font.into());
                }
            }
        }
    }
}

fn create_font(layout: &ConsentLayout, size: i32, weight: FONT_WEIGHT, family: PCWSTR) -> HFONT {
    unsafe {
        CreateFontW(
            -layout.px(size),
            0,
            0,
            0,
            weight.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            FF_DONTCARE.0 as u32,
            family,
        )
    }
}

fn paint_consent_dc(dc: HDC, dialog: &Dialog, frame: CountdownFrame) {
    let layout = &dialog.layout;
    let input = &dialog.input;
    let palette = &dialog.palette;
    let painter = Painter { dc, layout };
    let rect = |l, t, r, b| layout.rect(l, t, r, b);
    let ConsentFonts {
        title,
        strong,
        body,
        mono,
    } = dialog.fonts;
    let scaled_stroke = layout.px(2).max(1);
    unsafe {
        let brush = GetStockObject(DC_BRUSH);
        SetDCBrushColor(dc, palette.background);
        FillRect(dc, &layout.bounds, HBRUSH(brush.0));
        SetBkMode(dc, TRANSPARENT);
    }
    if !dialog.dwm_rounded {
        painter.rounded(layout.bounds, FALLBACK_CORNER_RADIUS, None, palette.border);
    }
    painter.rounded(
        rect(20, 20, 52, 52),
        8,
        Some(palette.badge_fill),
        palette.badge_border,
    );
    painter.rounded_with_stroke(
        rect(27, 27, 45, 40),
        2,
        None,
        palette.badge_glyph,
        scaled_stroke,
    );
    painter.line(&[(36, 39), (36, 45)], palette.badge_glyph);
    painter.line(&[(31, 45), (41, 45)], palette.badge_glyph);
    painter.line(&[(31, 35), (34, 32), (37, 35), (41, 31)], palette.badge_wave);
    painter.text(
        "遠端連線請求",
        rect(64, 14, 384, 42),
        title,
        palette.ink,
        DT_LEFT,
    );
    painter.text(
        "MistRDP 本機授權",
        rect(64, 42, 384, 58),
        body,
        palette.secondary,
        DT_LEFT,
    );

    let close = layout.control(Control::Close);
    if input.hover == Some(Control::Close) {
        let fill = if input.is_pressed(Control::Close) {
            palette.track
        } else {
            palette.close_hover
        };
        painter.rounded(close, 8, Some(fill), fill);
    }
    painter.line(&[(407, 31), (417, 41)], palette.secondary);
    painter.line(&[(417, 31), (407, 41)], palette.secondary);

    painter.rounded(layout.info, 10, Some(palette.surface), palette.border);
    painter.text(
        "來源裝置",
        rect(32, 76, 104, 101),
        body,
        palette.secondary,
        DT_LEFT,
    );
    painter.text(
        "來源 IP",
        rect(32, 105, 104, 130),
        body,
        palette.secondary,
        DT_LEFT,
    );
    let client = dialog.req.client_name.trim();
    let client = if client.is_empty() {
        "未知裝置"
    } else {
        client
    };
    painter.text(client, rect(110, 76, 416, 101), strong, palette.ink, DT_LEFT);
    painter.text(
        &dialog.req.peer_ip,
        rect(110, 105, 416, 130),
        mono,
        palette.ink,
        DT_LEFT,
    );

    for (control, top, label, description) in [
        (Control::Full, 150, "允許操作", "滑鼠、鍵盤與剪貼簿完整控制"),
        (
            Control::View,
            210,
            "僅觀看",
            "只顯示畫面，禁止滑鼠與鍵盤輸入",
        ),
    ] {
        let selected = input.mode == control;
        let (fill, border) = if selected {
            (palette.selected, palette.accent)
        } else if input.is_pressed(control) {
            (palette.track, palette.border)
        } else if input.hover == Some(control) {
            (palette.hover_surface, palette.border)
        } else {
            (palette.surface, palette.border)
        };
        painter.rounded_with_stroke(
            layout.control(control),
            10,
            Some(fill),
            border,
            if selected { scaled_stroke } else { 1 },
        );
        let (radio_fill, radio_border) = if selected {
            (palette.accent, palette.accent)
        } else {
            (palette.surface, palette.radio_border)
        };
        painter.rounded(
            rect(32, top + 17, 50, top + 35),
            9,
            Some(radio_fill),
            radio_border,
        );
        if selected {
            painter.rounded(
                rect(38, top + 23, 44, top + 29),
                3,
                Some(palette.radio_dot),
                palette.radio_dot,
            );
        }
        painter.text(
            label,
            rect(62, top + 5, 416, top + 27),
            strong,
            palette.ink,
            DT_LEFT,
        );
        painter.text(
            description,
            rect(62, top + 27, 416, top + 46),
            body,
            palette.secondary,
            DT_LEFT,
        );
    }

    let mut progress = layout.progress;
    painter.text(
        &format!("將在 {} 秒後自動拒絕此連線請求", frame.secs),
        layout.countdown,
        body,
        frame.text,
        DT_LEFT,
    );
    painter.rounded(progress, 3, Some(palette.track), palette.track);
    if frame.fill_width > 0 {
        progress.right = progress.left + frame.fill_width;
        painter.rounded(progress, 3, Some(frame.fill), frame.fill);
    }

    let (deny_fill, deny_border) = if input.is_pressed(Control::Deny) {
        (palette.deny_pressed_fill, palette.deny_hover_border)
    } else if input.hover == Some(Control::Deny) {
        (palette.deny_hover_fill, palette.deny_hover_border)
    } else {
        (palette.deny_fill, palette.deny_border)
    };
    let allow_fill = if input.is_pressed(Control::Allow) {
        palette.accent_pressed
    } else if input.hover == Some(Control::Allow) {
        palette.accent_hover
    } else {
        palette.accent
    };
    for (control, label, fill, border, color) in [
        (Control::Deny, "拒絕", deny_fill, deny_border, palette.danger),
        (
            Control::Allow,
            "允許連線",
            allow_fill,
            allow_fill,
            palette.allow_text,
        ),
    ] {
        let button = layout.control(control);
        painter.rounded(button, 8, Some(fill), border);
        painter.text(label, button, strong, color, DT_CENTER);
    }

    if dialog.keyboard_focus {
        let mut focus = layout.control(input.focus);
        let inset = layout.px(3);
        focus.left += inset;
        focus.top += inset;
        focus.right -= inset;
        focus.bottom -= inset;
        let color = if input.focus == Control::Allow {
            palette.focus_on_allow
        } else {
            palette.focus_on_other
        };
        painter.rounded(focus, 6, None, color);
    }
}

#[cfg(test)]
fn render_preview_rgba(dialog: &Dialog, now: Instant) -> Option<Vec<u8>> {
    let width = dialog.layout.bounds.right;
    let height = dialog.layout.bounds.bottom;
    let buffer = DibSurface::new(None, width, height)?;
    paint_consent_dc(buffer.dc, dialog, dialog.countdown_frame(now));
    // GDI produces BGRX. Every pixel has a painted background, so export opaque RGBA.
    unsafe {
        let _ = GdiFlush();
        let bytes = std::slice::from_raw_parts(buffer.pixels, (width * height * 4) as usize);
        Some(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .flat_map(|px| [px[2], px[1], px[0], 255])
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn center(rect: RECT) -> POINT {
        POINT {
            x: (rect.left + rect.right) / 2,
            y: (rect.top + rect.bottom) / 2,
        }
    }

    #[test]
    fn layout_scales_without_overlaps() {
        for dpi in [96, 120, 144, 192] {
            let layout = ConsentLayout::compute(dpi);
            assert_eq!(layout.bounds.right, 448 * dpi as i32 / 96);
            let rectangles = [layout.info, layout.countdown, layout.progress]
                .into_iter()
                .chain(layout.controls)
                .collect::<Vec<_>>();
            for (i, r) in rectangles.iter().enumerate() {
                assert!(
                    r.left > 0
                        && r.top > 0
                        && r.right < layout.bounds.right
                        && r.bottom < layout.bounds.bottom
                );
                assert!(r.right > r.left && r.bottom > r.top);
                for other in &rectangles[..i] {
                    assert!(
                        r.right <= other.left
                            || r.left >= other.right
                            || r.bottom <= other.top
                            || r.top >= other.bottom
                    );
                }
            }
            assert_eq!(
                layout.control(Control::Allow).bottom - layout.control(Control::Allow).top,
                36 * dpi as i32 / 96
            );
        }
    }

    #[test]
    fn hit_test_and_drag_exclude_controls() {
        let layout = ConsentLayout::compute(144);
        for control in CONTROLS {
            let rect = layout.control(control);
            assert_eq!(layout.hit_test(center(rect)), Some(control));
            assert!(!layout.can_drag(center(rect)));
            assert_eq!(
                layout.hit_test(POINT {
                    x: rect.right,
                    y: rect.top
                }),
                None
            );
        }
        assert_eq!(layout.hit_test(center(layout.info)), None);
        assert!(!layout.can_drag(center(layout.info)));
        assert!(layout.can_drag(POINT { x: 100, y: 24 }));
        assert!(!layout.can_drag(POINT { x: -1, y: 24 }));
    }

    #[test]
    fn keyboard_selection_focus_and_confirmation() {
        let mut input = Interaction::default();
        assert_eq!(
            input.key(VK_RETURN.0, false, false),
            Some(EXIT_APPROVED_FULL)
        );
        assert_eq!(input.key(VK_DOWN.0, false, false), None);
        assert_eq!(input.focus, Control::View);
        assert_eq!(
            input.key(VK_RETURN.0, false, false),
            Some(EXIT_APPROVED_VIEW_ONLY)
        );
        assert_eq!(input.key(VK_RETURN.0, false, true), None);
        input.key(VK_TAB.0, false, false);
        assert_eq!(input.focus, Control::Deny);
        assert_eq!(input.key(VK_RETURN.0, false, false), Some(EXIT_DENIED));
        input.key(VK_TAB.0, true, false);
        assert_eq!(input.focus, Control::View);
        input.key(0x31, false, false);
        assert_eq!(input.focus, Control::Full);
        input.key(VK_TAB.0, true, false);
        assert_eq!(input.focus, Control::Close);
        assert_eq!(input.key(VK_SPACE.0, false, false), Some(EXIT_DENIED));
        assert_eq!(input.key(VK_ESCAPE.0, false, false), Some(EXIT_DENIED));
        input.key(0x32, false, false);
        assert_eq!(input.mode, Control::View);
    }

    #[test]
    fn mouse_requires_press_and_release_on_same_control() {
        let mut input = Interaction::default();
        assert_eq!(input.mouse_up(Some(Control::Allow)), None);
        input.mouse_down(Control::Allow);
        assert_eq!(input.mouse_up(None), None);
        input.mouse_down(Control::Allow);
        assert_eq!(input.mouse_up(Some(Control::Deny)), None);
        assert_eq!(input.mode, Control::Full);
        input.mouse_down(Control::View);
        assert_eq!(input.mouse_up(Some(Control::View)), None);
        input.mouse_down(Control::Allow);
        assert_eq!(
            input.mouse_up(Some(Control::Allow)),
            Some(EXIT_APPROVED_VIEW_ONLY)
        );
        input.mouse_down(Control::Close);
        assert_eq!(input.mouse_up(Some(Control::Close)), Some(EXIT_DENIED));
    }

    #[test]
    fn countdown_uses_elapsed_time_and_clamped_progress() {
        let start = Instant::now();
        let light = ConsentPalette::light();
        let dark = ConsentPalette::dark();
        let countdown = Countdown::new(20, start);
        let before = countdown.frame(start - Duration::from_secs(1), 400, &light);
        assert_eq!((before.fill_width, before.fill), (400, light.mint));
        let warning = countdown.frame(start + Duration::from_secs(10), 400, &light);
        assert_eq!(
            (warning.secs, warning.fill_width, warning.text),
            (10, 200, light.warning)
        );
        let fraction = countdown.frame(start + Duration::from_millis(10_250), 400, &light);
        assert_eq!((fraction.secs, fraction.fill_width), (10, 195));
        let danger = countdown.frame(start + Duration::from_secs(15), 400, &dark);
        assert_eq!(
            (danger.secs, danger.fill_width, danger.fill),
            (5, 100, dark.danger)
        );
        let expired = countdown.frame(start + Duration::from_secs(25), 400, &light);
        assert_eq!((expired.secs, expired.fill_width), (0, 0));
        assert_eq!(Countdown::new(0, start).seconds, 5);
        assert_eq!(Countdown::new(200, start).seconds, 120);
        let mut dialog = Dialog::with_palette(
            sample_request(),
            96,
            start - Duration::from_secs(30),
            light,
        );
        dialog.complete(EXIT_APPROVED_FULL);
        assert_eq!(dialog.result, EXIT_TIMEOUT);
    }

    #[test]
    fn apps_use_light_theme_parsing_defaults_to_light() {
        assert!(parse_apps_use_light_theme(Some(0)));
        assert!(!parse_apps_use_light_theme(Some(1)));
        assert!(!parse_apps_use_light_theme(Some(2)));
        assert!(!parse_apps_use_light_theme(None));
        assert!(!ConsentPalette::light().is_dark);
        assert!(ConsentPalette::dark().is_dark);
    }

    fn sample_request() -> ConsentRequest {
        ConsentRequest {
            client_name: "客廳筆電 & 工作站".into(),
            peer_ip: "2001:db8::12".into(),
            timeout_secs: 20,
        }
    }

    #[test]
    fn keyboard_focus_indicator_follows_navigation() {
        let mut dialog = Dialog::new(sample_request(), 96, Instant::now());
        assert!(!dialog.keyboard_focus);
        dialog.key(VK_SPACE.0, false, false);
        assert!(!dialog.keyboard_focus);
        for key in [
            VK_TAB.0, VK_UP.0, VK_DOWN.0, VK_LEFT.0, VK_RIGHT.0, 0x31, 0x32,
        ] {
            dialog.key(key, false, false);
            assert!(dialog.clear_keyboard_focus());
            assert!(!dialog.keyboard_focus);
        }
    }

    #[test]
    fn countdown_repaints_only_when_visible_values_change() {
        let now = Instant::now();
        let mut dialog = Dialog::new(sample_request(), 96, now);
        let initial = dialog.countdown_frame(now);
        assert!(dialog.countdown_needs_paint(initial));
        dialog.painted_countdown = Some(initial);
        let unchanged = dialog.countdown_frame(now + Duration::from_millis(1));
        assert!(!dialog.countdown_needs_paint(unchanged));
        let narrowed = dialog.countdown_frame(now + Duration::from_millis(50));
        assert_eq!(narrowed.secs, initial.secs);
        assert!(dialog.countdown_needs_paint(narrowed));
        let one_second_later = dialog.countdown_frame(now + Duration::from_secs(1));
        dialog.painted_countdown = Some(CountdownFrame {
            secs: initial.secs,
            ..one_second_later
        });
        assert!(dialog.countdown_needs_paint(one_second_later));
    }

    #[test]
    fn offscreen_render_at_96_and_144_dpi() {
        let now = Instant::now();
        for dpi in [96, 144] {
            let mut dialog =
                Dialog::with_palette(sample_request(), dpi, now, ConsentPalette::light());
            dialog.dwm_rounded = true;
            let layout = &dialog.layout;
            let bounds = layout.bounds;
            let frame = render_preview_rgba(&dialog, now).expect("render consent preview");
            let pixel = |x, y| {
                let start = ((y * bounds.right + x) * 4) as usize;
                &frame[start..start + 4]
            };
            let contains_pixel = |rect: RECT, predicate: fn(&[u8]) -> bool| {
                (rect.top..rect.bottom)
                    .any(|y| (rect.left..rect.right).any(|x| predicate(pixel(x, y))))
            };
            let is_ink = |p: &[u8]| p[0] < 85 && p[1] < 95 && p[2] < 115 && p[3] == 255;
            let is_light = |p: &[u8]| p[0] > 195 && p[1] > 210 && p[2] > 210 && p[3] == 255;

            assert_eq!(frame.len(), (bounds.right * bounds.bottom * 4) as usize);
            assert_eq!(pixel(bounds.right / 2, 0), &[248, 250, 252, 255]);
            assert_eq!(pixel(5, layout.px(100)), &[248, 250, 252, 255]);
            assert_eq!(pixel(layout.px(24), layout.px(173)), &[236, 248, 247, 255]);
            assert_eq!(pixel(layout.px(330), layout.px(338)), &[15, 142, 134, 255]);
            assert!(
                contains_pixel(layout.rect(64, 14, 384, 42), is_ink),
                "title at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(110, 76, 416, 101), is_ink),
                "device name at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(110, 105, 416, 130), is_ink),
                "IP at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(330, 324, 416, 352), is_light),
                "allow label at {dpi} DPI"
            );

            if let Some(path) = std::env::var_os("MIST_CONSENT_DUMP_PNG") {
                let mut path = std::path::PathBuf::from(path);
                if dpi == 144 {
                    let mut name = path.file_stem().expect("preview filename").to_os_string();
                    name.push("-144.png");
                    path.set_file_name(name);
                }
                let file = std::fs::File::create(path).expect("create consent preview PNG");
                let mut encoder =
                    png::Encoder::new(file, bounds.right as u32, bounds.bottom as u32);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                encoder
                    .write_header()
                    .unwrap()
                    .write_image_data(&frame)
                    .unwrap();
            }
        }
    }

    #[test]
    fn offscreen_render_dark_palette_at_96_and_144_dpi() {
        let now = Instant::now();
        for dpi in [96, 144] {
            let mut dialog =
                Dialog::with_palette(sample_request(), dpi, now, ConsentPalette::dark());
            dialog.dwm_rounded = true;
            let layout = &dialog.layout;
            let bounds = layout.bounds;
            let frame = render_preview_rgba(&dialog, now).expect("render dark consent preview");
            let pixel = |x, y| {
                let start = ((y * bounds.right + x) * 4) as usize;
                &frame[start..start + 4]
            };
            let contains_pixel = |rect: RECT, predicate: fn(&[u8]) -> bool| {
                (rect.top..rect.bottom)
                    .any(|y| (rect.left..rect.right).any(|x| predicate(pixel(x, y))))
            };
            let is_light_ink = |p: &[u8]| p[0] > 180 && p[1] > 195 && p[2] > 210 && p[3] == 255;
            let is_dark_allow_ink = |p: &[u8]| p[0] < 45 && p[1] < 85 && p[2] < 85 && p[3] == 255;
            let is_danger_ink = |p: &[u8]| p[0] > 190 && p[1] < 140 && p[2] < 140 && p[3] == 255;

            assert_eq!(frame.len(), (bounds.right * bounds.bottom * 4) as usize);
            // #151E28 background
            assert_eq!(pixel(bounds.right / 2, 0), &[21, 30, 40, 255]);
            assert_eq!(pixel(5, layout.px(100)), &[21, 30, 40, 255]);
            // #1D2835 info card surface
            assert_eq!(pixel(layout.px(24), layout.px(74)), &[29, 40, 53, 255]);
            // #19323B selected option card fill
            assert_eq!(pixel(layout.px(24), layout.px(173)), &[25, 50, 59, 255]);
            // #2DB4AB allow button fill
            assert_eq!(pixel(layout.px(330), layout.px(338)), &[45, 180, 171, 255]);
            assert!(
                contains_pixel(layout.rect(64, 14, 384, 42), is_light_ink),
                "dark title at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(110, 76, 416, 101), is_light_ink),
                "dark device name at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(110, 105, 416, 130), is_light_ink),
                "dark IP at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(330, 324, 416, 352), is_dark_allow_ink),
                "dark allow label at {dpi} DPI"
            );
            assert!(
                contains_pixel(layout.rect(236, 324, 298, 352), is_danger_ink),
                "dark deny label at {dpi} DPI"
            );

            if let Some(path) = std::env::var_os("MIST_CONSENT_DARK_DUMP_PNG") {
                let mut path = std::path::PathBuf::from(path);
                if dpi == 144 {
                    let mut name = path.file_stem().expect("preview filename").to_os_string();
                    name.push("-144.png");
                    path.set_file_name(name);
                }
                let file = std::fs::File::create(path).expect("create dark consent preview PNG");
                let mut encoder =
                    png::Encoder::new(file, bounds.right as u32, bounds.bottom as u32);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                encoder
                    .write_header()
                    .unwrap()
                    .write_image_data(&frame)
                    .unwrap();
            }
        }
    }
}
