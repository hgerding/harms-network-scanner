//! How the window looks: colours, smooth rounded shapes, and the parts of Windows' own controls that this
//! program draws itself. The controls stay Windows' own, so the keyboard and screen readers work as always.
//!
//! With a high-contrast theme every colour here becomes one of the colours that the person chose. When Windows is
//! set to dark, it becomes its part in the dark colours of version 1.

use std::cell::{Cell, RefCell};
use std::ptr::{null, null_mut};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Graphics::GdiPlus::*;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, IsWindowEnabled};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::win::{Control, Paper, wide};

/// Colours are written as people know them from the web. Windows wants them backwards.
const fn rgb(web: u32) -> COLORREF {
    (web >> 16) | (web & 0xFF00) | (web & 0xFF) << 16
}

/// Behind the cards, and inside fields.
pub const PAGE: COLORREF = rgb(0xF4F6F5);
/// The cards.
pub const WHITE: COLORREF = rgb(0xFFFFFF);
pub const HOVER: COLORREF = rgb(0xE8EFED);
pub const LINE: COLORREF = rgb(0xD5DCDA);
/// Between devices.
pub const DIVIDER: COLORREF = rgb(0xAAB7B4);
pub const TEXT: COLORREF = rgb(0x17211F);
pub const MUTED: COLORREF = rgb(0x5B6966);
/// For text. The same green as `ACCENT` to the eye, but another colour in a high-contrast theme.
pub const GOOD: COLORREF = rgb(0x0B6B5E);
pub const BAD: COLORREF = rgb(0xA92D22);
pub const BAD_LINE: COLORREF = rgb(0xE3B5B0);
/// Filled areas, with `ON_ACCENT` for the text on them.
pub const ACCENT: COLORREF = rgb(0x0B6B5D);
pub const ACCENT_HOT: COLORREF = rgb(0x0D7C6C);
pub const STOP: COLORREF = rgb(0xA92D23);
pub const STOP_HOT: COLORREF = rgb(0xBE3529);
pub const ON_ACCENT: COLORREF = rgb(0xFFFFFE);
/// What cannot be used at the moment.
pub const FAINT: COLORREF = rgb(0x9CA8A5);
pub const FAINT_LINE: COLORREF = rgb(0xE3E8E6);

static HIGH_CONTRAST: AtomicBool = AtomicBool::new(false);
static DARK: AtomicBool = AtomicBool::new(false);

/// Asks Windows for the theme, at the start and when the person changes it.
pub fn read_theme() {
    let mut contrast = HIGHCONTRASTW { cbSize: size_of::<HIGHCONTRASTW>() as u32, ..Default::default() };
    // SAFETY: the struct is live and its size is given twice, as Windows wants.
    unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, contrast.cbSize, (&raw mut contrast).cast(), 0) };
    HIGH_CONTRAST.store(contrast.dwFlags & HCF_HIGHCONTRASTON != 0, Ordering::Relaxed);
    let light = number_in(HKEY_CURRENT_USER, THEMES, "AppsUseLightTheme");
    DARK.store(light == Some(0) && !high_contrast(), Ordering::Relaxed);
}

/// Where Windows keeps the choice between light and dark for programs.
const THEMES: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

fn number_in(root: HKEY, key: &str, name: &str) -> Option<u32> {
    let (mut value, mut size) = (0u32, 4u32);
    let place = (&raw mut value).cast();
    // SAFETY: the texts end with a zero, and the value has room for the four bytes that are asked for.
    let failed = unsafe {
        RegGetValueW(root, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_REG_DWORD, null_mut(), place, &mut size)
    };
    (failed == 0).then_some(value)
}

/// The build number of Windows, such as 19045.
fn windows_build() -> u32 {
    let (mut text, mut size) = ([0u16; 16], 32u32);
    let (key, name) = (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber");
    let place = text.as_mut_ptr().cast();
    // SAFETY: the texts end with a zero, and `size` is the room in `text` in bytes.
    let failed = unsafe {
        let (key, name) = (wide(key), wide(name));
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, null_mut(), place, &mut size)
    };
    let length = text.iter().position(|unit| *unit == 0).unwrap_or(text.len());
    if failed == 0 { String::from_utf16_lossy(&text[..length]).parse().unwrap_or(0) } else { 0 }
}

/// Tells Windows that this program knows dark colours, for the parts that Windows draws: menus and scroll bars.
/// Microsoft does not document this, though many programs use it. Without it those parts stay light.
fn allow_dark() {
    // The first Windows where the two functions have these numbers and arguments.
    const FIRST_BUILD: u32 = 18362;
    const SET_PREFERRED_APP_MODE: usize = 135;
    const FLUSH_MENU_THEMES: usize = 136;
    const FOLLOW_WINDOWS: i32 = 1;
    if windows_build() < FIRST_BUILD {
        return;
    }
    // SAFETY: loaded from the system folder only and never freed. The numbers stand for functions of these types
    // since the build above, and one that is missing is not called.
    unsafe {
        let library = LoadLibraryExW(wide("uxtheme.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if library.is_null() {
            return;
        }
        type AnyFunction = unsafe extern "system" fn() -> isize;
        if let Some(function) = GetProcAddress(library, SET_PREFERRED_APP_MODE as *const u8) {
            std::mem::transmute::<AnyFunction, unsafe extern "system" fn(i32) -> i32>(function)(FOLLOW_WINDOWS);
        }
        if let Some(function) = GetProcAddress(library, FLUSH_MENU_THEMES as *const u8) {
            std::mem::transmute::<AnyFunction, unsafe extern "system" fn()>(function)();
        }
    }
}

/// Gives the window and everything in it the colours of the theme, also the parts that Windows draws itself.
pub fn use_theme(window: Control) {
    allow_dark();
    let dark = i32::from(DARK.load(Ordering::Relaxed));
    // SAFETY: the value lives during the call and its size is given. An older Windows refuses it, which only
    // leaves the title bar light. The function below has the right signature and is done when the call returns.
    unsafe {
        let place = (&raw const dark).cast();
        DwmSetWindowAttribute(window.0, DWMWA_USE_IMMERSIVE_DARK_MODE as u32, place, size_of::<i32>() as u32);
        EnumChildWindows(window.0, Some(use_theme_in), 0);
        RedrawWindow(window.0, null(), null_mut(), RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
    }
}

unsafe extern "system" fn use_theme_in(window: HWND, _: LPARAM) -> i32 {
    let control = Control(window);
    let name = wide(if DARK.load(Ordering::Relaxed) { "DarkMode_Explorer" } else { "Explorer" });
    // SAFETY: the text ends with a zero and outlives the calls, and the struct is live.
    unsafe {
        match class_of(control).to_ascii_lowercase().as_str() {
            // Drawn by this program.
            "button" | "static" | "sysheader32" => return 1,
            "combobox" => {
                let mut parts = COMBOBOXINFO { cbSize: size_of::<COMBOBOXINFO>() as u32, ..std::mem::zeroed() };
                if GetComboBoxInfo(window, &mut parts) != 0 {
                    SetWindowTheme(parts.hwndList, name.as_ptr(), null());
                }
                return 1;
            }
            _ => {}
        }
        SetWindowTheme(window, name.as_ptr(), null());
    }
    if class_of(control).eq_ignore_ascii_case("syslistview32") {
        control.send(LVM_SETBKCOLOR, 0, shade(WHITE) as LPARAM);
        control.send(LVM_SETTEXTBKCOLOR, 0, shade(WHITE) as LPARAM);
        control.send(LVM_SETTEXTCOLOR, 0, shade(TEXT) as LPARAM);
    }
    1
}

pub fn high_contrast() -> bool {
    HIGH_CONTRAST.load(Ordering::Relaxed)
}

/// The colour to draw with: the one asked for, or its part in a dark or a high-contrast theme.
pub fn shade(color: COLORREF) -> COLORREF {
    if DARK.load(Ordering::Relaxed) {
        return match color {
            PAGE => rgb(0x111716),
            WHITE => rgb(0x19211F),
            HOVER => rgb(0x22302C),
            LINE => rgb(0x2F3B38),
            DIVIDER => rgb(0x54645F),
            TEXT => rgb(0xE4EBE9),
            MUTED => rgb(0x9AAAA6),
            GOOD | ACCENT => rgb(0x5CC7B2),
            ACCENT_HOT => rgb(0x72D5C2),
            BAD | STOP => rgb(0xF28B7F),
            STOP_HOT => rgb(0xF7A197),
            BAD_LINE => rgb(0x6E3D37),
            ON_ACCENT => rgb(0x08211C),
            FAINT => rgb(0x66756F),
            FAINT_LINE => rgb(0x26312E),
            other => other,
        };
    }
    if !high_contrast() {
        return color;
    }
    let part = match color {
        PAGE | WHITE | HOVER => COLOR_WINDOW,
        ACCENT | ACCENT_HOT | STOP | STOP_HOT => COLOR_HIGHLIGHT,
        ON_ACCENT => COLOR_HIGHLIGHTTEXT,
        FAINT | FAINT_LINE => COLOR_GRAYTEXT,
        _ => COLOR_WINDOWTEXT,
    };
    // SAFETY: a plain question.
    unsafe { GetSysColor(part) }
}

/// Shapes with smooth edges, drawn by GDI+, which is part of Windows.
struct Smooth {
    graphics: *mut GpGraphics,
}

impl Smooth {
    fn on(hdc: HDC) -> Self {
        static START: Once = Once::new();
        // SAFETY: started once and used until the program ends. When it cannot start, `graphics` stays null, and
        // GDI+ answers every call with an error and draws nothing.
        unsafe {
            START.call_once(|| {
                let input = GdiplusStartupInput { GdiplusVersion: 1, ..Default::default() };
                let mut token = 0;
                GdiplusStartup(&mut token, &input, null_mut());
            });
            let mut graphics = null_mut();
            GdipCreateFromHDC(hdc, &mut graphics);
            GdipSetSmoothingMode(graphics, SmoothingModeAntiAlias);
            Self { graphics }
        }
    }

    fn color(color: COLORREF) -> u32 {
        0xFF00_0000 | rgb(shade(color))
    }

    fn round(&self, area: &RECT, radius: i32, inside: COLORREF, edge: COLORREF, thick: i32) {
        // The line runs through the middle of its points.
        let inset = thick / 2;
        let (x, y) = (area.left + inset, area.top + inset);
        let (width, height) = (area.right - area.left - 1 - 2 * inset, area.bottom - area.top - 1 - 2 * inset);
        let d = (2 * radius).min(width).min(height).max(1);
        // SAFETY: everything made here is freed here, in the same call.
        unsafe {
            let (mut path, mut brush, mut pen) = (null_mut(), null_mut(), null_mut());
            GdipCreatePath(FillModeAlternate, &mut path);
            GdipAddPathArcI(path, x, y, d, d, 180.0, 90.0);
            GdipAddPathArcI(path, x + width - d, y, d, d, 270.0, 90.0);
            GdipAddPathArcI(path, x + width - d, y + height - d, d, d, 0.0, 90.0);
            GdipAddPathArcI(path, x, y + height - d, d, d, 90.0, 90.0);
            GdipClosePathFigure(path);
            GdipCreateSolidFill(Self::color(inside), &mut brush);
            GdipFillPath(self.graphics, brush.cast(), path);
            GdipCreatePen1(Self::color(edge), thick as f32, UnitPixel, &mut pen);
            GdipDrawPath(self.graphics, pen, path);
            GdipDeletePen(pen);
            GdipDeleteBrush(brush.cast());
            GdipDeletePath(path);
        }
    }

    fn line(&self, points: &[(i32, i32)], color: COLORREF, thick: f32) {
        let points: Vec<Point> = points.iter().map(|(x, y)| Point { X: *x, Y: *y }).collect();
        // SAFETY: the points outlive the call, and the pen is freed.
        unsafe {
            let mut pen = null_mut();
            GdipCreatePen1(Self::color(color), thick, UnitPixel, &mut pen);
            GdipDrawLinesI(self.graphics, pen, points.as_ptr(), points.len() as i32);
            GdipDeletePen(pen);
        }
    }
}

impl Drop for Smooth {
    fn drop(&mut self) {
        // SAFETY: made by `on`, freed once.
        unsafe { GdipDeleteGraphics(self.graphics) };
    }
}

impl Paper {
    /// A rounded box with a thin line around it.
    pub fn round(&self, area: &RECT, radius: i32, inside: COLORREF, edge: COLORREF) {
        Smooth::on(self.hdc).round(area, radius, inside, edge, 1);
    }

    /// The same for what has the keyboard, with a thicker line.
    pub fn round_focus(&self, area: &RECT, radius: i32, inside: COLORREF, edge: COLORREF, thick: i32) {
        Smooth::on(self.hdc).round(area, radius, inside, edge, thick.max(2));
    }

    /// A small filled triangle, pointing down for what is open and to the right for what is closed.
    pub fn pointer(&self, x: i32, y: i32, size: i32, down: bool, color: COLORREF) {
        // Lines of one pixel, because a font may lack the sign.
        for step in 0..=size {
            let reach = size - step;
            let area = if down {
                RECT {
                    left: x - reach,
                    right: x + reach + 1,
                    top: y - size / 2 + step,
                    bottom: y - size / 2 + step + 1,
                }
            } else {
                RECT {
                    left: x - size / 2 + step,
                    right: x - size / 2 + step + 1,
                    top: y - reach,
                    bottom: y + reach + 1,
                }
            };
            self.fill(&area, color);
        }
    }

    /// A check box.
    pub fn tick(&self, area: &RECT, checked: bool, line: COLORREF) {
        let size = area.right - area.left;
        if checked {
            self.round(area, size / 5, ACCENT, ACCENT);
            let at = |x: i32, y: i32| (area.left + size * x / 15, area.top + size * y / 15);
            Smooth::on(self.hdc).line(&[at(3, 7), at(6, 10), at(11, 4)], ON_ACCENT, size as f32 / 7.5);
        } else {
            self.round(area, size / 5, PAGE, line);
        }
    }

    fn arrow(&self, middle: (i32, i32), size: i32, down: bool, color: COLORREF) {
        let (x, y) = middle;
        let (ends, tip) = if down { (y - size / 2, y + size / 2) } else { (y + size / 2, y - size / 2) };
        let points = [(x - size, ends), (x, tip), (x + size, ends)];
        Smooth::on(self.hdc).line(&points, color, (size as f32 / 3.0).max(1.2));
    }
}

fn font_of(control: Control) -> HFONT {
    control.send(WM_GETFONT, 0, 0) as HFONT
}

pub fn class_of(control: Control) -> String {
    let mut name = [0u16; 32];
    // SAFETY: the buffer has the length passed.
    let length = unsafe { GetClassNameW(control.0, name.as_mut_ptr(), name.len() as i32) }.max(0) as usize;
    String::from_utf16_lossy(&name[..length])
}

fn style_of(control: Control) -> u32 {
    // SAFETY: takes any handle.
    unsafe { GetWindowLongW(control.0, GWL_STYLE) as u32 }
}

thread_local! {
    /// The boxes around the text fields, on the page that a field stands on. The page draws them.
    static FRAMES: RefCell<Vec<(Control, RECT)>> = const { RefCell::new(Vec::new()) };
    static SURFACES: RefCell<Vec<(Control, Surface)>> = const { RefCell::new(Vec::new()) };
    static FOCUSED: Cell<HWND> = const { Cell::new(null_mut()) };
}

pub fn is_field(control: Control) -> bool {
    class_of(control).eq_ignore_ascii_case("edit")
}

/// Puts a text field inside a rounded box of this size.
pub fn place_in_frame(control: Control, frame: RECT) {
    let px = |units: i32| units * control.dpi() / 96;
    let (width, height) = (frame.right - frame.left, frame.bottom - frame.top);
    if style_of(control) & ES_MULTILINE as u32 != 0 {
        control.place(frame.left + px(8), frame.top + px(5), width - px(8) - px(3), height - px(10));
    } else {
        let line = control.line_height().min(height - 2);
        control.place(frame.left + px(8), frame.top + (height - line) / 2, width - px(16), line);
    }
    let same = |a: &RECT, b: &RECT| (a.left, a.top, a.right, a.bottom) == (b.left, b.top, b.right, b.bottom);
    let moved = FRAMES.with_borrow_mut(|frames| {
        if frames.iter().any(|(other, area)| *other == control && same(area, &frame)) {
            return false;
        }
        frames.retain(|(other, _)| *other != control);
        frames.push((control, frame));
        true
    });
    if moved {
        parent_of(control).redraw();
    }
}

fn parent_of(control: Control) -> Control {
    // SAFETY: takes any handle.
    Control(unsafe { GetParent(control.0) })
}

/// Draws the box around a field again, after the field was shown, hidden, or got the keyboard.
pub fn redraw_frame(control: Control) {
    let frame = FRAMES.with_borrow(|frames| frames.iter().find(|(other, _)| *other == control).map(|(_, area)| *area));
    if let Some(area) = frame {
        // SAFETY: takes any handle and a live value.
        unsafe { InvalidateRect(parent_of(control).0, &area, 1) };
    }
}

/// The field whose box is at this point of the page, because the box is larger than the field.
pub fn field_at(page: Control, x: i32, y: i32) -> Option<Control> {
    let inside = |area: &RECT| (area.left..area.right).contains(&x) && (area.top..area.bottom).contains(&y);
    let frames = FRAMES.with_borrow(Clone::clone);
    frames
        .into_iter()
        .find(|(control, area)| inside(area) && parent_of(*control) == page && control.shown())
        .map(|f| f.0)
}

/// What a page or a panel shows behind its controls.
#[derive(Clone, Default)]
pub struct Surface {
    pub back: COLORREF,
    pub cards: Vec<RECT>,
    pub lines: Vec<RECT>,
}

pub fn set_surface(page: Control, surface: Surface) {
    // Only what changed is drawn again, because this is called while a scan fills its list.
    let all = |s: &Surface| {
        let areas = s.cards.iter().chain(&s.lines).map(|a| (a.left, a.top, a.right, a.bottom));
        (s.back, areas.collect::<Vec<_>>())
    };
    let changed = SURFACES.with_borrow_mut(|surfaces| {
        if surfaces.iter().any(|(other, old)| *other == page && all(old) == all(&surface)) {
            return false;
        }
        surfaces.retain(|(other, _)| *other != page);
        surfaces.push((page, surface));
        true
    });
    if changed {
        page.redraw();
    }
}

/// The background of a page, its cards and the boxes around its fields, in one go so that nothing flickers.
pub fn paint_page(page: Control) {
    let px = |units: i32| units * page.dpi() / 96;
    let (width, height) = page.size();
    let surface = SURFACES.with_borrow(|all| all.iter().find(|(other, _)| *other == page).map(|s| s.1.clone()));
    let surface = surface.unwrap_or(Surface { back: PAGE, ..Default::default() });
    // SAFETY: begin and end belong together. The bitmap and its device context live between them, and the old
    // bitmap is put back before they are freed.
    unsafe {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let screen = BeginPaint(page.0, &mut paint);
        let hdc = CreateCompatibleDC(screen);
        let bitmap = CreateCompatibleBitmap(screen, width.max(1), height.max(1));
        let old = SelectObject(hdc, bitmap);
        let paper = Paper { hdc };
        paper.fill(&RECT { left: 0, top: 0, right: width, bottom: height }, surface.back);
        surface.cards.iter().for_each(|card| paper.round(card, px(7), WHITE, LINE));
        surface.lines.iter().for_each(|line| paper.fill(line, LINE));
        let focused = GetFocus();
        for (control, area) in FRAMES.with_borrow(Clone::clone) {
            if parent_of(control) != page || !control.shown() {
                continue;
            }
            if control.0 == focused {
                paper.round_focus(&area, px(5), PAGE, ACCENT, px(2));
            } else {
                paper.round(&area, px(5), PAGE, LINE);
            }
        }
        BitBlt(screen, 0, 0, width, height, hdc, 0, 0, SRCCOPY);
        SelectObject(hdc, old);
        DeleteObject(bitmap);
        DeleteDC(hdc);
        EndPaint(page.0, &paint);
    }
}

pub fn focused_button() -> Option<Control> {
    // SAFETY: a plain question.
    let control = Control(unsafe { GetFocus() });
    let is_button = class_of(control).eq_ignore_ascii_case("button") && style_of(control) & 0xF == BS_OWNERDRAW as u32;
    is_button.then_some(control)
}

/// Draws the green line around the field that has the keyboard. Gives the control that got it since the last call.
pub fn follow_focus() -> Option<Control> {
    // SAFETY: a plain question.
    let now = Control(unsafe { GetFocus() });
    let before = FOCUSED.replace(now.0);
    if before == now.0 {
        return None;
    }
    redraw_frame(Control(before));
    redraw_frame(now);
    Some(now)
}

/// A panel that is taller inside than outside.
pub struct Scroll {
    pub panel: Control,
    /// How far it is scrolled down, in pixels.
    at: Cell<i32>,
}

impl Scroll {
    pub fn new(panel: Control) -> Self {
        Self { panel, at: Cell::new(0) }
    }

    pub fn at(&self) -> i32 {
        self.at.get()
    }

    /// Sets the height of what is inside. The bar goes away when everything fits.
    pub fn set_content(&self, height: i32) {
        let page = self.panel.size().1;
        self.at.set(self.at().clamp(0, (height - page).max(0)));
        let bar = SCROLLINFO {
            cbSize: size_of::<SCROLLINFO>() as u32,
            fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
            nMax: height - 1,
            nPage: page.max(0) as u32,
            nPos: self.at(),
            ..Default::default()
        };
        // SAFETY: the struct is live and has its size.
        unsafe { SetScrollInfo(self.panel.0, SB_VERT, &bar, 1) };
    }

    fn info(&self) -> SCROLLINFO {
        scroll_info(self.panel)
    }

    pub fn to(&self, place: i32) {
        let info = self.info();
        let place = place.clamp(0, (info.nMax + 1 - info.nPage as i32).max(0));
        let by = self.at.replace(place) - place;
        if by == 0 {
            return;
        }
        FRAMES.with_borrow_mut(|frames| {
            for (_, area) in frames.iter_mut().filter(|(control, _)| parent_of(*control) == self.panel) {
                area.top += by;
                area.bottom += by;
            }
        });
        SURFACES.with_borrow_mut(|surfaces| {
            for (_, surface) in surfaces.iter_mut().filter(|(page, _)| *page == self.panel) {
                for area in surface.cards.iter_mut().chain(&mut surface.lines) {
                    area.top += by;
                    area.bottom += by;
                }
            }
        });
        let bar = SCROLLINFO { fMask: SIF_POS, nPos: place, ..info };
        // SAFETY: the struct is live; null means everything inside.
        unsafe {
            SetScrollInfo(self.panel.0, SB_VERT, &bar, 1);
            let how = SW_SCROLLCHILDREN | SW_INVALIDATE | SW_ERASE;
            ScrollWindowEx(self.panel.0, 0, by, null(), null(), null_mut(), null_mut(), how);
            UpdateWindow(self.panel.0);
        }
    }

    pub fn by(&self, distance: i32) {
        self.to(self.at() + distance);
    }

    /// Follows the scroll bar.
    pub fn moved(&self, how: i32) {
        let (info, line) = (self.info(), 40 * self.panel.dpi() / 96);
        match how {
            SB_LINEUP => self.by(-line),
            SB_LINEDOWN => self.by(line),
            SB_PAGEUP => self.by(line - info.nPage as i32),
            SB_PAGEDOWN => self.by(info.nPage as i32 - line),
            SB_THUMBTRACK | SB_THUMBPOSITION => self.to(info.nTrackPos),
            SB_TOP => self.to(0),
            SB_BOTTOM => self.to(info.nMax),
            _ => {}
        }
    }

    pub fn holds(&self, control: Control) -> bool {
        // SAFETY: takes any handles.
        control != self.panel && unsafe { IsChild(self.panel.0, control.0) } != 0
    }

    /// Scrolls no further than needed to see this control, with its name above it.
    pub fn reveal(&self, control: Control) {
        if !self.holds(control) {
            return;
        }
        let px = |units: i32| units * self.panel.dpi() / 96;
        // The field inside a pull-down list stands for the whole list.
        let outer = parent_of(control);
        let area = if outer == self.panel { control.area() } else { outer.area() };
        let page = self.panel.size().1;
        if area.top < px(30) {
            self.by(area.top - px(30));
        } else if area.bottom > page - px(12) {
            self.by(area.bottom - page + px(12));
        }
    }
}

fn scroll_info(control: Control) -> SCROLLINFO {
    let mut info = SCROLLINFO { cbSize: size_of::<SCROLLINFO>() as u32, fMask: SIF_ALL, ..Default::default() };
    // SAFETY: the struct is live and has its size.
    unsafe { GetScrollInfo(control.0, SB_VERT, &mut info) };
    info
}

/// Shows the bar of a small field with several lines only when they do not fit.
pub fn fit_bar(field: Control, most: isize) {
    let wanted = field.send(EM_GETLINECOUNT, 0, 0) > most;
    if wanted != (style_of(field) & WS_VSCROLL != 0) {
        // SAFETY: takes any handle.
        unsafe { ShowScrollBar(field.0, SB_VERT, wanted.into()) };
    }
}

/// What a turn of the mouse wheel should do, by what is under the mouse.
pub enum Wheel<'a> {
    /// Leave it to Windows.
    Usual,
    /// A closed pull-down list, which would change its value without the person noticing.
    Nothing,
    Panel(&'a Scroll),
}

pub fn wheel<'a>(message: &MSG, scrolls: &[&'a Scroll]) -> Wheel<'a> {
    let point = POINT { x: i32::from(message.lParam as i16), y: i32::from((message.lParam >> 16) as i16) };
    // SAFETY: a plain question.
    let under = Control(unsafe { WindowFromPoint(point) });
    let is_combo = |control: Control| class_of(control).eq_ignore_ascii_case("combobox");
    let combo = |control: Control| {
        let outer = if is_combo(control) { control } else { parent_of(control) };
        is_combo(outer).then_some(outer)
    };
    let gets_it = combo(Control(message.hwnd));
    if gets_it.is_some_and(|list| list.send(CB_GETDROPPEDSTATE, 0, 0) != 0) {
        return Wheel::Usual;
    }
    if let Some(scroll) = scrolls.iter().find(|scroll| under == scroll.panel || scroll.holds(under)) {
        let inner = scroll_info(under);
        let has_bar = style_of(under) & WS_VSCROLL != 0 && inner.nMax > 0 && inner.nMax >= inner.nPage as i32;
        return if has_bar && under != scroll.panel { Wheel::Usual } else { Wheel::Panel(scroll) };
    }
    if gets_it.is_some() || combo(under).is_some() { Wheel::Nothing } else { Wheel::Usual }
}

/// A brush for Windows to fill the background of a control with, after setting the colours of its text.
pub fn field_brush(hdc: HDC, text: COLORREF, back: COLORREF) -> LRESULT {
    // SAFETY: the device context is live while Windows waits for the answer; stock brushes are never freed.
    unsafe {
        SetTextColor(hdc, shade(text));
        SetBkColor(hdc, shade(back));
        SetDCBrushColor(hdc, shade(back));
        GetStockObject(DC_BRUSH) as LRESULT
    }
}

pub fn is_check(control: Control) -> bool {
    class_of(control).eq_ignore_ascii_case("button") && style_of(control) & 0xF == BS_AUTOCHECKBOX as u32
}

/// Draws a check box in place of Windows.
///
/// # Safety
/// `header` must come from a live custom draw notification.
pub unsafe fn draw_check(header: *const NMHDR) -> LRESULT {
    // SAFETY: promised by the caller.
    let draw = unsafe { &*header.cast::<NMCUSTOMDRAW>() };
    if draw.dwDrawStage != CDDS_PREPAINT {
        return CDRF_DODEFAULT as LRESULT;
    }
    let (control, area, paper) = (Control(draw.hdr.hwndFrom), draw.rc, Paper { hdc: draw.hdc });
    let px = |units: i32| units * control.dpi() / 96;
    let is = |state: u32| draw.uItemState & state != 0;
    let size = px(15);
    let top = (area.top + area.bottom - size) / 2;
    let mark = RECT { left: area.left + px(1), top, right: area.left + px(1) + size, bottom: top + size };
    paper.fill(&area, WHITE);
    let focus = is(CDIS_FOCUS) && is(CDIS_SHOWKEYBOARDCUES);
    paper.tick(&mark, control.checked(), if focus || is(CDIS_HOT) { ACCENT } else { MUTED });
    let words = RECT { left: mark.right + px(7), ..area };
    let color = if is(CDIS_DISABLED) { FAINT } else { TEXT };
    let hide = if is(CDIS_SHOWKEYBOARDCUES) { 0 } else { DT_HIDEPREFIX };
    paper.text(&control.text(), &words, font_of(control), color, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | hide);
    if focus {
        let edge = RECT { left: words.left - px(3), ..area };
        paper.focus(&edge);
    }
    CDRF_SKIPDEFAULT as LRESULT
}

/// Lets a pull-down list look like the text fields.
pub fn dress_combo(control: Control) {
    // SAFETY: the function has the right signature and stays for the life of the program.
    unsafe { SetWindowSubclass(control.0, Some(combo_window), 1, 0) };
}

/// Makes a pull-down list as tall as the text fields. What Windows adds around the text differs between themes.
pub fn fit_combo(control: Control, height: i32) {
    if !class_of(control).eq_ignore_ascii_case("combobox") {
        return;
    }
    if control.size().1 == height {
        return;
    }
    let mut line = height * 3 / 4;
    for _ in 0..2 {
        control.send(CB_SETITEMHEIGHT, WPARAM::MAX, line as LPARAM);
        line += height - control.size().1;
    }
    control.send(CB_SETITEMHEIGHT, 0, (height * 4 / 5) as LPARAM);
}

unsafe extern "system" fn combo_window(window: HWND, what: u32, w: WPARAM, l: LPARAM, _: usize, _: usize) -> LRESULT {
    let control = Control(window);
    match what {
        WM_PAINT => {
            paint_combo(control);
            return 0;
        }
        WM_ERASEBKGND => return 1,
        // The field in a list that can be typed in.
        WM_CTLCOLOREDIT => return field_brush(w as HDC, TEXT, PAGE),
        // The list that drops down.
        WM_CTLCOLORLISTBOX => return field_brush(w as HDC, TEXT, WHITE),
        _ => {}
    }
    // SAFETY: passes on exactly what Windows sent.
    let answer = unsafe { DefSubclassProc(window, what, w, l) };
    if matches!(
        what,
        WM_SETFOCUS
            | WM_KILLFOCUS
            | WM_ENABLE
            | WM_COMMAND
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | CB_SETCURSEL
            | CB_SHOWDROPDOWN
    ) {
        // Windows draws some of these changes at once, in its own look.
        control.redraw();
    }
    answer
}

fn paint_combo(control: Control) {
    let px = |units: i32| units * control.dpi() / 96;
    let (width, height) = control.size();
    let area = RECT { left: 0, top: 0, right: width, bottom: height };
    // SAFETY: begin and end belong together, and the structs are live.
    unsafe {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(control.0, &mut paint);
        let mut parts = COMBOBOXINFO { cbSize: size_of::<COMBOBOXINFO>() as u32, ..std::mem::zeroed() };
        let typed = GetComboBoxInfo(control.0, &mut parts) != 0
            && !parts.hwndItem.is_null()
            && parts.hwndItem != control.0
            && style_of(control) & 3 == CBS_DROPDOWN as u32;
        if typed {
            let RECT { left, top, right, bottom } = parts.rcItem;
            ExcludeClipRect(hdc, left, top, right, bottom);
        }
        let paper = Paper { hdc };
        paper.fill(&area, WHITE);
        let focused = GetFocus();
        let enabled = IsWindowEnabled(control.0) != 0;
        if focused == control.0 || (typed && focused == parts.hwndItem) {
            paper.round_focus(&area, px(5), PAGE, ACCENT, px(2));
        } else {
            paper.round(&area, px(5), PAGE, LINE);
        }
        let color = if enabled { MUTED } else { FAINT };
        paper.arrow((width - px(14), height / 2 + 1), px(4), true, color);
        if !typed {
            let words = RECT { left: px(9), right: width - px(24), ..area };
            let how = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS;
            paper.text(&control.text(), &words, font_of(control), if enabled { TEXT } else { FAINT }, how);
        }
        EndPaint(control.0, &paint);
    }
}

/// Lets the headings of a table look like the rest.
pub fn dress_table(table: Control) {
    let headings = table.send(LVM_GETHEADER, 0, 0) as HWND;
    // SAFETY: as in `dress_combo`.
    unsafe {
        SetWindowSubclass(table.0, Some(table_window), 1, 0);
        SetWindowSubclass(headings, Some(headings_window), 1, 0);
    }
}

unsafe extern "system" fn headings_window(
    window: HWND,
    what: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    // SAFETY: passes on exactly what Windows sent.
    let answer = unsafe { DefSubclassProc(window, what, w, l) };
    if what == HDM_LAYOUT {
        let height = 30 * Control(window).dpi() / 96;
        // SAFETY: Windows passes live structs with this message, for the place of the headings and of the rows.
        unsafe {
            let layout = &*(l as *const HDLAYOUT);
            (*layout.pwpos).cy = height;
            (*layout.prc).top = height;
        }
    }
    answer
}

unsafe extern "system" fn table_window(window: HWND, what: u32, w: WPARAM, l: LPARAM, _: usize, _: usize) -> LRESULT {
    if what == WM_NOTIFY {
        // SAFETY: Windows passes a live header, and the code tells which struct it is the start of.
        unsafe {
            let header = l as *const NMHDR;
            let headings = Control(window).send(LVM_GETHEADER, 0, 0) as HWND;
            if (*header).code == NM_CUSTOMDRAW && (*header).hwndFrom == headings {
                return draw_heading(&*header.cast::<NMCUSTOMDRAW>());
            }
        }
    }
    // SAFETY: passes on exactly what Windows sent.
    unsafe { DefSubclassProc(window, what, w, l) }
}

fn draw_heading(draw: &NMCUSTOMDRAW) -> LRESULT {
    let (control, paper) = (Control(draw.hdr.hwndFrom), Paper { hdc: draw.hdc });
    let px = |units: i32| units * control.dpi() / 96;
    let under = |area: &RECT| {
        paper.fill(area, WHITE);
        paper.fill(&RECT { top: area.bottom - 1, ..*area }, LINE);
    };
    let answer = match draw.dwDrawStage {
        CDDS_PREPAINT => CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT,
        CDDS_ITEMPREPAINT => {
            let mut title = [0u16; 64];
            let mut item = HDITEMW {
                mask: HDI_TEXT | HDI_FORMAT,
                pszText: title.as_mut_ptr(),
                cchTextMax: title.len() as i32,
                ..Default::default()
            };
            control.send(HDM_GETITEMW, draw.dwItemSpec, (&raw mut item) as LPARAM);
            let length = title.iter().position(|unit| *unit == 0).unwrap_or(title.len());
            let title = String::from_utf16_lossy(&title[..length]);
            under(&draw.rc);
            let words = RECT { left: draw.rc.left + px(6), right: draw.rc.right - px(14), ..draw.rc };
            let how = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS;
            paper.text(&title, &words, font_of(control), MUTED, how);
            if item.fmt & (HDF_SORTUP | HDF_SORTDOWN) != 0 {
                let middle = (draw.rc.right - px(8), (draw.rc.top + draw.rc.bottom) / 2);
                paper.arrow(middle, px(3), item.fmt & HDF_SORTDOWN != 0, MUTED);
            }
            CDRF_SKIPDEFAULT
        }
        CDDS_POSTPAINT => {
            // What is left at the right of the last heading.
            let count = control.send(HDM_GETITEMCOUNT, 0, 0);
            let mut last = RECT::default();
            if count > 0 {
                control.send(HDM_GETITEMRECT, count as usize - 1, (&raw mut last) as LPARAM);
            }
            let (width, height) = control.size();
            if last.right < width {
                under(&RECT { left: last.right, top: 0, right: width, bottom: height });
            }
            CDRF_DODEFAULT
        }
        _ => CDRF_DODEFAULT,
    };
    answer as LRESULT
}

/// The thin line under a row of a table.
///
/// # Safety
/// `draw` must come from a live notification of this table.
pub unsafe fn line_under_row(table: Control, draw: &NMCUSTOMDRAW, color: COLORREF) {
    let mut area = RECT { left: LVIR_BOUNDS as i32, ..Default::default() };
    if table.send(LVM_GETITEMRECT, draw.dwItemSpec, (&raw mut area) as LPARAM) != 0 {
        Paper { hdc: draw.hdc }.fill(&RECT { top: area.bottom - 1, ..area }, color);
    }
}

/// Empties a row before Windows draws it, because Windows leaves its first pixels alone and a heading may have
/// been there.
///
/// # Safety
/// `draw` must come from a live notification of this table.
pub unsafe fn clear_row(table: Control, draw: &NMCUSTOMDRAW) {
    let mut area = RECT { left: LVIR_BOUNDS as i32, ..Default::default() };
    if table.send(LVM_GETITEMRECT, draw.dwItemSpec, (&raw mut area) as LPARAM) != 0 {
        Paper { hdc: draw.hdc }.fill(&area, WHITE);
    }
}

/// A heading over the whole width of a table.
///
/// # Safety
/// `draw` must come from a live notification of this table.
pub unsafe fn draw_group(table: Control, draw: &NMCUSTOMDRAW, text: &str) {
    let mut area = RECT { left: LVIR_BOUNDS as i32, ..Default::default() };
    if table.send(LVM_GETITEMRECT, draw.dwItemSpec, (&raw mut area) as LPARAM) != 0 {
        let paper = Paper { hdc: draw.hdc };
        paper.fill(&area, HOVER);
        paper.fill(&RECT { top: area.bottom - 1, ..area }, DIVIDER);
        let words = RECT { left: area.left + 6 * table.dpi() / 96, ..area };
        let how = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS;
        let headings = Control(table.send(LVM_GETHEADER, 0, 0) as HWND);
        paper.text(text, &words, font_of(headings), TEXT, how);
    }
}

/// A flat bar in the colours of the program, in place of the glossy one of Windows.
pub fn dress_bar(bar: Control) {
    // SAFETY: as in `dress_combo`.
    unsafe { SetWindowSubclass(bar.0, Some(bar_window), 1, 0) };
}

unsafe extern "system" fn bar_window(window: HWND, what: u32, w: WPARAM, l: LPARAM, _: usize, _: usize) -> LRESULT {
    let bar = Control(window);
    match what {
        WM_PAINT => {
            let (width, height) = bar.size();
            let area = RECT { left: 0, top: 0, right: width, bottom: height };
            let (at, all) = (bar.send(PBM_GETPOS, 0, 0) as i64, bar.send(PBM_GETRANGE, 0, 0) as i64);
            let done = (i64::from(width) * at / all.max(1)) as i32;
            // SAFETY: begin and end belong together, and the struct is live.
            unsafe {
                let mut paint: PAINTSTRUCT = std::mem::zeroed();
                let paper = Paper { hdc: BeginPaint(window, &mut paint) };
                paper.fill(&RECT { right: done, ..area }, ACCENT);
                paper.fill(&RECT { left: done, ..area }, LINE);
                EndPaint(window, &paint);
            }
            return 0;
        }
        WM_ERASEBKGND => return 1,
        // Windows would draw its own frame around it.
        WM_NCPAINT => return 0,
        _ => {}
    }
    // SAFETY: passes on exactly what Windows sent.
    let answer = unsafe { DefSubclassProc(window, what, w, l) };
    if what == PBM_SETPOS {
        bar.redraw();
    }
    answer
}
