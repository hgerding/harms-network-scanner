//! Safe wrappers around the Windows controls the window uses. All `unsafe` code of the window is
//! here, except for the two window procedures.
//!
//! No function here holds a `RefCell` borrow while it sends a message, because Windows may call
//! straight back into the program.

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::net::IpAddr;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{COLORREF, GlobalFree, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, SystemParametersInfoForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetKeyState, SetFocus, VK_APPS, VK_CONTROL, VK_DELETE, VK_F10, VK_SHIFT, VK_SPACE,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use super::look::{self, MUTED, TEXT, shade};

/// These are missing from windows-sys, or sit in a part of it that is otherwise not needed.
pub const SS_OWNERDRAW: u32 = 0x0D;
pub const SS_NOPREFIX: u32 = 0x80;
const LVM_RESETEMPTYTEXT: u32 = LVM_FIRST + 84;

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().filter(|unit| *unit != 0).chain([0]).collect()
}

/// Any window or control. Copying it copies the handle, not the window.
#[derive(Clone, Copy, PartialEq)]
pub struct Control(pub HWND);

impl Control {
    pub fn new(parent: HWND, class: &str, text: &str, style: u32, extended: u32, id: u16) -> Self {
        // SAFETY: both texts end with a zero and outlive the call. The result may be null, which later
        // calls accept and ignore.
        unsafe {
            Self(CreateWindowExW(
                extended,
                wide(class).as_ptr(),
                wide(text).as_ptr(),
                if style & WS_POPUP == 0 { WS_CHILD | style } else { style },
                0,
                0,
                0,
                0,
                parent,
                id as usize as HMENU,
                GetModuleHandleW(null()),
                null(),
            ))
        }
    }

    pub fn send(self, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        // SAFETY: callers in this file pass pointers only to live values of the type the message wants;
        // a dead handle is ignored by Windows.
        unsafe { SendMessageW(self.0, message, w, l) }
    }

    pub fn text(self) -> String {
        // SAFETY: the buffer has the length passed, including room for the final zero.
        unsafe {
            let mut buffer = vec![0u16; GetWindowTextLengthW(self.0).max(0) as usize + 1];
            let length = GetWindowTextW(self.0, buffer.as_mut_ptr(), buffer.len() as i32).max(0);
            String::from_utf16_lossy(&buffer[..length as usize]).replace("\r\n", "\n")
        }
    }

    /// Does nothing when the text is already there, which avoids flicker and needless change messages.
    pub fn set_text(self, text: &str) {
        if self.text() != text {
            // SAFETY: the text ends with a zero and outlives the call.
            unsafe { SetWindowTextW(self.0, wide(&text.replace('\n', "\r\n")).as_ptr()) };
            self.redraw();
        }
    }

    /// Shows a text while the mouse rests on the control. The text may have several lines.
    pub fn tip(self, page: HWND, text: &str) {
        let tips =
            Control::new(page, "tooltips_class32", "", WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX, WS_EX_TOPMOST, 0);
        let mut text = wide(&text.replace('\n', "\r\n"));
        let tool = TTTOOLINFOW {
            cbSize: size_of::<TTTOOLINFOW>() as u32,
            uFlags: TTF_IDISHWND | TTF_SUBCLASS,
            hwnd: page,
            uId: self.0 as usize,
            lpszText: text.as_mut_ptr(),
            ..Default::default()
        };
        tips.send(TTM_SETMAXTIPWIDTH, 0, (420 * self.dpi() / 96) as LPARAM);
        // The longest time there is, because these texts take a while to read.
        tips.send(TTM_SETDELAYTIME, TTDT_AUTOPOP as usize, i16::MAX as LPARAM);
        tips.send(TTM_ADDTOOLW, 0, &raw const tool as LPARAM);
    }

    pub fn fill_list(self, lines: &[&str]) {
        for line in lines {
            self.send(LB_ADDSTRING, 0, wide(line).as_ptr() as LPARAM);
        }
    }

    pub fn chosen_line(self) -> Option<usize> {
        usize::try_from(self.send(LB_GETCURSEL, 0, 0)).ok()
    }

    pub fn choose_line(self, index: usize) {
        self.send(LB_SETCURSEL, index, 0);
    }

    pub fn set_line_height(self, pixels: i32) {
        self.send(LB_SETITEMHEIGHT, 0, pixels as LPARAM);
        self.redraw();
    }

    pub fn show(self, visible: bool) {
        if self.shown() == visible {
            return;
        }
        // SAFETY: takes any handle.
        unsafe { ShowWindow(self.0, if visible { SW_SHOW } else { SW_HIDE }) };
        look::redraw_frame(self);
    }

    /// Whether it shows when its page does.
    pub fn shown(self) -> bool {
        // SAFETY: takes any handle.
        unsafe { GetWindowLongW(self.0, GWL_STYLE) as u32 & WS_VISIBLE != 0 }
    }

    /// The width of its text in pixels, in the font it has.
    pub fn text_width(self) -> i32 {
        self.width_of(&self.text().replace('&', ""), self.send(WM_GETFONT, 0, 0) as HFONT)
    }

    /// The height of its text in pixels when it is as wide as this.
    pub fn text_height(self, width: i32) -> i32 {
        let text = wide(&self.text());
        let mut area = RECT { right: width, ..Default::default() };
        // SAFETY: as in `measure`.
        unsafe {
            let hdc = GetDC(self.0);
            let old = SelectObject(hdc, self.send(WM_GETFONT, 0, 0) as HFONT);
            DrawTextW(hdc, text.as_ptr(), -1, &mut area, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            SelectObject(hdc, old);
            ReleaseDC(self.0, hdc);
        }
        area.bottom
    }

    pub fn destroy(self) {
        // SAFETY: only for windows of this thread.
        unsafe { DestroyWindow(self.0) };
    }

    pub fn width_of(self, text: &str, font: HFONT) -> i32 {
        self.measure(text, font).0
    }

    /// The height of one line of its text in pixels.
    pub fn line_height(self) -> i32 {
        self.measure("X", self.send(WM_GETFONT, 0, 0) as HFONT).1
    }

    fn measure(self, text: &str, font: HFONT) -> (i32, i32) {
        let text = wide(text);
        let mut area = RECT::default();
        // SAFETY: the text ends with a zero, which -1 relies on. The device context is given back with its old font.
        unsafe {
            let hdc = GetDC(self.0);
            let old = SelectObject(hdc, font);
            DrawTextW(hdc, text.as_ptr(), -1, &mut area, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
            SelectObject(hdc, old);
            ReleaseDC(self.0, hdc);
        }
        (area.right, area.bottom)
    }

    pub fn enable(self, enabled: bool) {
        // SAFETY: takes any handle.
        unsafe { EnableWindow(self.0, enabled.into()) };
    }

    pub fn focus(self) {
        // SAFETY: takes any handle.
        unsafe { SetFocus(self.0) };
    }

    pub fn redraw(self) {
        // SAFETY: a null rectangle means the whole window.
        unsafe { InvalidateRect(self.0, null(), 1) };
    }

    pub fn place(self, x: i32, y: i32, width: i32, height: i32) {
        const HOW: u32 = SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS;
        let (width, height) = (width.max(0), height.max(0));
        let now = self.area();
        // A pull-down list is told the height of its open list, and keeps its own.
        let is_list = look::class_of(self).eq_ignore_ascii_case("combobox");
        if (now.left, now.top, now.right - now.left) == (x, y, width) && (is_list || now.bottom - now.top == height) {
            return;
        }
        // SAFETY: takes any handle and plain numbers.
        unsafe { SetWindowPos(self.0, null_mut(), x, y, width, height, HOW) };
        self.redraw();
    }

    /// Makes Tab visit this control right after the other one.
    pub fn follow(self, other: Self) {
        const HOW: SET_WINDOW_POS_FLAGS = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
        // SAFETY: takes any handles.
        unsafe { SetWindowPos(self.0, other.0, 0, 0, 0, 0, HOW) };
    }

    /// Where it is on its page.
    pub fn area(self) -> RECT {
        let mut area = RECT::default();
        // SAFETY: a rectangle is two points, and the value is live.
        unsafe {
            GetWindowRect(self.0, &mut area);
            if GetWindowLongW(self.0, GWL_STYLE) as u32 & WS_CHILD != 0 {
                MapWindowPoints(null_mut(), GetParent(self.0), (&raw mut area).cast(), 2);
            }
        }
        area
    }

    pub fn size(self) -> (i32, i32) {
        let mut area = RECT::default();
        // SAFETY: the pointer is to a live value.
        unsafe { GetClientRect(self.0, &mut area) };
        (area.right, area.bottom)
    }

    pub fn set_font(self, font: HFONT) {
        self.send(WM_SETFONT, font as usize, 1);
    }

    pub fn checked(self) -> bool {
        self.send(BM_GETCHECK, 0, 0) == 1
    }

    pub fn set_checked(self, checked: bool) {
        self.send(BM_SETCHECK, checked.into(), 0);
    }

    /// Grey text that shows while the field is empty.
    pub fn hint(self, text: &str) {
        let text = wide(text);
        self.send(EM_SETCUEBANNER, 1, text.as_ptr() as LPARAM);
    }

    pub fn combo_hint(self, text: &str) {
        let text = wide(text);
        self.send(CB_SETCUEBANNER, 0, text.as_ptr() as LPARAM);
    }

    pub fn set_items(self, items: &[&str]) {
        self.send(CB_RESETCONTENT, 0, 0);
        for item in items {
            let item = wide(item);
            self.send(CB_ADDSTRING, 0, item.as_ptr() as LPARAM);
        }
    }

    pub fn chosen(self) -> Option<usize> {
        usize::try_from(self.send(CB_GETCURSEL, 0, 0)).ok()
    }

    pub fn choose(self, index: usize) {
        self.send(CB_SETCURSEL, index, 0);
    }

    pub fn dpi(self) -> i32 {
        // SAFETY: takes any handle and answers 0 for a dead one.
        unsafe { GetDpiForWindow(self.0) }.max(96) as i32
    }
}

/// The person's own Windows text settings, in the sizes this window uses.
pub struct Fonts {
    pub normal: HFONT,
    pub bold: HFONT,
    pub heading: HFONT,
    /// For the names of fields and the headings of tables.
    pub small: HFONT,
    pub small_bold: HFONT,
    pub fixed: HFONT,
    pub icons: HFONT,
}

impl Fonts {
    pub fn new(dpi: i32) -> Self {
        // SAFETY: all-zero is valid for this struct, and its size is given twice as Windows wants. The
        // fonts live until `drop`.
        unsafe {
            let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
            let size = size_of::<NONCLIENTMETRICSW>() as u32;
            metrics.cbSize = size;
            SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, size, (&raw mut metrics).cast(), 0, dpi as u32);
            let base = metrics.lfMessageFont;
            let make = |percent: i32, weight: i32, name: Option<&str>| {
                let mut font = base;
                font.lfHeight = base.lfHeight * percent / 100;
                if weight > 0 {
                    font.lfWeight = weight;
                }
                if let Some(name) = name {
                    font.lfFaceName = [0; 32];
                    for (slot, unit) in font.lfFaceName[..31].iter_mut().zip(name.encode_utf16()) {
                        *slot = unit;
                    }
                }
                CreateFontIndirectW(&font)
            };
            Self {
                normal: make(117, 0, None),
                bold: make(117, 600, None),
                heading: make(125, 600, None),
                small: make(100, 0, None),
                small_bold: make(100, 600, None),
                fixed: make(112, 400, Some("Consolas")),
                icons: make(130, 400, Some("Segoe MDL2 Assets")),
            }
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for font in [self.normal, self.bold, self.heading, self.small, self.small_bold, self.fixed, self.icons] {
            // SAFETY: made by `new` and deleted once, after every control has got its new font.
            unsafe { DeleteObject(font) };
        }
    }
}

/// What a control owner draws on. Restores what it changes.
pub struct Paper {
    pub hdc: HDC,
}

impl Paper {
    pub fn fill(&self, area: &RECT, color: COLORREF) {
        // SAFETY: the device context is live while Windows waits for the drawing; the brush is freed.
        unsafe {
            let brush = CreateSolidBrush(shade(color));
            FillRect(self.hdc, area, brush);
            DeleteObject(brush);
        }
    }

    pub fn text(&self, text: &str, area: &RECT, font: HFONT, color: COLORREF, how: DRAW_TEXT_FORMAT) {
        let text = wide(text);
        let mut area = *area;
        // SAFETY: the text ends with a zero, which -1 relies on; the old font is put back.
        unsafe {
            let old = SelectObject(self.hdc, font);
            SetBkMode(self.hdc, TRANSPARENT as i32);
            SetTextColor(self.hdc, shade(color));
            DrawTextW(self.hdc, text.as_ptr(), -1, &mut area, how);
            SelectObject(self.hdc, old);
        }
    }

    pub fn focus(&self, area: &RECT) {
        // SAFETY: as above.
        unsafe { DrawFocusRect(self.hdc, area) };
    }
}

#[derive(Clone, Default)]
pub struct TableRow {
    /// What the row stands for, such as a scan number.
    pub id: i64,
    pub cells: Vec<String>,
    /// One cell with its own colour.
    pub color: Option<(usize, COLORREF)>,
    /// The device, and the TCP port on it, that the row is about.
    pub place: Option<(IpAddr, Option<u16>)>,
    /// In a list of devices, the heading that it belongs under.
    pub network: String,
    /// Buttons at the end of the row, for what can be done with it.
    pub buttons: Vec<&'static str>,
}

impl TableRow {
    fn ip(&self) -> Option<IpAddr> {
        self.place.map(|(ip, _)| ip)
    }

    /// Headings stand between the rows of a list with more than one network.
    fn is_heading(&self) -> bool {
        self.id == HEADING
    }
}

const HEADING: i64 = -1;
/// The columns that say the same in every row of a device.
const ABOUT_DEVICE: [&str; 5] = ["Address", "Name", "Kind of device", "MAC address and maker", "Other ports"];
const PORTS: &str = "Open ports";

/// A list with columns. It keeps the rows itself and Windows asks for the few it shows, so a hundred
/// thousand rows are as quick as ten.
pub struct Table {
    pub control: Control,
    /// The rows that are shown.
    rows: RefCell<Vec<TableRow>>,
    /// All rows, also those that the search leaves out, in the order they came in.
    all: RefCell<Vec<TableRow>>,
    /// The words to look for, in small letters.
    search: RefCell<Vec<String>>,
    columns: RefCell<Vec<(&'static str, i32)>>,
    empty: RefCell<String>,
    sort: Cell<Option<(usize, bool)>>,
    /// A device has one row for each open port, and looks like one tall row.
    by_device: bool,
    /// The rows with a check mark in front, if this table has those. No more than two; a third replaces the first.
    ticked: Option<RefCell<Vec<i64>>>,
    /// The size and the width of the buttons that `fit` was last asked for.
    fitted: Cell<(i32, i32, i32)>,
    /// For addresses and ports, so that their digits line up.
    fixed: Cell<HFONT>,
}

/// Units around the text of a button in a row, and between two buttons.
const BUTTON_PAD: i32 = 20;
const BUTTON_GAP: i32 = 8;

/// What a message from a table means for the program.
pub enum Said {
    Nothing,
    RightClick,
    Selection,
    DoubleClick,
    /// A click on a row, or the space bar.
    Press,
    /// A check mark was set or taken away.
    Ticked,
    /// A button in a row, with the id of the row.
    Button(&'static str, i64),
    /// The address of a device, or a port on it.
    Place(IpAddr, Option<u16>),
    Answer(LRESULT),
}

impl Table {
    pub fn new(parent: HWND, id: u16, name: &str, many: bool) -> Self {
        let style = LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | if many { 0 } else { LVS_SINGLESEL };
        let control = Control::new(parent, "SysListView32", name, WS_VISIBLE | WS_TABSTOP | style, 0, id);
        let looks = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
        control.send(LVM_SETEXTENDEDLISTVIEWSTYLE, 0, looks as LPARAM);
        look::dress_table(control);
        // SAFETY: the texts end with a zero and outlive the call.
        unsafe { SetWindowTheme(control.0, wide("Explorer").as_ptr(), null()) };
        Self {
            control,
            rows: RefCell::default(),
            all: RefCell::default(),
            search: RefCell::default(),
            columns: RefCell::default(),
            empty: RefCell::default(),
            sort: Cell::new(None),
            by_device: false,
            ticked: None,
            fitted: Cell::default(),
            fixed: Cell::new(null_mut()),
        }
    }

    pub fn by_device(self) -> Self {
        Self { by_device: true, ..self }
    }

    /// Its first column must have an empty title.
    pub fn with_ticks(self) -> Self {
        Self { ticked: Some(RefCell::default()), ..self }
    }

    pub fn ticked(&self) -> Vec<i64> {
        self.ticked.as_ref().map(|list| list.borrow().clone()).unwrap_or_default()
    }

    fn flip_tick(&self, id: i64) {
        let Some(list) = &self.ticked else { return };
        {
            let mut list = list.borrow_mut();
            if list.contains(&id) {
                list.retain(|other| *other != id);
            } else {
                if list.len() == 2 {
                    list.remove(0);
                }
                list.push(id);
            }
        }
        self.control.redraw();
    }

    /// For a row that is gone.
    pub fn untick(&self, id: i64) {
        if self.ticked().contains(&id) {
            self.flip_tick(id);
        }
    }

    pub fn set_fixed_font(&self, font: HFONT) {
        self.fixed.set(font);
    }

    fn row_height(&self) -> i32 {
        if self.by_device { 22 } else { 36 }
    }

    /// The height in units that shows all rows, if that is not more than there is.
    pub fn height(&self, most: i32) -> i32 {
        let rows = self.rows.borrow().len() as i32;
        if rows == 0 {
            return 74.min(most);
        }
        // Windows makes rows a little taller than it is asked to.
        let mut row = RECT { left: LVIR_BOUNDS as i32, ..Default::default() };
        self.control.send(LVM_GETITEMRECT, 0, (&raw mut row) as LPARAM);
        let dpi = self.control.dpi();
        let tall = (row.bottom - row.top).max(self.row_height() * dpi / 96);
        ((i64::from(rows) * i64::from(tall) * 96 / i64::from(dpi)).min(100_000) as i32).saturating_add(30 + 3).min(most)
    }

    fn button_width(&self, text: &str) -> i32 {
        let font = self.control.send(WM_GETFONT, 0, 0) as HFONT;
        self.control.width_of(text, font) + BUTTON_PAD * self.control.dpi() / 96
    }

    /// Where the buttons of a row are.
    fn buttons(&self, place: usize) -> Vec<(RECT, &'static str)> {
        let Some(buttons) = self.rows.borrow().get(place).map(|row| row.buttons.clone()) else { return Vec::new() };
        let px = |units: i32| units * self.control.dpi() / 96;
        let last = self.columns.borrow().len() as i32 - 1;
        let mut area = RECT { left: LVIR_BOUNDS as i32, top: last, ..Default::default() };
        self.control.send(LVM_GETSUBITEMRECT, place, (&raw mut area) as LPARAM);
        let mut left = area.left;
        let mut all = Vec::new();
        for text in buttons {
            let right = left + self.button_width(text);
            all.push((RECT { left, right, top: area.top + px(4), bottom: area.bottom - px(5) }, text));
            left = right + px(BUTTON_GAP);
        }
        all
    }

    /// The buttons of the selected row.
    pub fn selected_buttons(&self) -> Vec<&'static str> {
        let place = self.selected_places().first().copied();
        place.and_then(|i| self.rows.borrow().get(i).map(|row| row.buttons.clone())).unwrap_or_default()
    }

    /// What a click at this place means.
    fn click(&self, place: i32, column: i32, at: POINT) -> Said {
        let (Ok(place), Ok(column)) = (usize::try_from(place), usize::try_from(column)) else { return Said::Nothing };
        let row = self.rows.borrow().get(place).cloned();
        let Some(row) = row.filter(|row| !row.is_heading()) else { return Said::Nothing };
        if self.ticked.is_some() && column == 0 {
            self.flip_tick(row.id);
            return Said::Ticked;
        }
        let inside = |area: &RECT| (area.left..area.right).contains(&at.x) && (area.top..area.bottom).contains(&at.y);
        if let Some((_, text)) = self.buttons(place).into_iter().find(|(area, _)| inside(area)) {
            return Said::Button(text, row.id);
        }
        let many = [VK_CONTROL, VK_SHIFT].iter().any(|key| {
            // SAFETY: a plain question.
            unsafe { GetKeyState(i32::from(*key)) < 0 }
        });
        match (self.title(column), row.place) {
            _ if !self.by_device || many => Said::Press,
            ("Address", Some((ip, _))) => Said::Place(ip, None),
            (PORTS, Some((ip, Some(port)))) => Said::Place(ip, Some(port)),
            _ => Said::Press,
        }
    }

    /// Whether the mouse is on something that a click opens.
    pub fn mouse_on_link(&self) -> bool {
        let mut hit = LVHITTESTINFO::default();
        // SAFETY: the pointers are to live values.
        unsafe {
            GetCursorPos(&mut hit.pt);
            ScreenToClient(self.control.0, &mut hit.pt);
        }
        self.control.send(LVM_SUBITEMHITTEST, 0, (&raw mut hit) as LPARAM);
        let (Ok(place), Ok(column)) = (usize::try_from(hit.iItem), usize::try_from(hit.iSubItem)) else { return false };
        let on =
            |area: &RECT| (area.left..area.right).contains(&hit.pt.x) && (area.top..area.bottom).contains(&hit.pt.y);
        if self.buttons(place).iter().any(|(area, _)| on(area)) {
            return true;
        }
        let port = self.rows.borrow().get(place).and_then(|row| row.place).map(|(_, port)| port);
        match (self.title(column), port) {
            _ if !self.by_device => false,
            ("Address", Some(_)) => !self.shown(place, column).0.is_empty(),
            (PORTS, Some(port)) => port.is_some(),
            _ => false,
        }
    }

    /// What stands in front of a row and at its end.
    fn draw_extras(&self, hdc: HDC, place: usize) {
        let paper = Paper { hdc };
        let px = |units: i32| units * self.control.dpi() / 96;
        let font = self.control.send(WM_GETFONT, 0, 0) as HFONT;
        for (area, text) in self.buttons(place) {
            let (line, color) = match text {
                "Remove" | "Delete" => (look::BAD_LINE, look::BAD),
                _ => (look::LINE, TEXT),
            };
            paper.round(&area, px(5), look::WHITE, line);
            paper.text(text, &area, font, color, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX);
        }
        let id = self.rows.borrow().get(place).map(|row| row.id);
        if self.ticked.is_some()
            && let Some(id) = id
        {
            let mut area = RECT { left: LVIR_LABEL as i32, ..Default::default() };
            self.control.send(LVM_GETITEMRECT, place, (&raw mut area) as LPARAM);
            let top = (area.top + area.bottom - px(15)) / 2;
            let mark = RECT { left: px(6), top, right: px(21), bottom: top + px(15) };
            paper.tick(&mark, self.ticked().contains(&id), look::MUTED);
        }
    }

    /// Widths are parts of the whole and are applied by `fit`.
    pub fn set_columns(&self, columns: &[(&'static str, i32)]) {
        if *self.columns.borrow() == columns {
            return;
        }
        self.sort.set(None);
        while self.control.send(LVM_DELETECOLUMN, 0, 0) != 0 {}
        for (index, (title, _)) in columns.iter().enumerate() {
            let mut title = wide(title);
            let column = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM,
                cx: 100,
                pszText: title.as_mut_ptr(),
                iSubItem: index as i32,
                ..Default::default()
            };
            self.control.send(LVM_INSERTCOLUMNW, index, (&raw const column) as LPARAM);
        }
        *self.columns.borrow_mut() = columns.to_vec();
        self.fitted.set(Default::default());
        self.fit();
    }

    /// Spreads the columns over the width and makes rows tall enough to read comfortably.
    pub fn fit(&self) {
        let dpi = self.control.dpi();
        let widths = |row: &TableRow| {
            let all: i32 = row.buttons.iter().map(|text| self.button_width(text) + BUTTON_GAP * dpi / 96).sum();
            all
        };
        let buttons = self.rows.borrow().iter().map(widths).max().unwrap_or(0);
        // SAFETY: the pointer is to a live value. The image list only sets the height of a row; the
        // list view frees the last one, the others are freed here.
        unsafe {
            // Without the bar at the right, which only shows when the rows do not fit.
            let now = (self.control.size().0, dpi, buttons);
            if self.fitted.replace(now) == now {
                return;
            }
            let spacer = ImageList_Create(1, self.row_height() * dpi / 96, ILC_COLOR32, 1, 1);
            let old = self.control.send(LVM_SETIMAGELIST, LVSIL_SMALL as usize, spacer);
            if old != 0 {
                ImageList_Destroy(old);
            }
        }
        let columns = self.columns.borrow().clone();
        // Those without a title hold check marks or buttons, and are as wide as these.
        let special = |index: usize| match columns[index].0 {
            "" if index == 0 => Some(30 * dpi / 96),
            "" => Some(buttons),
            _ => None,
        };
        let taken: i32 = (0..columns.len()).filter_map(special).sum();
        let width = self.control.size().0 - 1 - taken;
        let total: i32 = columns.iter().map(|(_, part)| part).sum();
        for (index, (_, part)) in columns.iter().enumerate() {
            let wide = special(index).unwrap_or(width * part / total.max(1));
            self.control.send(LVM_SETCOLUMNWIDTH, index, wide as LPARAM);
        }
    }

    /// Shown in place of rows when there are none.
    pub fn set_empty_text(&self, text: &str) {
        if *self.empty.borrow() != text {
            *self.empty.borrow_mut() = text.to_string();
            self.control.send(LVM_RESETEMPTYTEXT, 0, 0);
            self.control.redraw();
        }
    }

    /// Replaces the rows and keeps the selection on those that are still there.
    pub fn set_rows(&self, all: Vec<TableRow>, keep_selection: bool) {
        let selected = if keep_selection { self.selected() } else { Vec::new() };
        let mut rows: Vec<_> = all.iter().filter(|row| matches(row, &self.search.borrow())).cloned().collect();
        *self.all.borrow_mut() = all;
        if let Some((column, descending)) = self.sort.get() {
            if self.by_device {
                rows = sort_devices(
                    rows,
                    column,
                    descending,
                    self.is_about_device(column),
                    self.title(column) == "Address",
                );
            } else {
                sort_rows(&mut rows, column, descending);
            }
        }
        // Another order than by address mixes the networks.
        if self.by_device && self.sort.get().is_none_or(|(column, _)| self.title(column) == "Address") {
            rows = with_headings(rows);
        }
        let places: Vec<usize> = (0..rows.len()).filter(|i| selected.contains(&rows[*i].id)).collect();
        let count = rows.len();
        *self.rows.borrow_mut() = rows;
        if !keep_selection || !places.is_empty() {
            self.select_none();
        }
        self.control.send(LVM_SETITEMCOUNT, count, (LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL) as LPARAM);
        for place in places {
            self.select(place);
        }
        self.fit();
        // SAFETY: a null rectangle means the whole window. Nothing is erased, which avoids flicker.
        unsafe { InvalidateRect(self.control.0, null(), 0) };
    }

    /// Shows only rows with all of these words, in any column.
    pub fn search(&self, text: &str) {
        *self.search.borrow_mut() = text.to_lowercase().split_whitespace().map(String::from).collect();
        self.set_rows(self.all.take(), true);
    }

    fn title(&self, column: usize) -> &'static str {
        self.columns.borrow().get(column).map_or("", |c| c.0)
    }

    fn is_about_device(&self, column: usize) -> bool {
        self.by_device && ABOUT_DEVICE.contains(&self.title(column))
    }

    /// What a cell shows, and whether that is a smaller matter. What is the same for all ports of a device shows
    /// once, and its further lines go beside the next ports.
    fn shown(&self, place: usize, column: usize) -> (String, bool) {
        let rows = self.rows.borrow();
        let Some(row) = rows.get(place) else { return Default::default() };
        let Some(cell) = row.cells.get(column) else { return Default::default() };
        if !self.is_about_device(column) || row.is_heading() {
            return (cell.clone(), false);
        }
        let same = |other: &&TableRow| other.ip() == row.ip() && other.cells.get(column) == Some(cell);
        let line = rows[..place].iter().rev().take_while(same).count();
        let last = !rows.get(place + 1).as_ref().is_some_and(same);
        let mut lines = cell.split('\n').skip(line);
        let text = if last { lines.collect::<Vec<_>>().join(", ") } else { lines.next().unwrap_or_default().into() };
        (text, line > 0)
    }

    /// Whether the next row is about another device.
    fn ends_device(&self, place: usize) -> bool {
        let rows = self.rows.borrow();
        let ip = |place: usize| rows.get(place).and_then(TableRow::ip);
        !self.by_device || ip(place).is_none() || ip(place) != ip(place + 1)
    }

    fn state(&self, place: WPARAM, state: u32) {
        let item = LVITEMW { stateMask: LVIS_SELECTED | LVIS_FOCUSED, state, ..Default::default() };
        self.control.send(LVM_SETITEMSTATE, place, (&raw const item) as LPARAM);
    }

    fn select_none(&self) {
        self.state(WPARAM::MAX, 0);
    }

    pub fn select(&self, place: usize) {
        self.state(place, LVIS_SELECTED | LVIS_FOCUSED);
        self.control.send(LVM_ENSUREVISIBLE, place, 0);
    }

    fn selected_places(&self) -> Vec<usize> {
        let mut places = Vec::new();
        let mut from = WPARAM::MAX;
        while let Ok(place) = usize::try_from(self.control.send(LVM_GETNEXTITEM, from, LVNI_SELECTED as LPARAM)) {
            places.push(place);
            from = place;
        }
        places
    }

    /// The ids of the selected rows, from top to bottom.
    pub fn selected(&self) -> Vec<i64> {
        let places = self.selected_places();
        let rows = self.rows.borrow();
        places.iter().filter_map(|i| rows.get(*i)).filter(|row| !row.is_heading()).map(|row| row.id).collect()
    }

    /// The first cell of the first selected row.
    pub fn selected_name(&self) -> Option<String> {
        self.selected_cell(0)
    }

    pub fn selected_cell(&self, column: usize) -> Option<String> {
        let place = *self.selected_places().first()?;
        self.rows.borrow().get(place)?.cells.get(column).cloned()
    }

    /// What this port said in the scan.
    pub fn says(&self, ip: IpAddr, port: Option<u16>) -> String {
        let columns = self.columns.borrow();
        let column = columns.iter().position(|c| c.0 == "What it says");
        let rows = self.rows.borrow();
        let row = rows.iter().find(|row| port.is_some() && row.place == Some((ip, port)));
        row.zip(column).and_then(|(row, column)| row.cells.get(column).cloned()).unwrap_or_default()
    }

    /// The devices of the selected rows.
    pub fn selected_devices(&self) -> Vec<(IpAddr, Option<u16>)> {
        let places = self.selected_places();
        let rows = self.rows.borrow();
        places.iter().filter_map(|i| rows.get(*i)?.place).collect()
    }

    pub fn copy(&self) {
        let places = self.selected_places();
        let lines: Vec<String> = {
            let rows = self.rows.borrow();
            let rows = places.iter().filter_map(|i| rows.get(*i)).filter(|row| !row.is_heading());
            rows.map(|row| row.cells.join("\t").replace('\n', ", ")).collect()
        };
        if !lines.is_empty() {
            copy_text(&lines.join("\r\n"));
        }
    }

    /// Answers the messages every table sends.
    ///
    /// # Safety
    /// `header` must be the header of a live notification that came from this table.
    pub unsafe fn notified(&self, header: *const NMHDR) -> Said {
        // SAFETY: the code of a notification tells which struct its header is the start of.
        unsafe {
            match (*header).code {
                LVN_GETDISPINFOW => {
                    let item = &mut (*header.cast_mut().cast::<NMLVDISPINFOW>()).item;
                    if item.mask & LVIF_TEXT != 0 && !item.pszText.is_null() && item.cchTextMax > 0 {
                        let (text, _) = self.shown(item.iItem as usize, item.iSubItem as usize);
                        let room = item.cchTextMax as usize - 1;
                        let mut length = 0;
                        for unit in text.encode_utf16().filter(|u| *u != 0).take(room) {
                            *item.pszText.add(length) = unit;
                            length += 1;
                        }
                        *item.pszText.add(length) = 0;
                    }
                    Said::Answer(0)
                }
                LVN_GETEMPTYMARKUP => {
                    let markup = &mut *header.cast_mut().cast::<NMLVEMPTYMARKUP>();
                    markup.dwFlags = EMF_CENTERED;
                    let text = wide(&self.empty.borrow());
                    let room = markup.szMarkup.len() - 1;
                    for (slot, unit) in markup.szMarkup.iter_mut().zip(text.into_iter().take(room).chain([0])) {
                        *slot = unit;
                    }
                    Said::Answer(1)
                }
                NM_CUSTOMDRAW => {
                    let draw = &mut *header.cast_mut().cast::<NMLVCUSTOMDRAW>();
                    let answer = match draw.nmcd.dwDrawStage {
                        CDDS_PREPAINT => CDRF_NOTIFYITEMDRAW,
                        CDDS_ITEMPREPAINT => {
                            let rows = self.rows.borrow();
                            match rows.get(draw.nmcd.dwItemSpec).filter(|row| row.is_heading()) {
                                Some(row) => {
                                    look::draw_group(self.control, &draw.nmcd, &row.cells[0]);
                                    CDRF_SKIPDEFAULT
                                }
                                None => {
                                    look::clear_row(self.control, &draw.nmcd);
                                    CDRF_NOTIFYSUBITEMDRAW | CDRF_NOTIFYPOSTPAINT
                                }
                            }
                        }
                        CDDS_ITEMPOSTPAINT => {
                            self.draw_extras(draw.nmcd.hdc, draw.nmcd.dwItemSpec);
                            if self.ends_device(draw.nmcd.dwItemSpec) {
                                let color = if self.by_device { look::DIVIDER } else { look::LINE };
                                look::line_under_row(self.control, &draw.nmcd, color);
                            }
                            CDRF_DODEFAULT
                        }
                        stage if stage == CDDS_ITEMPREPAINT | CDDS_SUBITEM => {
                            let fixed = matches!(self.title(draw.iSubItem as usize), "Address" | PORTS | "Service");
                            let normal = self.control.send(WM_GETFONT, 0, 0) as HFONT;
                            let fixed = fixed && self.by_device && !self.fixed.get().is_null();
                            SelectObject(draw.nmcd.hdc, if fixed { self.fixed.get() } else { normal });
                            let rows = self.rows.borrow();
                            let special = rows.get(draw.nmcd.dwItemSpec).and_then(|row| row.color);
                            // A high-contrast theme has its own colour for a chosen row.
                            if !look::high_contrast() {
                                let column = draw.iSubItem as usize;
                                let small = self.is_about_device(column) && self.shown(draw.nmcd.dwItemSpec, column).1;
                                let usual = if small { MUTED } else { TEXT };
                                draw.clrText = special.filter(|(at, _)| *at == column).map_or(usual, |c| c.1);
                            }
                            CDRF_NEWFONT
                        }
                        _ => CDRF_DODEFAULT,
                    };
                    Said::Answer(answer as LRESULT)
                }
                LVN_ITEMCHANGED => {
                    let change = &*header.cast::<NMLISTVIEW>();
                    let before_and_after = change.uOldState ^ change.uNewState;
                    if before_and_after & LVIS_SELECTED != 0 { Said::Selection } else { Said::Nothing }
                }
                LVN_ODSTATECHANGED => Said::Selection,
                LVN_COLUMNCLICK => {
                    self.sort_by((*header.cast::<NMLISTVIEW>()).iSubItem as usize);
                    Said::Nothing
                }
                LVN_KEYDOWN => {
                    let key = (*header.cast::<NMLVKEYDOWN>()).wVKey;
                    let selected = self.selected();
                    let place = self.selected_devices().first().copied();
                    let shift = GetKeyState(VK_SHIFT as i32) < 0;
                    match (key, selected.first()) {
                        (VK_SPACE, Some(id)) if self.ticked.is_some() => {
                            self.flip_tick(*id);
                            return Said::Ticked;
                        }
                        (VK_SPACE, _) => return place.map_or(Said::Press, |(ip, port)| Said::Place(ip, port)),
                        (VK_DELETE, Some(id)) => {
                            let gone = ["Remove", "Delete"];
                            let button = self.selected_buttons().into_iter().find(|text| gone.contains(text));
                            return button.map_or(Said::Nothing, |text| Said::Button(text, *id));
                        }
                        (VK_APPS, Some(_)) => return Said::RightClick,
                        (VK_F10, Some(_)) if shift => return Said::RightClick,
                        _ => {}
                    }
                    if GetKeyState(VK_CONTROL as i32) < 0 {
                        match key {
                            0x43 => self.copy(),
                            0x41 => self.state(WPARAM::MAX, LVIS_SELECTED),
                            _ => {}
                        }
                    }
                    Said::Nothing
                }
                NM_CLICK => {
                    let click = &*header.cast::<NMITEMACTIVATE>();
                    self.click(click.iItem, click.iSubItem, click.ptAction)
                }
                // The second click of a quick pair opens the row, unless it is on a check mark or button.
                NM_DBLCLK => {
                    let click = &*header.cast::<NMITEMACTIVATE>();
                    match self.click(click.iItem, click.iSubItem, click.ptAction) {
                        Said::Press if !self.by_device => Said::DoubleClick,
                        Said::Ticked => Said::Ticked,
                        _ => Said::Nothing,
                    }
                }
                NM_RETURN => match self.selected_devices().first() {
                    Some((ip, port)) => Said::Place(*ip, *port),
                    None => Said::DoubleClick,
                },
                NM_RCLICK => Said::RightClick,
                _ => Said::Nothing,
            }
        }
    }

    fn sort_by(&self, column: usize) {
        if self.title(column).is_empty() {
            return;
        }
        let descending = matches!(self.sort.get(), Some((old, false)) if old == column);
        self.sort.set(Some((column, descending)));
        self.set_rows(self.all.take(), true);
        let header = Control(self.control.send(LVM_GETHEADER, 0, 0) as HWND);
        for index in 0..self.columns.borrow().len() {
            let arrow = match (index == column, descending) {
                (false, _) => 0,
                (true, false) => HDF_SORTUP,
                (true, true) => HDF_SORTDOWN,
            };
            let item = HDITEMW { mask: HDI_FORMAT, fmt: HDF_LEFT | HDF_STRING | arrow, ..Default::default() };
            header.send(HDM_SETITEMW, index, (&raw const item) as LPARAM);
        }
    }
}

fn matches(row: &TableRow, words: &[String]) -> bool {
    words.iter().all(|word| row.cells.iter().any(|cell| cell.to_lowercase().contains(word)))
}

/// Sorts the devices, and the ports inside each device, so that the rows of a device stay together.
fn sort_devices(
    rows: Vec<TableRow>,
    column: usize,
    descending: bool,
    about_device: bool,
    by_address: bool,
) -> Vec<TableRow> {
    let mut devices: Vec<Vec<TableRow>> = rows.chunk_by(|a, b| a.ip() == b.ip()).map(<[TableRow]>::to_vec).collect();
    if !about_device {
        devices.iter_mut().for_each(|rows| sort_rows(rows, column, descending));
    }
    let cell = |rows: &Vec<TableRow>| rows[0].cells.get(column).cloned().unwrap_or_default();
    devices.sort_by(|a, b| {
        let same_network = a[0].network == b[0].network;
        let by_cell = same_network || !by_address;
        let order = if by_cell { natural(&cell(a), &cell(b)) } else { natural(&a[0].network, &b[0].network) };
        if descending { order.reverse() } else { order }
    });
    devices.concat()
}

/// Puts a heading above the devices of each network when there is more than one.
fn with_headings(rows: Vec<TableRow>) -> Vec<TableRow> {
    let networks: Vec<&[TableRow]> = rows.chunk_by(|a, b| a.network == b.network).collect();
    if networks.len() < 2 {
        return rows;
    }
    let mut all = Vec::with_capacity(rows.len() + networks.len());
    for network in networks {
        let devices = match network.chunk_by(|a, b| a.ip() == b.ip()).count() {
            1 => "1 address".to_string(),
            many => format!("{many} addresses"),
        };
        let text = format!("{}   {devices}", network[0].network);
        all.push(TableRow { id: HEADING, cells: vec![text], ..Default::default() });
        all.extend_from_slice(network);
    }
    all
}

fn sort_rows(rows: &mut [TableRow], column: usize, descending: bool) {
    let cell = |row: &TableRow| row.cells.get(column).cloned().unwrap_or_default();
    rows.sort_by(|a, b| {
        let order = natural(&cell(a), &cell(b));
        if descending { order.reverse() } else { order }
    });
}

/// Compares runs of digits as numbers, so 10.0.0.9 comes before 10.0.0.10.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
        let (in_a, in_b) = (digits(a), digits(b));
        if in_a > 0 && in_b > 0 {
            let number = |text: &str| text.trim_start_matches('0').to_string();
            let (first, second) = (number(&a[..in_a]), number(&b[..in_b]));
            match first.len().cmp(&second.len()).then(first.cmp(&second)) {
                Ordering::Equal => (a, b) = (&a[in_a..], &b[in_b..]),
                other => return other,
            }
            continue;
        }
        let (first, second) = (a.chars().next(), b.chars().next());
        match (first, second) {
            (Some(x), Some(y)) => match x.to_lowercase().cmp(y.to_lowercase()) {
                Ordering::Equal => (a, b) = (&a[x.len_utf8()..], &b[y.len_utf8()..]),
                other => return other,
            },
            _ => return first.cmp(&second),
        }
    }
}

pub fn copy_text(text: &str) {
    const UNICODE_TEXT: u32 = 13;
    let text = wide(text);
    // SAFETY: the block has room for the whole text. After success it belongs to the clipboard, and
    // after a failure it is freed here.
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let block = GlobalAlloc(GMEM_MOVEABLE, text.len() * 2);
        let start = if block.is_null() { null_mut() } else { GlobalLock(block).cast::<u16>() };
        if !start.is_null() {
            start.copy_from_nonoverlapping(text.as_ptr(), text.len());
            GlobalUnlock(block);
            if SetClipboardData(UNICODE_TEXT, block).is_null() {
                GlobalFree(block);
            }
        }
        CloseClipboard();
    }
}

pub fn message(owner: HWND, text: &str, icon: MESSAGEBOX_STYLE) {
    let title = wide(harms_network_scanner_windows_gui_only::DISPLAY_NAME);
    // SAFETY: both texts end with a zero and outlive the call.
    unsafe { MessageBoxW(owner, wide(text).as_ptr(), title.as_ptr(), MB_OK | icon) };
}

pub fn ask(owner: HWND, question: &str) -> bool {
    let title = wide(harms_network_scanner_windows_gui_only::DISPLAY_NAME);
    let style = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2;
    // SAFETY: both texts end with a zero and outlive the call.
    unsafe { MessageBoxW(owner, wide(question).as_ptr(), title.as_ptr(), style) == IDYES }
}

/// For what cannot simply be undone. Enter and Escape both mean no.
pub fn ask_careful(owner: HWND, question: &str) -> bool {
    let title = wide(harms_network_scanner_windows_gui_only::DISPLAY_NAME);
    let style = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
    // SAFETY: both texts end with a zero and outlive the call.
    unsafe { MessageBoxW(owner, wide(question).as_ptr(), title.as_ptr(), style) == IDYES }
}

/// Yes, no, or `None` to do nothing at all.
pub fn ask_or_cancel(owner: HWND, question: &str) -> Option<bool> {
    let title = wide(harms_network_scanner_windows_gui_only::DISPLAY_NAME);
    let style = MB_YESNOCANCEL | MB_ICONQUESTION;
    // SAFETY: both texts end with a zero and outlive the call.
    match unsafe { MessageBoxW(owner, wide(question).as_ptr(), title.as_ptr(), style) } {
        IDYES => Some(true),
        IDNO => Some(false),
        _ => None,
    }
}

/// Handles the next message while a box over the window is open.
pub fn wait_for_message(window: Control) {
    // SAFETY: the message is live, and the window belongs to this thread.
    unsafe {
        let mut message: MSG = std::mem::zeroed();
        if GetMessageW(&mut message, null_mut(), 0, 0) <= 0 {
            // The program ends, so the loop outside has to see this too.
            PostQuitMessage(message.wParam as i32);
            window.send(WM_CLOSE, 0, 0);
        } else if IsDialogMessageW(window.0, &message) == 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

/// The hand that shows that a click opens something.
pub fn show_hand() {
    // SAFETY: a cursor of Windows itself, never freed.
    unsafe { SetCursor(LoadCursorW(null_mut(), IDC_HAND)) };
}

/// Shows a menu at the mouse and returns the number of the chosen line, counted from 1.
pub fn popup(owner: HWND, lines: &[(&str, bool)]) -> usize {
    // SAFETY: the menu is made, shown and freed here; the texts end with a zero and are copied.
    unsafe {
        let menu = CreatePopupMenu();
        for (index, (text, enabled)) in lines.iter().enumerate() {
            let state = if *enabled { MF_ENABLED } else { MF_GRAYED };
            AppendMenuW(menu, MF_STRING | state, index + 1, wide(text).as_ptr());
        }
        let mut at = POINT::default();
        GetCursorPos(&mut at);
        let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, 0, owner, null());
        DestroyMenu(menu);
        chosen.max(0) as usize
    }
}

/// Opens a web address, a network folder or a program the way a double-click would.
pub fn open_outside(owner: HWND, what: &str, arguments: &str) -> bool {
    let (what, arguments, how) = (wide(what), wide(arguments), wide("open"));
    // SAFETY: all texts end with a zero and outlive the call.
    let result =
        unsafe { ShellExecuteW(owner, how.as_ptr(), what.as_ptr(), arguments.as_ptr(), null(), SW_SHOWNORMAL) };
    result as usize > 32 // smaller numbers are errors
}

/// Asks where to save. `None` when the person changed their mind.
pub fn ask_where_to_save(owner: HWND, name: &str, extension: &str) -> Option<PathBuf> {
    file_dialog(owner, name, extension, true)
}

pub fn ask_what_to_open(owner: HWND, extension: &str) -> Option<PathBuf> {
    file_dialog(owner, "", extension, false)
}

fn file_dialog(owner: HWND, name: &str, extension: &str, save: bool) -> Option<PathBuf> {
    let mut path = [0u16; 1024];
    for (slot, unit) in path.iter_mut().zip(name.encode_utf16()) {
        *slot = unit;
    }
    let filter: Vec<u16> = format!("{} file\0*.{extension}\0\0", extension.to_uppercase()).encode_utf16().collect();
    let extension = wide(extension);
    // SAFETY: every pointer is to a live value, and the path buffer has the length given.
    unsafe {
        let mut dialog: OPENFILENAMEW = std::mem::zeroed();
        dialog.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        dialog.hwndOwner = owner;
        dialog.lpstrFilter = filter.as_ptr();
        dialog.lpstrFile = path.as_mut_ptr();
        dialog.nMaxFile = path.len() as u32;
        dialog.lpstrDefExt = extension.as_ptr();
        dialog.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
        let chosen = if save {
            dialog.Flags &= !OFN_FILEMUSTEXIST;
            GetSaveFileNameW(&mut dialog)
        } else {
            GetOpenFileNameW(&mut dialog)
        };
        if chosen == 0 {
            return None;
        }
    }
    let length = path.iter().position(|unit| *unit == 0)?;
    Some(PathBuf::from(String::from_utf16(&path[..length]).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_ports_sort_as_people_expect() {
        let mut list = ["10.0.0.10", "10.0.0.9", "9.0.0.1", "", "443/tcp", "80/tcp", "B", "a"];
        list.sort_by(|a, b| natural(a, b));
        assert_eq!(list, ["", "9.0.0.1", "10.0.0.9", "10.0.0.10", "80/tcp", "443/tcp", "a", "B"]);
    }
}
