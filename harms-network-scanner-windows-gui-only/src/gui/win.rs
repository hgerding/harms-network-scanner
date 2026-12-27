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
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, SystemParametersInfoForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetKeyState, SetFocus, VK_CONTROL, VK_SPACE};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// These are missing from windows-sys, or sit in a part of it that is otherwise not needed.
pub const SS_OWNERDRAW: u32 = 0x0D;
pub const SS_NOPREFIX: u32 = 0x80;
pub const SS_CENTERIMAGE: u32 = 0x200;
const LVM_RESETEMPTYTEXT: u32 = LVM_FIRST + 84;

pub const WHITE: COLORREF = 0xFF_FFFF;

/// Colours are written as people know them from the web. Windows wants them backwards.
pub const fn rgb(web: u32) -> COLORREF {
    (web >> 16) | (web & 0xFF00) | (web & 0xFF) << 16
}

pub const TEXT: COLORREF = rgb(0x17211F);
pub const MUTED: COLORREF = rgb(0x5B6966);
pub const GOOD: COLORREF = rgb(0x0B6B5D);
pub const BAD: COLORREF = rgb(0xA92D22);
pub const ACCENT: COLORREF = rgb(0x0B6B5D);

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
    }

    pub fn show(self, visible: bool) {
        // SAFETY: takes any handle.
        unsafe { ShowWindow(self.0, if visible { SW_SHOW } else { SW_HIDE }) };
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
        // SAFETY: takes any handle and plain numbers.
        unsafe { SetWindowPos(self.0, null_mut(), x, y, width.max(0), height.max(0), HOW) };
    }

    /// Makes Tab visit this control right after the other one.
    pub fn follow(self, other: Self) {
        const HOW: SET_WINDOW_POS_FLAGS = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
        // SAFETY: takes any handles.
        unsafe { SetWindowPos(self.0, other.0, 0, 0, 0, 0, HOW) };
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
    pub number: HFONT,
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
                normal: make(105, 0, None),
                bold: make(105, 600, None),
                heading: make(175, 600, None),
                number: make(190, 600, None),
                fixed: make(105, 400, Some("Consolas")),
                icons: make(130, 400, Some("Segoe MDL2 Assets")),
            }
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for font in [self.normal, self.bold, self.heading, self.number, self.fixed, self.icons] {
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
            let brush = CreateSolidBrush(color);
            FillRect(self.hdc, area, brush);
            DeleteObject(brush);
        }
    }

    pub fn round(&self, area: &RECT, radius: i32, inside: COLORREF, edge: COLORREF) {
        // SAFETY: as above; the old pen and brush are put back before the new ones are freed.
        unsafe {
            let (brush, pen) = (CreateSolidBrush(inside), CreatePen(PS_SOLID, 1, edge));
            let old = (SelectObject(self.hdc, brush), SelectObject(self.hdc, pen));
            RoundRect(self.hdc, area.left, area.top, area.right, area.bottom, radius, radius);
            SelectObject(self.hdc, old.0);
            SelectObject(self.hdc, old.1);
            DeleteObject(brush);
            DeleteObject(pen);
        }
    }

    pub fn text(&self, text: &str, area: &RECT, font: HFONT, color: COLORREF, how: DRAW_TEXT_FORMAT) {
        let text = wide(text);
        let mut area = *area;
        // SAFETY: the text ends with a zero, which -1 relies on; the old font is put back.
        unsafe {
            let old = SelectObject(self.hdc, font);
            SetBkMode(self.hdc, TRANSPARENT as i32);
            SetTextColor(self.hdc, color);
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
}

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
}

/// What a message from a table means for the program.
pub enum Said {
    Nothing,
    RightClick,
    Selection,
    DoubleClick,
    /// A click on a row, or the space bar.
    Press,
    Answer(LRESULT),
}

impl Table {
    pub fn new(parent: HWND, id: u16, name: &str, many: bool) -> Self {
        let style = LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS | if many { 0 } else { LVS_SINGLESEL };
        let control = Control::new(parent, "SysListView32", name, WS_VISIBLE | WS_TABSTOP | WS_BORDER | style, 0, id);
        let looks = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
        control.send(LVM_SETEXTENDEDLISTVIEWSTYLE, 0, looks as LPARAM);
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
        self.fit();
    }

    /// Spreads the columns over the width and makes rows tall enough to read comfortably.
    pub fn fit(&self) {
        let dpi = self.control.dpi();
        let mut area = RECT::default();
        // SAFETY: the pointer is to a live value. The image list only sets the height of a row; the
        // list view frees the last one, the others are freed here.
        unsafe {
            GetWindowRect(self.control.0, &mut area);
            let spacer = ImageList_Create(1, 26 * dpi / 96, ILC_COLOR32, 1, 1);
            let old = self.control.send(LVM_SETIMAGELIST, LVSIL_SMALL as usize, spacer);
            if old != 0 {
                ImageList_Destroy(old);
            }
        }
        let width = area.right - area.left - 22 * dpi / 96;
        let columns = self.columns.borrow().clone();
        let total: i32 = columns.iter().map(|(_, part)| part).sum();
        for (index, (_, part)) in columns.iter().enumerate() {
            self.control.send(LVM_SETCOLUMNWIDTH, index, (width * part / total.max(1)) as LPARAM);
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
            sort_rows(&mut rows, column, descending);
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
        // SAFETY: a null rectangle means the whole window. Nothing is erased, which avoids flicker.
        unsafe { InvalidateRect(self.control.0, null(), 0) };
    }

    /// Shows only rows with all of these words, in any column.
    pub fn search(&self, text: &str) {
        *self.search.borrow_mut() = text.to_lowercase().split_whitespace().map(String::from).collect();
        self.set_rows(self.all.take(), true);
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

    pub fn select_id(&self, id: i64) {
        let place = self.rows.borrow().iter().position(|row| row.id == id);
        if let Some(place) = place {
            self.select_none();
            self.select(place);
        }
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
        places.iter().filter_map(|i| rows.get(*i)).map(|row| row.id).collect()
    }

    /// The first cell of the first selected row.
    pub fn selected_name(&self) -> Option<String> {
        self.selected_cell(0)
    }

    pub fn selected_cell(&self, column: usize) -> Option<String> {
        let place = *self.selected_places().first()?;
        self.rows.borrow().get(place)?.cells.get(column).cloned()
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
            places.iter().filter_map(|i| rows.get(*i)).map(|row| row.cells.join("\t")).collect()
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
                        let rows = self.rows.borrow();
                        let cell = rows.get(item.iItem as usize).and_then(|row| row.cells.get(item.iSubItem as usize));
                        let room = item.cchTextMax as usize - 1;
                        let mut length = 0;
                        for unit in cell.map_or("", String::as_str).encode_utf16().filter(|u| *u != 0).take(room) {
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
                        CDDS_ITEMPREPAINT => CDRF_NOTIFYSUBITEMDRAW,
                        stage if stage == CDDS_ITEMPREPAINT | CDDS_SUBITEM => {
                            let rows = self.rows.borrow();
                            let special = rows.get(draw.nmcd.dwItemSpec).and_then(|row| row.color);
                            draw.clrText =
                                special.filter(|(at, _)| *at == draw.iSubItem as usize).map_or(TEXT, |c| c.1);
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
                    if key == VK_SPACE {
                        return Said::Press;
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
                NM_DBLCLK if (*header.cast::<NMITEMACTIVATE>()).iItem >= 0 => Said::DoubleClick,
                NM_CLICK if (*header.cast::<NMITEMACTIVATE>()).iItem >= 0 => Said::Press,
                NM_RETURN => Said::DoubleClick,
                NM_RCLICK => Said::RightClick,
                _ => Said::Nothing,
            }
        }
    }

    fn sort_by(&self, column: usize) {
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

/// A box with its own words on the buttons, next to "Close". Returns which of them was pressed.
pub fn choose(owner: HWND, heading: &str, text: &str, buttons: &[&str]) -> Option<usize> {
    const FIRST: i32 = 100;
    type Show = unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut i32) -> i32;
    let title = wide(harms_network_scanner_windows_gui_only::DISPLAY_NAME);
    let (heading, content) = (wide(heading), wide(text));
    let texts: Vec<_> = buttons.iter().map(|text| wide(text)).collect();
    let list =
        (FIRST..).zip(&texts).map(|(id, text)| TASKDIALOG_BUTTON { nButtonID: id, pszButtonText: text.as_ptr() });
    let list: Vec<_> = list.collect();
    let mut chosen = 0;
    // SAFETY: the function has this type since Windows Vista, and every pointer is to a live value. It is
    // looked up here because the old version of the library, which programs without a manifest get, lacks it.
    let shown = unsafe {
        let library = LoadLibraryW(wide("comctl32.dll").as_ptr());
        GetProcAddress(library, c"TaskDialogIndirect".as_ptr().cast()).is_some_and(|show| {
            let show: Show = std::mem::transmute(show);
            let mut config: TASKDIALOGCONFIG = std::mem::zeroed();
            config.cbSize = size_of::<TASKDIALOGCONFIG>() as u32;
            config.hwndParent = owner;
            config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW;
            config.dwCommonButtons = TDCBF_CLOSE_BUTTON;
            config.pszWindowTitle = title.as_ptr();
            config.pszMainInstruction = heading.as_ptr();
            config.pszContent = content.as_ptr();
            config.cButtons = list.len() as u32;
            config.pButtons = list.as_ptr();
            show(&config, &mut chosen, null_mut(), null_mut()) == 0
        })
    };
    if !shown {
        return ask(owner, &format!("{text}\n\n{}?", buttons.first()?)).then_some(0);
    }
    usize::try_from(chosen - FIRST).ok().filter(|chosen| *chosen < buttons.len())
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
