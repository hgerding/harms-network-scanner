//! The window: a menu at the left, one page at the right. Plain Windows controls, no web page inside.
//!
//! Everything here runs on one thread. Scans run on their own thread and leave their news in `Job`,
//! where a timer picks it up. Fields that change sit in cells, and no borrow is held across a call
//! that sends a message, because Windows may call straight back into `handle`.

mod device;
mod history;
mod look;
mod other;
mod scan;
mod settings;
mod win;

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::ptr::{null, null_mut};

use harms_network_scanner_windows_gui_only::check::Report;
use harms_network_scanner_windows_gui_only::makers::Makers;
use harms_network_scanner_windows_gui_only::net::Interface;
use harms_network_scanner_windows_gui_only::settings::{Paths, Settings};
use harms_network_scanner_windows_gui_only::store::Store;
use harms_network_scanner_windows_gui_only::{DISPLAY_NAME, Error, NOTICE, Proto, Result};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL, VK_F, VK_F1, VK_SHIFT, VK_TAB};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::guide::{ABOUT_PAGE, topics};
use look::{
    ACCENT, ACCENT_HOT, BAD, FAINT, FAINT_LINE, GOOD, HOVER, LINE, MUTED, ON_ACCENT, PAGE, STOP, STOP_HOT, Scroll,
    TEXT, WHITE, Wheel,
};
use win::{Control, Fonts, Paper, SS_NOPREFIX, Said, ask, message, wide};

const MAIN_CLASS: &str = "HarmsNetworkScannerWindowsGuiOnly";
const PAGE_CLASS: &str = "HarmsNetworkScannerWindowsGuiOnlyPage";

const SIDE_WIDTH: i32 = 200;
const TOP_HEIGHT: i32 = 47;
/// Empty space beside the cards of a page, above them, between them, and inside them.
const EDGE: i32 = 18;
/// The line at the bottom of the window.
const FOOTER: i32 = 27;
const CARD: i32 = 16;
const GAP: i32 = 14;
const PAD: i32 = 14;

/// Of text fields and pull-down lists.
const FIELD_HEIGHT: i32 = 30;

/// Numbers of the controls, by which their messages are told apart.
#[rustfmt::skip]
mod id {
    pub const ENTER: u16 = 1;
    pub const ESCAPE: u16 = 2;
    pub const MENU: u16 = 100; // and the numbers after it, one for each page
    pub const HEADING: u16 = 110;
    pub const MUTED: u16 = 111;
    pub const WARNING: u16 = 112;
    pub const LABEL: u16 = 115;
    pub const START: u16 = 200;
    pub const MORE: u16 = 201;
    pub const SAVE_PROFILE: u16 = 202;
    pub const PROFILE: u16 = 203;
    pub const FIELD: u16 = 204; // any field that changes what would be scanned
    pub const TILE: u16 = 205;
    pub const OPEN_IN_HISTORY: u16 = 206;
    pub const RESULTS: u16 = 207;
    pub const COMPARE_CHOICE: u16 = 211;
    pub const ONLY_OPEN: u16 = 212;
    pub const PORT_LIST: u16 = 213;
    pub const TARGET_HELP: u16 = 214;
    pub const PORT_HELP: u16 = 215;
    pub const FIND_HELP: u16 = 220;
    pub const TECHNIQUE: u16 = 221;
    pub const CLEAR: u16 = 216;
    pub const UDP_LIST: u16 = 222;
    pub const FIND_IPV6: u16 = 223;
    pub const SCANS: u16 = 300;
    pub const DETAILS: u16 = 301;
    pub const COMPARE_LAST: u16 = 302;
    pub const COMPARE_ORIGINAL: u16 = 306;
    pub const MARK_ORIGINAL: u16 = 307;
    pub const EXPORT_CSV: u16 = 303;
    pub const EXPORT_JSON: u16 = 304;
    pub const PROFILES: u16 = 400;
    pub const SCHEDULES: u16 = 403;
    pub const ADD_SCHEDULE: u16 = 404;
    pub const ADAPTERS: u16 = 500;
    pub const REFRESH_ADAPTERS: u16 = 502;
    pub const TOPICS: u16 = 503;
    pub const COPY_COMMAND: u16 = 506;
    pub const COPY_TASK: u16 = 507;
    pub const COPY_LINUX: u16 = 508;
    pub const COPY_CRON: u16 = 509;
    pub const PAGE_HELP: u16 = 504;
    pub const HOURS: u16 = 510;
    pub const REPEAT_PROFILE: u16 = 512;
    pub const CLOSE_COMMANDS: u16 = 513;
    pub const COMPARE_TWO: u16 = 305;
    pub const BACK: u16 = 308;
    pub const MY_LISTS: u16 = 620;
    pub const LIST_PORTS: u16 = 621;
    pub const EMPTY_LIST: u16 = 622;
    pub const READY_MADE: u16 = 623;
    pub const RESPONSIBLE: u16 = 700;
    pub const ABOUT: u16 = 701;
    /// The box that asks what to do with an address.
    pub const BOX_OPEN: u16 = 800;
    pub const BOX_TRY: u16 = 801;
    pub const BOX_COPY: u16 = 802;
    pub const BOX_COPY_PORT: u16 = 803;
    pub const BOX_CLOSE: u16 = 804;
    pub const SEE_COMMAND: u16 = 511;
    pub const LISTS: u16 = 600;
    pub const SAVE_LIST: u16 = 601;
    pub const MENU_PLACE: u16 = 603;
    pub const OPEN_FOLDER: u16 = 604;
    pub const UPDATE_MAKERS: u16 = 605;
    pub const IMPORT_MAKERS: u16 = 606;
    pub const EXPORT_LISTS: u16 = 608;
    pub const IMPORT_LISTS: u16 = 609;
    pub const START_FRESH: u16 = 610;
    pub const RESET: u16 = 611;
    pub const CLEAR_SETTINGS: u16 = 614;
    pub const ERASE_SCANS: u16 = 615;
    pub const BACKUPS: u16 = 616;
    pub const PORT_REGISTRY: u16 = 619;
    pub const USE_GATEWAY: u16 = 612;
    pub const LEAVE_OUT_GATEWAY: u16 = 613;
    pub const SHOW_MAKERS: u16 = 217;
    pub const REFRESH_SEND: u16 = 218;
    pub const SEARCH: u16 = 219;
    pub const USE_AGAIN: u16 = 309;
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Scan,
    History,
    Profiles,
    Adapters,
    Settings,
    Guide,
}

/// The pages with their name in the menu and their picture in the Windows icon font.
const PAGES: [(Page, &str, &str); 6] = [
    (Page::Scan, "&Scan", "\u{E721}"),
    (Page::History, "&History", "\u{E81C}"),
    (Page::Profiles, "&Profiles and schedules", "\u{E787}"),
    (Page::Adapters, "&Adapters", "\u{E839}"),
    (Page::Settings, "S&ettings", "\u{E713}"),
    (Page::Guide, "&Guide", "\u{E897}"),
];

/// Timers.
const TICK: usize = 1; // news from a running scan
const SOON: usize = 2; // after typing or selecting has paused
const SCHEDULES: usize = 3;

struct App {
    main: Control,
    paths: Paths,
    store: Store,
    settings: RefCell<Settings>,
    fonts: RefCell<Fonts>,
    menu: [Control; PAGES.len()],
    pages: [Control; PAGES.len()],
    /// A question mark on every page but the guide itself.
    page_help: [Control; PAGES.len() - 1],
    search: [Control; PAGES.len() - 1],
    page: Cell<Page>,
    /// Below every page.
    responsible: Control,
    /// The button that was pressed in the box over the window, or 0. `None` without a box.
    boxed: Cell<Option<u16>>,
    /// Size, dots per inch and place of the menu when the window was last drawn whole.
    drawn: Cell<(i32, i32, i32, bool)>,
    /// The button under the mouse.
    hot: Cell<HWND>,
    scan: scan::ScanPage,
    history: history::HistoryPage,
    other: other::OtherPages,
    options: settings::SettingsPage,
    makers: RefCell<Makers>,
    /// The network adapters as they were when last looked up.
    adapters: RefCell<Vec<Interface>>,
}

thread_local! {
    /// Set once, when every control exists. Lives as long as the program.
    static APP: Cell<Option<&'static App>> = const { Cell::new(None) };
}

/// Opens the window and stays until it is closed.
pub fn run(folder: Option<&str>) -> Result<()> {
    let paths = Paths::find(folder.map(Path::new))?;
    let result = Settings::read(&paths.settings).and_then(|(settings, report)| {
        let store = Store::open(&paths.database)?;
        open(paths, store, settings, &report)
    });
    if let Err(error) = &result {
        // There may be no console to print to.
        message(null_mut(), &error.to_string(), MB_ICONERROR);
    }
    result
}

fn open(paths: Paths, store: Store, settings: Settings, report: &Report) -> Result<()> {
    // SAFETY: plain start-up calls. Every pointer is to a live value, every text ends with a zero, and
    // the window procedures have the right signature and stay for the life of the program.
    unsafe {
        let mut owners = [0u32; 2];
        // Alone in the console means Windows made it for a double-click, so close that empty box.
        if GetConsoleProcessList(owners.as_mut_ptr(), 2) == 1 {
            FreeConsole();
        }
        // The manifest says so too; this is for builds without one.
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let kinds = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES,
        };
        InitCommonControlsEx(&kinds);

        let instance = GetModuleHandleW(null());
        // The logo is part of the program, with the number that build.rs gives it.
        let logo = |width, height| {
            let (width, height) = (GetSystemMetrics(width), GetSystemMetrics(height));
            LoadImageW(instance, std::ptr::without_provenance(1), IMAGE_ICON, width, height, LR_SHARED)
        };
        let names = [wide(MAIN_CLASS), wide(PAGE_CLASS)];
        let mut class: WNDCLASSEXW = std::mem::zeroed();
        class.cbSize = size_of::<WNDCLASSEXW>() as u32;
        class.hInstance = instance;
        class.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        class.hIcon = logo(SM_CXICON, SM_CYICON);
        class.hIconSm = logo(SM_CXSMICON, SM_CYSMICON);
        class.lpfnWndProc = Some(main_window);
        class.lpszClassName = names[0].as_ptr();
        RegisterClassExW(&class);
        class.lpfnWndProc = Some(page_window);
        class.lpszClassName = names[1].as_ptr();
        RegisterClassExW(&class);

        let main = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            names[0].as_ptr(),
            wide(DISPLAY_NAME).as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if main.is_null() {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let app: &'static App = Box::leak(Box::new(App::new(Control(main), paths, store, settings)));
        APP.set(Some(app));
        app.start();
        app.show_mistakes(report);

        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            let typed = (WM_KEYFIRST..=WM_KEYLAST).contains(&message.message);
            // Moves between the fields with Tab and presses buttons with Alt and Enter.
            if message.message == WM_MOUSEWHEEL && app.wheel(&message) {
                // Done.
            } else if message.message == WM_KEYDOWN && message.wParam == VK_F1 as usize {
                app.page_guide();
            } else if message.message == WM_KEYDOWN
                && message.wParam == VK_F as usize
                && GetKeyState(VK_CONTROL as i32) < 0
                && let Some(field) = app.search_field()
            {
                field.focus();
            } else if message.message == WM_KEYDOWN
                && message.wParam == VK_TAB as usize
                && GetKeyState(VK_SHIFT as i32) >= 0
                && app.tab_fills_gateway(message.hwnd)
            {
                // The field keeps the focus, so that the person sees what was filled in.
            } else if IsDialogMessageW(main, &message) == 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            // Only for the keyboard: a click must not move the control from under the mouse.
            if let Some(control) = look::follow_focus()
                && typed
            {
                app.scrolls().iter().for_each(|scroll| scroll.reveal(control));
            }
        }
    }
    Ok(())
}

unsafe extern "system" fn main_window(window: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if let Some(app) = APP.get()
        && let Some(answer) = app.handle(what, w, l)
    {
        return answer;
    }
    // SAFETY: passes on exactly what Windows sent.
    unsafe { DefWindowProcW(window, what, w, l) }
}

/// Pages hold controls, draw the cards behind them and pass their messages to the main window. The form on the
/// Scan page is such a page too, inside the other.
unsafe extern "system" fn page_window(window: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let page = Control(window);
    match what {
        WM_PAINT => {
            look::paint_page(page);
            return 0;
        }
        WM_ERASEBKGND => return 1,
        WM_LBUTTONDOWN => {
            // The box around a field is a little larger than the field.
            if let Some(field) = look::field_at(page, i32::from(l as i16), i32::from((l >> 16) as i16)) {
                field.focus();
            }
            return 0;
        }
        // Only the box over the window can be closed this way.
        WM_CLOSE => {
            if let Some(app) = APP.get() {
                app.boxed.set(Some(id::BOX_CLOSE));
            }
            return 0;
        }
        WM_VSCROLL => {
            if let Some(app) = APP.get() {
                for scroll in app.scrolls().iter().filter(|scroll| scroll.panel == page) {
                    scroll.moved(i32::from(w as u16));
                }
            }
            return 0;
        }
        _ => {}
    }
    let passed_on = matches!(what, WM_COMMAND | WM_NOTIFY | WM_DRAWITEM | WM_SETCURSOR)
        || matches!(what, WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX);
    if passed_on
        && let Some(app) = APP.get()
        && let Some(answer) = app.handle(what, w, l)
    {
        return answer;
    }
    // SAFETY: passes on exactly what Windows sent.
    unsafe { DefWindowProcW(window, what, w, l) }
}

/// Places controls in units that are the same size on every screen.
struct Layout {
    dpi: i32,
    /// How far everything is moved up, in pixels, because a panel is scrolled down.
    up: i32,
}

impl Layout {
    fn px(&self, units: i32) -> i32 {
        units * self.dpi / 96
    }

    fn units(&self, px: i32) -> i32 {
        px * 96 / self.dpi
    }

    fn put(&self, control: Control, x: i32, y: i32, width: i32, height: i32) {
        let area = self.area(x, y, width, height);
        if look::is_field(control) {
            return look::place_in_frame(control, area);
        }
        control.place(area.left, area.top, area.right - area.left, area.bottom - area.top);
        look::fit_combo(control, self.px(FIELD_HEIGHT));
    }

    fn area(&self, x: i32, y: i32, width: i32, height: i32) -> RECT {
        let (left, top) = (self.px(x), self.px(y) - self.up);
        RECT { left, top, right: left + self.px(width.max(0)), bottom: top + self.px(height.max(0)) }
    }

    /// The width of the text of a label.
    fn text(&self, control: Control) -> i32 {
        self.units(control.text_width()) + 2
    }

    /// The width that a button or check box needs for its text.
    fn wide(&self, control: Control) -> i32 {
        self.text(control) + 28
    }

    /// Places buttons beside each other and says where the next one would go.
    fn row(&self, x: i32, y: i32, height: i32, controls: &[Control]) -> i32 {
        controls.iter().fold(x, |x, control| {
            let wide = self.wide(*control);
            self.put(*control, x, y, wide, height);
            x + wide + 8
        })
    }

    /// The same, but ending at the right, and says where the first one starts.
    fn row_right(&self, right: i32, y: i32, height: i32, controls: &[Control]) -> i32 {
        // Small buttons have less space around their text.
        let wide = |control: &Control| self.wide(*control) - if height < 28 { 12 } else { 0 };
        let all: i32 = controls.iter().map(|control| wide(control) + 8).sum::<i32>() - 8;
        let mut x = right - all;
        for control in controls {
            self.put(*control, x, y, wide(control), height);
            x += wide(control) + 8;
        }
        right - all
    }
}

fn label(page: HWND, text: &str, id: u16) -> Control {
    Control::new(page, "STATIC", text, WS_VISIBLE | SS_NOPREFIX, 0, id)
}

fn button(page: HWND, text: &str, id: u16) -> Control {
    Control::new(page, "BUTTON", text, WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32, 0, id)
}

fn search(page: HWND, hint: &str) -> Control {
    let field = Control::new(page, "EDIT", "", WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32, 0, id::SEARCH);
    field.hint(hint);
    field
}

/// The same choice stands on two pages.
fn show_adapters(page: HWND) -> Control {
    let style = WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32;
    let check = Control::new(page, "BUTTON", "Show M&AC addresses", style, 0, id::SHOW_MAKERS);
    check.tip(page, "Shows the MAC address of each device and who made its network adapter.");
    check
}

const ONLY_OPEN: &str = "Only show devices with open &ports";

fn only_open(page: HWND) -> Control {
    let style = WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32;
    Control::new(page, "BUTTON", ONLY_OPEN, style, 0, id::ONLY_OPEN)
}

impl App {
    fn new(main: Control, paths: Paths, store: Store, settings: Settings) -> Self {
        let menu = std::array::from_fn(|i| button(main.0, PAGES[i].1, id::MENU + i as u16));
        let pages: [Control; PAGES.len()] = std::array::from_fn(|i| {
            // Its bar only shows on the page that is taller than the window.
            let bar = if PAGES[i].0 == Page::Settings { WS_VSCROLL } else { 0 };
            Control::new(main.0, PAGE_CLASS, "", WS_CLIPCHILDREN | bar, WS_EX_CONTROLPARENT, 0)
        });
        let page_help = std::array::from_fn(|i| {
            let mark = button(pages[i].0, "Help", id::PAGE_HELP);
            mark.tip(pages[i].0, "About this page (F1)");
            mark
        });
        let search = std::array::from_fn(|i| {
            let hints =
                ["Search these devices", "Search the scans", "Search", "Search the adapters", "Search my lists"];
            search(pages[i].0, hints[i])
        });
        Self {
            menu,
            pages,
            page_help,
            search,
            responsible: button(main.0, "Responsible use", id::RESPONSIBLE),
            boxed: Cell::new(None),
            drawn: Cell::default(),
            page: Cell::new(Page::Scan),
            hot: Cell::new(null_mut()),
            fonts: RefCell::new(Fonts::new(main.dpi())),
            scan: scan::ScanPage::new(pages[0].0),
            history: history::HistoryPage::new(pages[1].0),
            other: other::OtherPages::new(pages[2].0, pages[3].0, pages[5].0),
            options: settings::SettingsPage::new(pages[4].0, &settings, &paths.database),
            adapters: RefCell::default(),
            makers: RefCell::new(Makers::load(paths.data_folder())),
            settings: RefCell::new(settings),
            main,
            paths,
            store,
        }
    }

    fn start(&self) {
        look::read_theme();
        look::use_theme(self.main);
        self.use_fonts();
        self.start_scan_page();
        self.show_profiles();
        self.show_only_open();
        self.show_port_lists();
        self.show_list_age();
        let layout = Layout { dpi: self.main.dpi(), up: 0 };
        let mut desktop = RECT::default();
        // SAFETY: the pointers are to live values; timers without a function send WM_TIMER.
        unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut desktop).cast(), 0);
            let width = layout.px(1180).min(desktop.right - desktop.left);
            let height = layout.px(830).min(desktop.bottom - desktop.top);
            let left = desktop.left + (desktop.right - desktop.left - width) / 2;
            let top = desktop.top + (desktop.bottom - desktop.top - height) / 2;
            self.main.place(left, top, width, height);
            SetTimer(self.main.0, TICK, 150, None);
            SetTimer(self.main.0, SCHEDULES, 10_000, None);
        }
        self.open_page(Page::Scan);
        self.main.show(true);
        self.scan.focus();
    }

    fn open_page(&self, page: Page) {
        self.page.set(page);
        match page {
            // What another page changed may show here.
            Page::Scan => self.soon(),
            Page::History => self.show_scans(),
            Page::Profiles => self.show_profiles(),
            Page::Adapters => self.show_adapters(),
            Page::Settings => self.show_own_lists(),
            Page::Guide => self.show_topic(),
        }
        for (index, (other, ..)) in PAGES.iter().enumerate() {
            self.pages[index].show(*other == page);
            self.menu[index].redraw();
        }
    }

    fn search_field(&self) -> Option<Control> {
        if self.page.get() == Page::History && self.history.view.get().is_some() {
            return Some(self.history.search);
        }
        self.search.get(PAGES.iter().position(|(page, ..)| *page == self.page.get())?).copied()
    }

    fn search_page(&self) {
        let Some(text) = self.search_field().map(Control::text) else { return };
        let tables: &[&win::Table] = match self.page.get() {
            Page::Scan => &[&self.scan.results],
            Page::History if self.history.view.get().is_some() => &[&self.history.details],
            Page::History => &[&self.history.scans],
            Page::Profiles => &[&self.other.profiles, &self.other.schedules],
            Page::Adapters => &[&self.other.adapters],
            Page::Settings => &[&self.options.lists],
            Page::Guide => &[],
        };
        tables.iter().for_each(|table| table.search(&text));
        self.arrange();
    }

    /// Opens the guide at the topic about the page that is shown.
    fn page_guide(&self) {
        self.open_guide(match self.page.get() {
            Page::Scan => "The Scan page",
            Page::History => "History",
            Page::Profiles => "Profiles and schedules",
            Page::Adapters => "Adapters",
            Page::Settings => "Settings",
            Page::Guide => return,
        });
    }

    /// Reports a failed action and says whether there was a result.
    fn told<T>(&self, result: Result<T>) -> Option<T> {
        result.map_err(|error| message(self.main.0, &error.to_string(), MB_ICONWARNING)).ok()
    }

    /// Names what is wrong in a settings file that somebody changed, and offers to put in the defaults.
    fn show_mistakes(&self, report: &Report) {
        const MOST: usize = 12;
        if report.is_clean() {
            return;
        }
        let path = &self.paths.settings;
        let lines = report.lines();
        let mut text = format!("Your settings file needs a look: {}\n", path.display());
        for line in lines.iter().take(MOST) {
            text += &format!("\n- {line}");
        }
        if lines.len() > MOST {
            text += &format!("\n- and {} more; the command \"settings check\" shows them all", lines.len() - MOST);
        }
        text += "\n\nEverything else in it is used as you wrote it.";
        if !report.can_correct() {
            return message(self.main.0, &text, MB_ICONWARNING);
        }
        text += "\n\nWrite the file anew with the defaults for these? A copy of your file is kept. Profiles and port \
                 lists that are not used stay in it as you typed them. With No, your last setup is not remembered.";
        if ask(self.main.0, &text)
            && let Some(Some(copy)) = self.told(Settings::correct(path))
        {
            let done = format!("The settings file is in order again.\n\nCopy of the old one: {}", copy.display());
            message(self.main.0, &done, MB_ICONINFORMATION);
        }
    }

    /// Changes the settings file and what depends on it.
    fn change_settings(&self, change: impl FnOnce(&mut Settings) -> Result<()>) -> bool {
        let Some(settings) = self.told(Settings::update(&self.paths.settings, change)) else { return false };
        *self.settings.borrow_mut() = settings;
        self.show_profiles();
        true
    }

    fn show_only_open(&self) {
        let chosen = self.settings.borrow().only_open;
        self.scan.only_open.set_checked(chosen);
        self.history.only_open.set_checked(chosen);
        let chosen = !self.settings.borrow().hide_makers;
        self.scan.adapters.set_checked(chosen);
        self.history.adapters.set_checked(chosen);
        // Lists that have rows get them again with these columns.
        self.scan.results.set_columns(&device::columns(chosen, false, false));
        self.history.details.set_columns(&device::columns(chosen, false, false));
    }

    /// Says behind the check mark how many devices it hides.
    fn tell_hidden(&self, check: Control, hidden: usize) {
        let text = match hidden {
            0 => ONLY_OPEN.to_string(),
            n => format!("{ONLY_OPEN} ({n} hidden)"),
        };
        if check.text() != text {
            check.set_text(&text);
            self.arrange();
        }
    }

    /// After a change of what should be listed.
    fn show_page_again(&self) {
        self.show_result();
        if self.page.get() == Page::History {
            self.refresh_details();
        }
    }

    fn change_show_makers(&self) {
        let page = if self.page.get() == Page::History { &self.history.adapters } else { &self.scan.adapters };
        let chosen = page.checked();
        self.change_settings(|s| {
            s.hide_makers = !chosen;
            Ok(())
        });
        self.show_only_open();
        self.show_page_again();
    }

    /// Remembered, because people who want it always want it.
    fn change_only_open(&self) {
        let page = if self.page.get() == Page::History { &self.history.only_open } else { &self.scan.only_open };
        let chosen = page.checked();
        self.change_settings(|s| {
            s.only_open = chosen;
            Ok(())
        });
        self.show_only_open();
        self.show_page_again();
    }

    /// Does something a moment from now, and only once if asked again meanwhile.
    fn soon(&self) {
        // SAFETY: a timer without a function sends WM_TIMER. Setting it again starts it anew.
        unsafe { SetTimer(self.main.0, SOON, 200, None) };
    }

    fn use_fonts(&self) {
        // Kept until every control has its new font.
        let old = self.fonts.replace(Fonts::new(self.main.dpi()));
        let fonts = self.fonts.borrow();
        let mut fields = Vec::new();
        unsafe extern "system" fn collect(window: HWND, list: LPARAM) -> i32 {
            // SAFETY: `list` is the vector passed below, which outlives the enumeration.
            unsafe { (*(list as *mut Vec<HWND>)).push(window) };
            1
        }
        // SAFETY: the function only runs during this call.
        unsafe { EnumChildWindows(self.main.0, Some(collect), (&raw mut fields) as LPARAM) };
        for window in fields {
            // SAFETY: takes any handle.
            let font = match unsafe { GetDlgCtrlID(window) } as u16 {
                _ if look::class_of(Control(window)) == "SysHeader32" => fonts.small_bold,
                id::HEADING => fonts.heading,
                id::LABEL => fonts.small,
                _ => fonts.normal,
            };
            Control(window).set_font(font);
        }
        self.other.topic.set_font(fonts.fixed);
        [&self.scan.results, &self.history.details].iter().for_each(|table| table.set_fixed_font(fonts.fixed));
        drop(old);
    }

    fn arrange(&self) {
        let layout = Layout { dpi: self.main.dpi(), up: 0 };
        let (width, height) = self.main.size();
        let (width, height) = (layout.units(width), layout.units(height));
        let at_side = self.settings.borrow().menu_at_side;
        let (left, top) = if at_side { (SIDE_WIDTH, 0) } else { (0, TOP_HEIGHT) };
        let mut x = EDGE + self.title_width(&layout) + 22;
        for (index, button) in (0..).zip(&self.menu) {
            if at_side {
                layout.put(*button, 0, 76 + 40 * index, SIDE_WIDTH - 1, 40);
            } else {
                // One pixel for the line under the menu. The chosen one is in bold, which is wider.
                let wide = layout.text(*button) + 30;
                layout.put(*button, x, 0, wide, TOP_HEIGHT - 1);
                x += wide;
            }
        }
        for page in self.pages {
            layout.put(page, left, top, width - left + 1, height - top - FOOTER);
        }
        let inside = (width - left - 2 * EDGE, height - top - FOOTER - CARD);
        layout.put(self.responsible, left + EDGE + self.notice_width(&layout) + 9, height - FOOTER + 4, 110, 19);
        self.arrange_scan(&layout, inside);
        self.arrange_history(&layout, inside);
        self.arrange_other(&layout, inside);
        self.arrange_settings(&layout, inside);
        // The parts that this window draws itself only move with its size and the place of the menu.
        let now = (width, height, layout.dpi, at_side);
        if self.drawn.replace(now) != now {
            self.main.redraw();
        }
    }

    /// The heading of a card with a table, the field to search it, and buttons at the right.
    fn put_heading(&self, to: &Layout, page: usize, heading: Control, buttons: &[Control], width: i32) {
        let (x, right) = (EDGE + PAD, EDGE + width - PAD);
        let wide = to.text(heading) + 4;
        to.put(heading, x, CARD + 15, wide, 22);
        to.put(self.search[page], x + wide + 10, CARD + 10, 280, 30);
        to.put(self.page_help[page], right - 24, CARD + 13, 24, 24);
        to.row_right(right - 34, CARD + 10, 30, buttons);
    }

    fn notice_width(&self, to: &Layout) -> i32 {
        to.units(self.menu[0].width_of(NOTICE, self.fonts.borrow().small))
    }

    fn title_width(&self, to: &Layout) -> i32 {
        to.units(self.menu[0].width_of(DISPLAY_NAME, self.fonts.borrow().heading))
    }

    fn scrolls(&self) -> [&Scroll; 2] {
        [&self.scan.form, &self.options.scroll]
    }

    /// Whether the mouse wheel has done its work.
    fn wheel(&self, message: &MSG) -> bool {
        match look::wheel(message, &self.scrolls()) {
            Wheel::Usual => return false,
            Wheel::Nothing => {}
            Wheel::Panel(scroll) => {
                let turned = i32::from((message.wParam >> 16) as i16);
                scroll.by(-turned * self.main.dpi() / 96 * 3 / 4);
            }
        }
        true
    }

    /// `None` leaves the message to Windows.
    fn handle(&self, what: u32, w: WPARAM, l: LPARAM) -> Option<LRESULT> {
        match what {
            WM_SIZE => self.arrange(),
            WM_DPICHANGED => {
                self.use_fonts();
                // SAFETY: Windows passes the place it suggests, valid during this message.
                let area = unsafe { *(l as *const RECT) };
                self.main.place(area.left, area.top, area.right - area.left, area.bottom - area.top);
                self.arrange();
            }
            WM_GETMINMAXINFO => {
                let layout = Layout { dpi: self.main.dpi(), up: 0 };
                // SAFETY: Windows passes a live struct to fill in.
                unsafe { (*(l as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: layout.px(1060), y: layout.px(700) } };
            }
            WM_ERASEBKGND => return Some(1),
            WM_SETCURSOR => {
                let over = |table: &&win::Table| table.control.0 == w as HWND && table.mouse_on_link();
                if !self.tables().iter().any(over) {
                    return None;
                }
                win::show_hand();
                return Some(1);
            }
            WM_PAINT => self.paint(),
            WM_CTLCOLORSTATIC => return Some(self.color_label(w as HDC, Control(l as HWND))),
            WM_CTLCOLOREDIT => return Some(look::field_brush(w as HDC, TEXT, PAGE)),
            WM_CTLCOLORLISTBOX => return Some(look::field_brush(w as HDC, TEXT, WHITE)),
            // Another theme, such as a dark one or one with high contrast.
            WM_SETTINGCHANGE | WM_SYSCOLORCHANGE | WM_THEMECHANGED => {
                look::read_theme();
                look::use_theme(self.main);
                self.arrange();
                return None;
            }
            // SAFETY: Windows passes a live struct with this message.
            WM_DRAWITEM => self.draw(unsafe { &*(l as *const DRAWITEMSTRUCT) }),
            // SAFETY: Windows passes a live struct with this message.
            WM_NOTIFY => return unsafe { self.notified(l as *const NMHDR) },
            WM_COMMAND => self.command(w as u16, (w >> 16) as u32),
            WM_TIMER => match w {
                TICK => {
                    self.follow_scan();
                    self.follow_update();
                    self.follow_ipv6_search();
                }
                SCHEDULES => self.start_due_schedule(),
                SOON => {
                    // SAFETY: stops the timer that `soon` set.
                    unsafe { KillTimer(self.main.0, SOON) };
                    match self.page.get() {
                        Page::Scan => self.describe(),
                        Page::Settings => self.show_ticks(),
                        _ => {}
                    }
                }
                _ => return None,
            },
            WM_CLOSE => {
                if self.may_close() {
                    self.keep_form();
                    // SAFETY: the window belongs to this thread.
                    unsafe { DestroyWindow(self.main.0) };
                }
            }
            // SAFETY: ends the message loop.
            WM_DESTROY => unsafe { PostQuitMessage(0) },
            _ => return None,
        }
        Some(0)
    }

    /// # Safety
    /// `header` must come from a live notification.
    unsafe fn notified(&self, header: *const NMHDR) -> Option<LRESULT> {
        // SAFETY: promised by the caller, also for the calls further down.
        let NMHDR { hwndFrom, code, .. } = unsafe { *header };
        if code == BCN_HOTITEMCHANGE {
            // SAFETY: this code comes with this struct.
            let entering = unsafe { (*header.cast::<NMBCHOTITEM>()).dwFlags } & HICF_ENTERING != 0;
            self.hot.set(if entering { hwndFrom } else { null_mut() });
            Control(hwndFrom).redraw();
            return Some(0);
        }
        if code == NM_CUSTOMDRAW && look::is_check(Control(hwndFrom)) {
            // SAFETY: this code comes with the struct that is wanted.
            return Some(unsafe { look::draw_check(header) });
        }
        let table = self.tables().into_iter().find(|t| t.control.0 == hwndFrom)?;
        let is_devices = [self.scan.results.control, self.history.details.control].contains(&table.control);
        // SAFETY: the header is live and came from this table.
        match unsafe { table.notified(header) } {
            Said::Nothing => {}
            Said::Answer(answer) => return Some(answer),
            Said::RightClick if is_devices => self.device_menu(table),
            Said::RightClick => {
                let buttons = table.selected_buttons();
                let lines: Vec<(&str, bool)> = buttons.iter().map(|text| (*text, true)).collect();
                let chosen = if lines.is_empty() { 0 } else { win::popup(self.main.0, &lines) };
                if let (Some(text), Some(id)) = (buttons.get(chosen.wrapping_sub(1)), table.selected().first()) {
                    self.press_in_row(table, text, *id);
                }
            }
            Said::Ticked => self.enable_compare(),
            Said::Button(text, id) => self.press_in_row(table, text, id),
            Said::Place(ip, port) => self.go_to(table, ip, port),
            // The second click of a quick pair counts as well.
            Said::Press | Said::DoubleClick if table.control == self.options.ticks.control => self.flip_port(),
            Said::Selection | Said::Press => {}
            // Opening a row does what its first button does.
            Said::DoubleClick => {
                if let (Some(text), Some(id)) = (table.selected_buttons().first(), table.selected().first()) {
                    self.press_in_row(table, text, *id);
                }
            }
        }
        Some(0)
    }

    fn tables(&self) -> [&win::Table; 9] {
        [
            &self.scan.results,
            &self.history.scans,
            &self.history.details,
            &self.other.profiles,
            &self.other.schedules,
            &self.other.adapters,
            &self.options.lists,
            &self.options.ticks,
            &self.options.backups,
        ]
    }

    /// A button at the end of a row, which is selected by then.
    fn press_in_row(&self, table: &win::Table, text: &str, id: i64) {
        let is = |other: &win::Table| table.control == other.control;
        match text {
            "Open" => self.view(Some(history::View::Scan(id))),
            "Delete" if is(&self.history.scans) => self.delete_scan(id),
            "Load" => self.load_profile(),
            "Remove" if is(&self.other.profiles) => self.remove_profile(),
            "Pause" | "Resume" => self.pause_schedule(id),
            "See command line" => self.see_commands(Some(other::Source::Schedule(id))),
            "Remove" if is(&self.other.schedules) => self.remove_schedule(id),
            "Scan this network" => self.scan_adapter(),
            "Change" => self.change_own_list(),
            "Remove" if is(&self.options.lists) => self.remove_own_list(),
            "Restore" => self.restore_backup(),
            "Delete" if is(&self.options.backups) => self.delete_backup(),
            _ => {}
        }
    }

    fn command(&self, from: u16, code: u32) {
        // Enter presses the button that has the keyboard, because Windows does not do that for drawn ones.
        if from == id::ENTER
            && let Some(button) = look::focused_button()
        {
            button.send(BM_CLICK, 0, 0);
            return;
        }
        if self.boxed.get().is_some() {
            // Everything else waits until the box is closed.
            match from {
                id::ESCAPE => self.boxed.set(Some(id::BOX_CLOSE)),
                id::BOX_OPEN..=id::BOX_CLOSE if code == BN_CLICKED => self.boxed.set(Some(from)),
                _ => {}
            }
            return;
        }
        if from == id::FIELD && matches!(code, EN_CHANGE | CBN_EDITCHANGE | CBN_SELCHANGE | BN_CLICKED) {
            self.soon();
            return;
        }
        if from == id::HOURS {
            if code == EN_CHANGE {
                self.fill_commands();
            }
            return;
        }
        if from == id::LIST_PORTS {
            if code == EN_CHANGE {
                self.soon();
            }
            return;
        }
        if from == id::READY_MADE {
            if code == CBN_SELCHANGE {
                self.start_from_list();
            }
            return;
        }
        if from == id::REPEAT_PROFILE {
            if code == CBN_SELCHANGE {
                self.enable_other_buttons();
            }
            return;
        }
        if from == id::TECHNIQUE {
            if code == CBN_SELCHANGE {
                self.soon();
                self.may_use_technique();
            }
            return;
        }
        if from == id::COMPARE_CHOICE {
            if code == CBN_SELCHANGE {
                self.show_page_again();
            }
            return;
        }
        if from == id::PORT_LIST || from == id::UDP_LIST || from == id::MENU_PLACE {
            match (code, from) {
                (CBN_SELCHANGE, id::PORT_LIST) => self.pick_port_list(Proto::Tcp),
                (CBN_SELCHANGE, id::UDP_LIST) => self.pick_port_list(Proto::Udp),
                // Moving things while the list is open would make it forget the choice.
                (CBN_SELCHANGE | CBN_CLOSEUP, id::MENU_PLACE) => self.move_menu(code == CBN_CLOSEUP),
                _ => {}
            }
            return;
        }
        if from == id::SEARCH {
            if code == EN_CHANGE {
                self.search_page();
            }
            return;
        }
        if from == id::TOPICS {
            if code == LBN_SELCHANGE {
                self.show_topic();
            }
            return;
        }
        if from == id::PROFILE {
            if code == CBN_SELCHANGE {
                self.pick_profile();
            }
            return;
        }
        if code != BN_CLICKED {
            return;
        }
        if let Some((page, ..)) = from.checked_sub(id::MENU).and_then(|i| PAGES.get(i as usize)) {
            return self.open_page(*page);
        }
        match from {
            id::ENTER if self.page.get() == Page::Scan => self.start_or_stop(),
            id::START => self.start_or_stop(),
            id::REFRESH_SEND => self.refresh_adapter_choices(),
            id::USE_AGAIN => self.use_scan_again(),
            id::CLEAR => self.clear_targets(),
            id::FIND_IPV6 => self.find_ipv6(),
            id::MORE => self.flip_options(),
            id::TARGET_HELP => self.open_guide("Targets"),
            id::FIND_HELP => self.open_guide("ARP"),
            id::PORT_HELP => self.open_guide("Ports and port lists"),
            id::PAGE_HELP => self.page_guide(),
            id::SAVE_PROFILE => self.save_profile(),
            id::OPEN_IN_HISTORY => self.open_in_history(),
            id::ONLY_OPEN => self.change_only_open(),
            id::SHOW_MAKERS => self.change_show_makers(),
            id::UPDATE_MAKERS => self.update_makers(),
            id::IMPORT_MAKERS => self.import_makers(),
            id::COMPARE_LAST => self.compare_viewed(false),
            id::COMPARE_ORIGINAL => self.compare_viewed(true),
            id::MARK_ORIGINAL => self.mark_original(),
            id::EXPORT_CSV => self.export("csv"),
            id::EXPORT_JSON => self.export("json"),
            id::ADD_SCHEDULE => self.add_schedule(),
            id::SEE_COMMAND => self.see_commands(Some(other::Source::Profile)),
            id::CLOSE_COMMANDS => self.see_commands(None),
            id::COMPARE_TWO => self.compare_two(),
            id::BACK => self.view(None),
            id::ESCAPE if self.page.get() == Page::History && self.history.view.get().is_some() => self.view(None),
            id::MY_LISTS => self.open_lists(),
            id::EMPTY_LIST => self.empty_list_fields(),
            id::RESPONSIBLE => self.open_guide("Responsible use"),
            id::ABOUT => self.open_guide(ABOUT_PAGE),
            id::COPY_COMMAND => self.copy_command(0),
            id::COPY_TASK => self.copy_command(1),
            id::COPY_LINUX => self.copy_command(2),
            id::COPY_CRON => self.copy_command(3),
            id::OPEN_FOLDER => self.open_folder(),
            id::EXPORT_LISTS => self.export_lists(),
            id::IMPORT_LISTS => self.import_lists(),
            id::START_FRESH => self.change_start(),
            id::USE_GATEWAY => self.use_gateway(),
            id::LEAVE_OUT_GATEWAY => self.change_gateway(),
            id::CLEAR_SETTINGS => self.clear_settings(),
            id::ERASE_SCANS => self.erase_scans(),
            id::BACKUPS => self.flip_backups(),
            id::PORT_REGISTRY => self.open_topic_link(),
            id::RESET => self.reset_form(),
            id::SAVE_LIST => self.save_own_list(),
            id::REFRESH_ADAPTERS => self.show_adapters(),
            _ => {}
        }
    }

    /// The menu's background and the name above it.
    fn paint(&self) {
        let layout = Layout { dpi: self.main.dpi(), up: 0 };
        // SAFETY: begin and end belong together, and the struct lives between them.
        unsafe {
            let mut paint: PAINTSTRUCT = std::mem::zeroed();
            let paper = Paper { hdc: BeginPaint(self.main.0, &mut paint) };
            let (width, height) = self.main.size();
            let font = self.fonts.borrow().heading;
            let whole = RECT { left: 0, top: 0, right: width, bottom: height };
            if self.settings.borrow().menu_at_side {
                let side = layout.px(SIDE_WIDTH);
                paper.fill(&RECT { right: side, ..whole }, WHITE);
                paper.fill(&RECT { left: side - 1, right: side, ..whole }, LINE);
                let area = layout.area(EDGE, 18, SIDE_WIDTH - EDGE - 6, 46);
                paper.text("Harms Network Scanner\nWindows GUI Only", &area, font, TEXT, DT_LEFT | DT_NOPREFIX);
            } else {
                let under = layout.px(TOP_HEIGHT);
                paper.fill(&RECT { bottom: under, ..whole }, WHITE);
                paper.fill(&RECT { top: under - 1, bottom: under, ..whole }, LINE);
                let area = RECT { left: layout.px(EDGE), bottom: under - 1, ..whole };
                let how = DT_LEFT | DT_NOPREFIX | DT_SINGLELINE | DT_VCENTER;
                paper.text(DISPLAY_NAME, &area, font, TEXT, how);
            }
            let side = if self.settings.borrow().menu_at_side { layout.px(SIDE_WIDTH) } else { 0 };
            let footer = RECT { left: side, top: height - layout.px(FOOTER), ..whole };
            // Begins a little higher, because the page above it can end a pixel or two early on a sharp screen.
            paper.fill(&RECT { top: footer.top - layout.px(3), ..footer }, PAGE);
            paper.fill(&RECT { bottom: footer.top + 1, ..footer }, LINE);
            let words = RECT { left: side + layout.px(EDGE), ..footer };
            let how = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX;
            paper.text(NOTICE, &words, self.fonts.borrow().small, MUTED, how);
            EndPaint(self.main.0, &paint);
        }
    }

    /// Text colour and background of labels and check boxes.
    fn color_label(&self, hdc: HDC, control: Control) -> LRESULT {
        // SAFETY: takes any handle.
        let (text, back) = match unsafe { GetDlgCtrlID(control.0) } as u16 {
            _ if control == self.other.topic => (TEXT, WHITE),
            _ if look::is_field(control) => (TEXT, PAGE),
            id::MUTED | id::LABEL => (MUTED, WHITE),
            id::WARNING => (BAD, WHITE),
            _ => (TEXT, WHITE),
        };
        look::field_brush(hdc, text, back)
    }

    fn draw(&self, item: &DRAWITEMSTRUCT) {
        let (paper, control, area) = (Paper { hdc: item.hDC }, Control(item.hwndItem), item.rcItem);
        let fonts = self.fonts.borrow();
        let id = item.CtlID as u16;
        let is = |state: u32| item.itemState & state != 0;
        let hot = self.hot.get() == item.hwndItem;
        let px = |units: i32| units * control.dpi() / 96;
        let middle = DT_SINGLELINE | DT_VCENTER;

        if id == id::TILE {
            paper.fill(&area, WHITE);
            let text = control.text();
            let (number, caption) = text.split_once(' ').unwrap_or((&text, ""));
            let color = if matches!(caption, "open ports" | "alive") && number != "0" { GOOD } else { TEXT };
            paper.text(number, &area, fonts.bold, color, middle);
            let after = area.left + control.width_of(number, fonts.bold) + px(5);
            paper.text(caption, &RECT { left: after, ..area }, fonts.normal, MUTED, middle);
            return;
        }

        if id == id::TOPICS {
            let Some((title, _)) = topics().nth(item.itemID as usize) else { return };
            let chosen = is(ODS_SELECTED);
            paper.fill(&area, if chosen { HOVER } else { WHITE });
            if chosen {
                paper.fill(&RECT { right: area.left + px(3), ..area }, ACCENT);
            }
            let words = RECT { left: area.left + px(12), ..area };
            let (font, color) = if chosen { (fonts.bold, TEXT) } else { (fonts.normal, MUTED) };
            paper.text(title, &words, font, color, middle | DT_NOPREFIX | DT_END_ELLIPSIS);
            if is(ODS_FOCUS) && !is(ODS_NOFOCUSRECT) {
                paper.focus(&area);
            }
            return;
        }

        if matches!(id, id::TARGET_HELP | id::PORT_HELP | id::FIND_HELP | id::PAGE_HELP) {
            let (inside, color) = if hot || is(ODS_FOCUS) { (ACCENT, ON_ACCENT) } else { (WHITE, GOOD) };
            paper.fill(&area, WHITE);
            paper.round(&area, area.bottom - area.top, inside, ACCENT);
            paper.text("?", &area, fonts.small_bold, color, middle | DT_CENTER);
            return;
        }

        // The underlined letters only show once the person uses the keyboard.
        let hide = if is(ODS_NOACCEL) { DT_HIDEPREFIX } else { 0 };
        if let Some(index) = id.checked_sub(id::MENU).map(usize::from).filter(|i| *i < PAGES.len()) {
            let chosen = PAGES[index].0 == self.page.get();
            let at_side = self.settings.borrow().menu_at_side;
            paper.fill(&area, if hot || (chosen && at_side) { HOVER } else { WHITE });
            let color = if chosen { TEXT } else { MUTED };
            let font = if chosen { fonts.bold } else { fonts.normal };
            if at_side {
                if chosen {
                    paper.fill(&RECT { right: area.left + px(3), ..area }, ACCENT);
                }
                let picture = RECT { left: area.left + px(EDGE), ..area };
                paper.text(PAGES[index].2, &picture, fonts.icons, color, middle);
                paper.text(&control.text(), &RECT { left: area.left + px(48), ..area }, font, color, middle | hide);
            } else {
                if chosen {
                    paper.fill(&RECT { top: area.bottom - px(2), ..area }, ACCENT);
                }
                paper.text(&control.text(), &area, font, color, middle | DT_CENTER | hide);
            }
        } else if control == self.responsible {
            paper.fill(&area, PAGE);
            paper.text(&control.text(), &area, fonts.small, GOOD, middle | hide);
            let under = area.left + control.width_of(&control.text(), fonts.small);
            let line = (area.top + area.bottom) / 2 + px(7);
            paper.fill(&RECT { right: under, top: line, bottom: line + 1, ..area }, GOOD);
        } else if id == id::MORE {
            paper.fill(&area, WHITE);
            let color = if hot { TEXT } else { MUTED };
            paper.pointer(area.left + px(10), (area.top + area.bottom) / 2, px(4), self.is_open(), color);
            paper.text(&control.text(), &RECT { left: area.left + px(22), ..area }, fonts.normal, color, middle | hide);
        } else {
            let pressed = hot || is(ODS_SELECTED);
            let (inside, edge, color) = match id {
                id::START if control.text() == scan::STOP => {
                    let color = if pressed { STOP_HOT } else { STOP };
                    (color, color, ON_ACCENT)
                }
                id::START | id::SAVE_LIST | id::BOX_OPEN => {
                    let color = if pressed { ACCENT_HOT } else { ACCENT };
                    (color, color, ON_ACCENT)
                }
                _ if is(ODS_DISABLED) => (WHITE, FAINT_LINE, FAINT),
                _ => (if pressed { HOVER } else { WHITE }, LINE, TEXT),
            };
            paper.fill(&area, if id == id::BACK { PAGE } else { WHITE });
            paper.round(&area, px(5), inside, edge);
            let small = area.bottom - area.top < px(28);
            let font = match id {
                id::START => fonts.bold,
                _ if small => fonts.small,
                _ => fonts.normal,
            };
            paper.text(&control.text(), &area, font, color, middle | DT_CENTER | hide);
        }
        if is(ODS_FOCUS) && !is(ODS_NOFOCUSRECT) {
            let gap = px(3);
            paper.focus(&RECT {
                left: area.left + gap,
                top: area.top + gap,
                right: area.right - gap,
                bottom: area.bottom - gap,
            });
        }
    }
}
