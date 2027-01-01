//! Files that are dropped on the window, on Windows.
//!
//! The window library only takes files that are on the disk. An email program hands over an attachment as a name and the
//! content, because there is no such file yet. So this takes the place of what the library does, for both kinds.

use std::cell::Cell;
use std::ffi::{OsString, c_void};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use harms_network_scanner_core::history::MOST_BYTES;
use tokio::sync::mpsc::UnboundedSender;
use windows::Win32::Foundation::{DRAGDROP_E_INVALIDHWND, HWND, LPARAM, POINTL, S_OK};
use windows::Win32::System::Com::{
    DVASPECT_CONTENT, FORMATETC, IDataObject, STGMEDIUM, STREAM_SEEK_SET, TYMED, TYMED_HGLOBAL, TYMED_ISTREAM,
};
use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::{
    CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_LINK, DROPEFFECT_NONE, IDropTarget, IDropTarget_Impl,
    RegisterDragDrop, ReleaseStgMedium, RevokeDragDrop,
};
use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
use windows::Win32::UI::Shell::{CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, DragQueryFileW, HDROP};
use windows::Win32::UI::WindowsAndMessaging::EnumChildWindows;
use windows::core::{BOOL, PCWSTR, Ref, implement};

/// Lengths and places in FILEDESCRIPTORW, which says what one attachment is called.
const ENTRY: usize = 592;
const SIZE_AT: usize = 64;
const NAME_AT: usize = 72;
/// The flag that says its size is filled in.
const HAS_SIZE: u32 = 0x40;

#[derive(Debug, PartialEq)]
pub enum Dropped {
    File(PathBuf),
    Attachment {
        name: String,
        content: Vec<u8>,
    },
    /// The email program did not hand over the content.
    Unreadable,
}

/// From now on the window hands over what is dropped on it. When Windows refuses, files from the disk still work.
pub fn take(window: isize, to: UnboundedSender<Dropped>) {
    unsafe extern "system" fn each(window: HWND, target: LPARAM) -> BOOL {
        // SAFETY: it is the one below, which lives until EnumChildWindows is done. Both calls only need a window.
        unsafe {
            let target = &*(target.0 as *const IDropTarget);
            // The page is drawn in windows of its own, and some belong to another program.
            if RevokeDragDrop(window) != Err(DRAGDROP_E_INVALIDHWND.into()) {
                let _ = RegisterDragDrop(window, target);
            }
        }
        true.into()
    }
    let target: IDropTarget = Target { to, wanted: Cell::new(false) }.into();
    // SAFETY: `each` only gets this target, and only during the call. Windows keeps its own share of it.
    unsafe {
        let _ = EnumChildWindows(Some(HWND(window as *mut c_void)), Some(each), LPARAM(&raw const target as isize));
    }
}

#[implement(IDropTarget)]
struct Target {
    to: UnboundedSender<Dropped>,
    /// Whether what is over the window now can be read.
    wanted: Cell<bool>,
}

impl IDropTarget_Impl for Target_Impl {
    fn DragEnter(
        &self,
        data: Ref<'_, IDataObject>,
        _: MODIFIERKEYS_FLAGS,
        _: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> windows::core::Result<()> {
        let wanted = data.as_ref().is_some_and(|data| offers_disk_files(data) || offers_attachments(data));
        self.wanted.set(wanted);
        // SAFETY: Windows passes a valid place, here and below.
        unsafe { *effect = answer(wanted, *effect) };
        Ok(())
    }

    fn DragOver(&self, _: MODIFIERKEYS_FLAGS, _: &POINTL, effect: *mut DROPEFFECT) -> windows::core::Result<()> {
        unsafe { *effect = answer(self.wanted.get(), *effect) };
        Ok(())
    }

    fn DragLeave(&self) -> windows::core::Result<()> {
        Ok(())
    }

    fn Drop(
        &self,
        data: Ref<'_, IDataObject>,
        _: MODIFIERKEYS_FLAGS,
        _: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> windows::core::Result<()> {
        unsafe { *effect = answer(self.wanted.get(), *effect) };
        if let Some(data) = data.as_ref().filter(|_| self.wanted.get()) {
            let _ = self.to.send(read(data));
        }
        Ok(())
    }
}

/// Never "move", because an email program could then remove the attachment.
fn answer(wanted: bool, allowed: DROPEFFECT) -> DROPEFFECT {
    [DROPEFFECT_COPY, DROPEFFECT_LINK]
        .into_iter()
        .find(|effect| wanted && allowed.contains(*effect))
        .unwrap_or(DROPEFFECT_NONE)
}

fn read(data: &IDataObject) -> Dropped {
    disk_file(data).map(Dropped::File).or_else(|| attachment(data)).unwrap_or(Dropped::Unreadable)
}

fn format(format: u16, index: i32, kinds: TYMED) -> FORMATETC {
    FORMATETC {
        cfFormat: format,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: index,
        tymed: kinds.0 as u32,
    }
}

fn named(name: PCWSTR) -> u16 {
    // SAFETY: the name is a constant that ends with a zero. The numbers Windows gives fit in 16 bits.
    unsafe { RegisterClipboardFormatW(name) as u16 }
}

fn offers_disk_files(data: &IDataObject) -> bool {
    // SAFETY: the description lives through the call, here and below.
    unsafe { data.QueryGetData(&format(CF_HDROP.0, -1, TYMED_HGLOBAL)) == S_OK }
}

fn offers_attachments(data: &IDataObject) -> bool {
    unsafe { data.QueryGetData(&format(named(CFSTR_FILEDESCRIPTORW), -1, TYMED_HGLOBAL)) == S_OK }
}

/// What another program handed over, given back at the end.
struct Given(STGMEDIUM);

impl Given {
    fn get(data: &IDataObject, format: &FORMATETC) -> Option<Self> {
        unsafe { data.GetData(format) }.ok().map(Self)
    }

    /// At most one byte over the limit, so that too much is noticed.
    fn bytes(&self) -> Option<Vec<u8>> {
        let most = MOST_BYTES as usize + 1;
        // SAFETY: `tymed` says which one is filled in. The memory is as long as Windows says, and is locked meanwhile.
        unsafe {
            if self.0.tymed == TYMED_HGLOBAL.0 as u32 {
                let memory = self.0.u.hGlobal;
                let start = GlobalLock(memory);
                if start.is_null() {
                    return None;
                }
                let bytes = std::slice::from_raw_parts(start.cast::<u8>(), GlobalSize(memory).min(most)).to_vec();
                let _ = GlobalUnlock(memory);
                return Some(bytes);
            }
            if self.0.tymed != TYMED_ISTREAM.0 as u32 {
                return None;
            }
            let stream = self.0.u.pstm.as_ref()?;
            // Some programs leave it at its end. One that cannot go back is at its start.
            let _ = stream.Seek(0, STREAM_SEEK_SET, None);
            let (mut bytes, mut part) = (Vec::new(), vec![0u8; 64 * 1024]);
            while bytes.len() < most {
                let mut length = 0;
                let result = stream.Read(part.as_mut_ptr().cast(), part.len() as u32, Some(&mut length));
                if result.is_err() {
                    return None;
                }
                if length == 0 {
                    break;
                }
                bytes.extend_from_slice(part.get(..length as usize)?);
            }
            Some(bytes)
        }
    }
}

impl std::ops::Drop for Given {
    fn drop(&mut self) {
        // SAFETY: it is filled in by GetData, and released only here.
        unsafe { ReleaseStgMedium(&mut self.0) };
    }
}

fn disk_file(data: &IDataObject) -> Option<PathBuf> {
    let given = Given::get(data, &format(CF_HDROP.0, -1, TYMED_HGLOBAL))?;
    // SAFETY: this format always has such a list, and the buffer has room for the name and its zero.
    unsafe {
        let list = HDROP(given.0.u.hGlobal.0);
        let length = DragQueryFileW(list, 0, None) as usize;
        let mut name = vec![0; length + 1];
        let length = DragQueryFileW(list, 0, Some(&mut name)) as usize;
        (length > 0).then(|| OsString::from_wide(&name[..length]).into())
    }
}

/// The one that looks like a file with scans when there are more.
fn attachment(data: &IDataObject) -> Option<Dropped> {
    let list = Given::get(data, &format(named(CFSTR_FILEDESCRIPTORW), -1, TYMED_HGLOBAL))?.bytes()?;
    let entries = entries(&list);
    let index = entries.iter().position(|(name, _)| name.to_lowercase().ends_with(".zip")).unwrap_or(0);
    let (name, size) = entries.into_iter().nth(index)?;
    let kinds = TYMED(TYMED_ISTREAM.0 | TYMED_HGLOBAL.0);
    let given = Given::get(data, &format(named(CFSTR_FILECONTENTS), index as i32, kinds))?;
    let mut content = given.bytes()?;
    // Memory can be longer than what is in it.
    if let Some(size) = size.filter(|_| given.0.tymed == TYMED_HGLOBAL.0 as u32) {
        content.truncate(size);
    }
    (!content.is_empty()).then_some(Dropped::Attachment { name, content })
}

/// The names, and the sizes when the other program tells them. It is another program's text, so nothing is assumed.
fn entries(list: &[u8]) -> Vec<(String, Option<usize>)> {
    let Some((count, rest)) = list.split_first_chunk() else { return Vec::new() };
    let number = |entry: &[u8], at: usize| u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]]);
    rest.as_chunks::<ENTRY>()
        .0
        .iter()
        .take(u32::from_le_bytes(*count) as usize)
        .map(|entry| {
            let name: Vec<u16> = entry[NAME_AT..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|letter| *letter != 0)
                .collect();
            let size = (number(entry, 0) & HAS_SIZE != 0 && number(entry, SIZE_AT) == 0)
                .then(|| number(entry, SIZE_AT + 4) as usize);
            (String::from_utf16_lossy(&name), size)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use windows::Win32::Foundation::{DV_E_FORMATETC, E_NOTIMPL, HGLOBAL, OLE_E_ADVISENOTSUPPORTED};
    use windows::Win32::System::Com::{IAdviseSink, IDataObject_Impl, IEnumFORMATETC, IEnumSTATDATA, STGMEDIUM_0};
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc};
    use windows::Win32::UI::Shell::SHCreateMemStream;
    use windows::core::HRESULT;

    use super::*;

    /// What an email program offers while somebody drags attachments.
    #[implement(IDataObject)]
    struct Email {
        files: Vec<(&'static str, &'static [u8])>,
        stream: bool,
    }

    fn memory(bytes: &[u8]) -> STGMEDIUM {
        // SAFETY: the memory is as long as what is copied into it.
        unsafe {
            let memory: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes.len()).unwrap();
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), GlobalLock(memory).cast(), bytes.len());
            let _ = GlobalUnlock(memory);
            STGMEDIUM { tymed: TYMED_HGLOBAL.0 as u32, u: STGMEDIUM_0 { hGlobal: memory }, ..Default::default() }
        }
    }

    fn list(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut list = (files.len() as u32).to_le_bytes().to_vec();
        for (name, content) in files {
            let mut entry = [0; ENTRY];
            entry[..4].copy_from_slice(&HAS_SIZE.to_le_bytes());
            entry[SIZE_AT + 4..NAME_AT].copy_from_slice(&(content.len() as u32).to_le_bytes());
            for (place, letter) in entry[NAME_AT..].as_chunks_mut::<2>().0.iter_mut().zip(name.encode_utf16()) {
                place.copy_from_slice(&letter.to_le_bytes());
            }
            list.extend(entry);
        }
        list
    }

    impl IDataObject_Impl for Email_Impl {
        fn GetData(&self, wanted: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
            // SAFETY: the caller passes a valid one, here and below.
            let wanted = unsafe { *wanted };
            if wanted.cfFormat == named(CFSTR_FILEDESCRIPTORW) {
                return Ok(memory(&list(&self.files)));
            }
            let file = self.files.get(wanted.lindex as usize).filter(|_| wanted.cfFormat == named(CFSTR_FILECONTENTS));
            let (_, content) = file.ok_or(DV_E_FORMATETC)?;
            if !self.stream {
                return Ok(memory(content));
            }
            let stream = unsafe { SHCreateMemStream(Some(content)) };
            // At its end, as some email programs do.
            unsafe { stream.as_ref().unwrap().Seek(0, windows::Win32::System::Com::STREAM_SEEK_END, None)? };
            let u = STGMEDIUM_0 { pstm: std::mem::ManuallyDrop::new(stream) };
            Ok(STGMEDIUM { tymed: TYMED_ISTREAM.0 as u32, u, ..Default::default() })
        }

        fn QueryGetData(&self, wanted: *const FORMATETC) -> HRESULT {
            let known = unsafe { *wanted }.cfFormat == named(CFSTR_FILEDESCRIPTORW) && !self.files.is_empty();
            if known { S_OK } else { DV_E_FORMATETC }
        }

        fn GetDataHere(&self, _: *const FORMATETC, _: *mut STGMEDIUM) -> windows::core::Result<()> {
            Err(E_NOTIMPL.into())
        }

        fn GetCanonicalFormatEtc(&self, _: *const FORMATETC, _: *mut FORMATETC) -> HRESULT {
            E_NOTIMPL
        }

        fn SetData(&self, _: *const FORMATETC, _: *const STGMEDIUM, _: BOOL) -> windows::core::Result<()> {
            Err(E_NOTIMPL.into())
        }

        fn EnumFormatEtc(&self, _: u32) -> windows::core::Result<IEnumFORMATETC> {
            Err(E_NOTIMPL.into())
        }

        fn DAdvise(&self, _: *const FORMATETC, _: u32, _: Ref<'_, IAdviseSink>) -> windows::core::Result<u32> {
            Err(OLE_E_ADVISENOTSUPPORTED.into())
        }

        fn DUnadvise(&self, _: u32) -> windows::core::Result<()> {
            Err(OLE_E_ADVISENOTSUPPORTED.into())
        }

        fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
            Err(OLE_E_ADVISENOTSUPPORTED.into())
        }
    }

    /// Drags it over the window and drops it, and gives what came in and what the other program is told.
    fn drop_it(files: &[(&'static str, &'static [u8])], stream: bool) -> (Option<Dropped>, DROPEFFECT) {
        let (to, mut from) = tokio::sync::mpsc::unbounded_channel();
        let target: IDropTarget = Target { to, wanted: Cell::new(false) }.into();
        let email: IDataObject = Email { files: files.to_vec(), stream }.into();
        let (none, place) = (MODIFIERKEYS_FLAGS(0), POINTL::default());
        let mut effect = DROPEFFECT(DROPEFFECT_COPY.0 | 2);
        // SAFETY: everything lives through the calls.
        unsafe {
            target.DragEnter(&email, none, place, &mut effect).unwrap();
            effect = DROPEFFECT(DROPEFFECT_COPY.0 | 2);
            target.Drop(&email, none, place, &mut effect).unwrap();
        }
        (from.try_recv().ok(), effect)
    }

    #[test]
    fn takes_an_attachment_out_of_an_email() {
        let files: &[(&str, &[u8])] = &[("logo.png", b"picture"), ("Scans \u{fc}.ZIP", b"PK scans")];
        for stream in [true, false] {
            let (dropped, effect) = drop_it(files, stream);
            let content = b"PK scans".to_vec();
            assert_eq!(dropped, Some(Dropped::Attachment { name: "Scans \u{fc}.ZIP".into(), content }));
            assert_eq!(effect, DROPEFFECT_COPY);
        }
        assert_eq!(drop_it(&[("empty.zip", b"")], true).0, Some(Dropped::Unreadable));
        assert_eq!(drop_it(&[], true), (None, DROPEFFECT_NONE));
    }

    #[test]
    fn a_broken_list_of_names_is_no_problem() {
        let good = list(&[("a.zip", b"1")]);
        assert_eq!(entries(&good), [("a.zip".to_string(), Some(1))]);
        for length in 0..good.len() {
            assert!(entries(&good[..length]).is_empty());
        }
        let mut many = good.clone();
        many[..4].fill(0xff);
        assert_eq!(entries(&many).len(), 1);
    }
}
