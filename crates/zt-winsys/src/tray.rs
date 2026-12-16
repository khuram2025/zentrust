//! A notification-area (tray) icon with a menu, for the unprivileged tray
//! app (`zt-tray.exe`).
//!
//! [`run`] creates a hidden window that owns the icon, asks the [`App`] for
//! what to show every `refresh_ms`, and shows the app's menu on a click.
//! Everything happens on the calling thread, which must not be used for
//! anything else until [`run`] returns (the app chose Quit, or the session
//! ends).

use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFY_ICON_MESSAGE,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, HICON, HMENU, IDI_ERROR, IDI_INFORMATION,
    IDI_WARNING, LoadIconW, MENU_ITEM_FLAGS, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, SetTimer,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP,
    WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};

/// Which icon to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// All is well.
    Good,
    /// Running, but something needs attention.
    Attention,
    /// Not working.
    Bad,
}

/// One menu entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// A line of information (greyed, does nothing).
    Text(String),
    /// A dividing line.
    Separator,
    /// Something to do; `id` is passed to [`App::command`].
    Action {
        /// Non-zero command id.
        id: u32,
        /// Label.
        text: String,
        /// Whether it can be chosen now.
        enabled: bool,
    },
}

/// What the icon shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The icon.
    pub look: Look,
    /// Hover text (Windows shows up to 127 characters).
    pub tip: String,
    /// The menu, top to bottom.
    pub items: Vec<Item>,
}

/// The app behind the icon.
pub trait App {
    /// What to show now. Called on the tray thread; keep it quick.
    fn view(&mut self) -> View;
    /// The user chose the [`Item::Action`] with this id. Return false to
    /// remove the icon and end [`run`].
    fn command(&mut self, id: u32) -> bool;
}

const CALLBACK: u32 = WM_APP + 1;
const TIMER_ID: usize = 1;
const ICON_ID: u32 = 1;

/// The message Explorer broadcasts when it (re)starts: the icon must be
/// added again.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

struct State {
    app: Box<dyn App>,
    shown: Option<(Look, String)>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// `s` as a NUL-terminated UTF-16 array, cut to fit.
fn fixed<const N: usize>(s: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (slot, c) in out.iter_mut().zip(s.encode_utf16().take(N - 1)) {
        *slot = c;
    }
    out
}

fn icon(look: Look) -> HICON {
    let id = match look {
        Look::Good => IDI_INFORMATION,
        Look::Attention => IDI_WARNING,
        Look::Bad => IDI_ERROR,
    };
    // SAFETY: a system icon (null instance, predefined id); the handle is
    // shared and never freed.
    unsafe { LoadIconW(ptr::null_mut(), id) }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        ..Default::default()
    }
}

fn notify(op: NOTIFY_ICON_MESSAGE, data: &NOTIFYICONDATAW) -> bool {
    // SAFETY: data is a complete NOTIFYICONDATAW with cbSize set.
    unsafe { Shell_NotifyIconW(op, data) != 0 }
}

/// The app's view, without keeping the state borrowed while it is used.
fn current_view() -> Option<View> {
    STATE.with_borrow_mut(|s| s.as_mut().map(|s| s.app.view()))
}

/// Shows the app's current view on the icon (adding the icon with `add`).
fn refresh(hwnd: HWND, add: bool) {
    let Some(view) = current_view() else {
        return;
    };
    let now = (view.look, view.tip.clone());
    let changed = STATE.with_borrow_mut(|s| {
        let s = s.as_mut()?;
        let changed = add || s.shown.as_ref() != Some(&now);
        s.shown = Some(now);
        Some(changed)
    });
    if changed != Some(true) {
        return;
    }
    let data = NOTIFYICONDATAW {
        uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
        uCallbackMessage: CALLBACK,
        hIcon: icon(view.look),
        szTip: fixed(&view.tip),
        ..icon_data(hwnd)
    };
    notify(if add { NIM_ADD } else { NIM_MODIFY }, &data);
}

fn append(menu: HMENU, flags: MENU_ITEM_FLAGS, id: usize, text: &str) {
    let text = wide(text);
    // SAFETY: menu is a live menu; text is NUL-terminated and copied by
    // the call.
    unsafe { AppendMenuW(menu, flags, id, text.as_ptr()) };
}

/// Shows the app's menu at the cursor and runs what the user picks.
fn show_menu(hwnd: HWND) {
    let Some(view) = current_view() else {
        return;
    };
    // SAFETY: no preconditions; a null result is handled.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    for item in &view.items {
        match item {
            Item::Text(t) => append(menu, MF_STRING | MF_GRAYED, 0, t),
            Item::Separator => {
                // SAFETY: menu is live; a separator takes no text.
                unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null()) };
            }
            Item::Action { id, text, enabled } => append(
                menu,
                if *enabled {
                    MF_STRING
                } else {
                    MF_STRING | MF_GRAYED
                },
                *id as usize,
                text,
            ),
        }
    }
    let mut at = POINT { x: 0, y: 0 };
    // SAFETY: at is writable.
    unsafe { GetCursorPos(&mut at) };
    // The menu closes when the user clicks elsewhere only if the window is
    // in the foreground (documented TrackPopupMenu behaviour).
    // SAFETY: hwnd is this thread's live window.
    unsafe { SetForegroundWindow(hwnd) };
    // SAFETY: menu and hwnd are live; no exclusion rectangle. With
    // TPM_RETURNCMD the result is the chosen id (0 for none).
    let chosen = unsafe {
        TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            at.x,
            at.y,
            0,
            hwnd,
            ptr::null(),
        )
    };
    // SAFETY: the menu was created above and is destroyed once.
    unsafe { DestroyMenu(menu) };
    // SAFETY: hwnd is live; WM_NULL does nothing (it ends the menu mode).
    unsafe { PostMessageW(hwnd, WM_NULL, 0, 0) };
    if chosen > 0 {
        let keep =
            STATE.with_borrow_mut(|s| s.as_mut().is_none_or(|s| s.app.command(chosen as u32)));
        if !keep {
            // SAFETY: hwnd is this thread's live window.
            unsafe { DestroyWindow(hwnd) };
        }
    }
}

extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => refresh(hwnd, false),
        CALLBACK => {
            // the low word of lparam is the mouse message on the icon
            let event = (lparam as u32) & 0xffff;
            if event == WM_RBUTTONUP || event == WM_LBUTTONUP {
                show_menu(hwnd);
            }
        }
        WM_DESTROY => {
            notify(NIM_DELETE, &icon_data(hwnd));
            // SAFETY: no preconditions.
            unsafe { PostQuitMessage(0) };
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => refresh(hwnd, true),
        // SAFETY: the arguments are the ones Windows passed in.
        _ => return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
    0
}

/// Shows the icon for `app` until it quits. Checks for a new view every
/// `refresh_ms` milliseconds.
pub fn run(app: Box<dyn App>, refresh_ms: u32) -> io::Result<()> {
    let class = wide("ZenTrustTray");
    let title = wide("ZenTrust");
    // SAFETY: a null name asks for this executable's module.
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    let taskbar = wide("TaskbarCreated");
    // SAFETY: taskbar is NUL-terminated.
    let id = unsafe { RegisterWindowMessageW(taskbar.as_ptr()) };
    TASKBAR_CREATED.store(id, Ordering::Relaxed);
    let wc = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    // SAFETY: wc is complete; the class name outlives the class (it lives
    // until this function returns, after the window is gone).
    if unsafe { RegisterClassW(&wc) } == 0 {
        return Err(io::Error::last_os_error());
    }
    STATE.set(Some(State { app, shown: None }));
    // SAFETY: the class is registered above; the names are NUL-terminated;
    // a hidden top-level window with no parent, menu or creation data.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        let e = io::Error::last_os_error();
        STATE.set(None);
        return Err(e);
    }
    refresh(hwnd, true);
    // SAFETY: hwnd is live; no timer callback (WM_TIMER is posted).
    unsafe { SetTimer(hwnd, TIMER_ID, refresh_ms, None) };
    let mut msg = MSG::default();
    let result = loop {
        // SAFETY: msg is writable; any window of this thread.
        let r = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
        if r == 0 {
            break Ok(());
        }
        if r == -1 {
            break Err(io::Error::last_os_error());
        }
        // SAFETY: msg was filled by GetMessageW.
        unsafe { TranslateMessage(&msg) };
        // SAFETY: as above.
        unsafe { DispatchMessageW(&msg) };
    };
    STATE.set(None);
    result
}

/// Held while this is the only running copy; see [`single_instance`].
pub struct InstanceGuard(HANDLE);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: the mutex handle is owned here and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Claims `name` (such as `Local\ZenTrustTray`, one per signed-in session).
/// `None` if another copy holds it.
pub fn single_instance(name: &str) -> io::Result<Option<InstanceGuard>> {
    let name = wide(name);
    // SAFETY: default security, not initially owned, NUL-terminated name.
    let h = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let guard = InstanceGuard(h);
    // SAFETY: no preconditions; it reports on the CreateMutexW call above.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return Ok(None);
    }
    Ok(Some(guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tips_are_cut_to_fit() {
        let t: [u16; 8] = fixed("ZenTrust connected");
        assert_eq!(String::from_utf16_lossy(&t[..7]), "ZenTrus");
        assert_eq!(t[7], 0);
        let t: [u16; 8] = fixed("ok");
        assert_eq!(&t[..3], &[b'o' as u16, b'k' as u16, 0]);
    }
}
