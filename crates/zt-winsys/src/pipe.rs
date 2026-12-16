//! The local control pipe (`\\.\pipe\zentrust-node`): who may connect, and
//! who may serve it.
//!
//! - **Server.** The pipe's access list lets SYSTEM and Administrators do
//!   anything, and users signed in at this computer (the Interactive group:
//!   console and remote desktop sessions) read and write data. It does not
//!   give them `FILE_CREATE_PIPE_INSTANCE`, so an ordinary user cannot add a
//!   pipe instance of their own beside the service's and answer clients in
//!   its place. Remote clients are refused.
//! - **Client.** Opens the pipe asking only for what the access list grants
//!   users (read, and write data), with identification-level security, so a
//!   server can learn who the client is but cannot act as them. Before it
//!   trusts an answer it checks who owns the pipe (its creator): SYSTEM or
//!   Administrators (the service), or the client's own account (a node
//!   started by hand). An ordinary user who creates the pipe first, while
//!   the service is stopped, is refused.

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::ptr;
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The pipe's access list. `0x12008b` is `FILE_GENERIC_READ` plus
/// `FILE_WRITE_DATA`: exactly what [`open`] asks for, and without
/// `FILE_CREATE_PIPE_INSTANCE` (0x4).
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;IU)";

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// A security descriptor allocated by the system, freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: text is NUL-terminated and outlives the call; sd is a
        // valid out pointer; the size out pointer may be null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated with LocalAlloc (by the SDDL
        // conversion or GetSecurityInfo) and is freed once, here.
        unsafe { LocalFree(self.0) };
    }
}

/// Creates one instance of the pipe with [`PIPE_SDDL`]. `options` carries
/// the rest (first instance, refusing remote clients).
pub fn create(options: &ServerOptions, name: &OsStr) -> io::Result<NamedPipeServer> {
    let sd = Descriptor::from_sddl(PIPE_SDDL)?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: attrs is a complete SECURITY_ATTRIBUTES whose descriptor
    // lives (in `sd`) until after the call, which copies it into the pipe.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attrs).cast()) }
}

/// An owned handle, closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned here; it is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// A token's TOKEN_USER answer. The SID it names lives inside the same
/// buffer, so the buffer is kept as it was filled.
struct TokenUserBuf(Vec<u64>);

impl TokenUserBuf {
    fn sid(&self) -> *mut c_void {
        let header = self.0.as_ptr().cast::<TOKEN_USER>();
        // SAFETY: the buffer holds a TOKEN_USER written by
        // GetTokenInformation, and u64 elements align it.
        let user = unsafe { header.read() };
        user.User.Sid
    }
}

/// The user of a process's token.
fn token_user(process: HANDLE) -> io::Result<TokenUserBuf> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: process is a valid process handle; token is an out pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle(token);
    let mut len = 0u32;
    // SAFETY: a size query: no buffer, len receives the size needed.
    unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 elements keep the buffer aligned for TOKEN_USER
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: buf has room for len bytes and is aligned for TOKEN_USER.
    let ok =
        unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TokenUserBuf(buf))
}

/// The owner of the pipe `client` is connected to, which only its creator
/// sets: SYSTEM or Administrators (the service, or a node an administrator
/// started) or this process's own account (a node started by hand). An
/// ordinary user's pipe is owned by that user. Errors otherwise. (The
/// server process itself cannot be asked: an ordinary user may not open
/// the service's process.)
fn check_server(client: &NamedPipeClient) -> io::Result<()> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is the open pipe, opened with READ_CONTROL (part of
    // GENERIC_READ); owner and sd are out pointers; the other parts are not
    // asked for.
    let rc = unsafe {
        GetSecurityInfo(
            client.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // owner points into sd, freed when this goes
    let sd = Descriptor(sd);
    // SAFETY: owner points into the descriptor, which outlives the call.
    let trusted = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0
        // SAFETY: as above.
        || unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) } != 0;
    if trusted {
        return Ok(());
    }
    // SAFETY: GetCurrentProcess returns a pseudo-handle; no preconditions.
    let me = token_user(unsafe { GetCurrentProcess() })?;
    // SAFETY: both SIDs point into buffers that outlive the call.
    if unsafe { EqualSid(owner, me.sid()) } != 0 {
        return Ok(());
    }
    drop(sd);
    let mut pid = 0u32;
    // SAFETY: the handle is the open pipe; pid is an out pointer.
    unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) };
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "the pipe is served by process {pid}, which is neither the ZenTrust service nor yours"
        ),
    ))
}

/// Opens the pipe as an ordinary user may (read, and write data, with
/// identification-level security) and checks who serves it. Needs a tokio
/// runtime.
pub fn open(name: &OsStr) -> io::Result<NamedPipeClient> {
    let path = wide(name);
    // SAFETY: path is NUL-terminated and outlives the call; no security
    // attributes or template.
    let h = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | FILE_WRITE_DATA,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: h is a freshly opened, overlapped pipe handle owned by no one
    // else; the client takes ownership and closes it.
    let client = unsafe { NamedPipeClient::from_raw_handle(h) }?;
    check_server(&client)?;
    Ok(client)
}
