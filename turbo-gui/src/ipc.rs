use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};
use turbo::{Result, TurboError};

use crate::gui::GuiError;

#[cfg(unix)]
use std::fs;

#[cfg(unix)]
use std::io;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
use tokio::io::{ReadHalf, WriteHalf};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

/// Windows named-pipe hardening: restrictive DACL, remote clients rejected,
/// first-instance semantics and peer identity checks (see the module docs on
/// each function).
#[cfg(windows)]
mod winsec {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, BOOL, HANDLE, HLOCAL, PSID};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Well-known SID of the LocalSystem account.
    const SYSTEM_SID: &str = "S-1-5-18";
    /// Well-known SID of BUILTIN\Administrators.
    const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
    /// `SECURITY_IDENTIFICATION`: the pipe server may identify the client but
    /// never impersonate it.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    /// Named-pipe path (`\\.\pipe\<name>`) for an IPC socket path.
    pub fn pipe_path_for(socket_path: &std::path::Path) -> io::Result<String> {
        let name = socket_path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "IPC path has no file name")
        })?;
        Ok(format!(r"\\.\pipe\{}", name.to_string_lossy()))
    }

    fn to_io(e: windows::core::Error) -> io::Error {
        let code = e.code().0 as u32;
        // Preserve FACILITY_WIN32 error codes (e.g. ERROR_ACCESS_DENIED = 5 ->
        // ErrorKind::PermissionDenied) so the Medium-to-High UAC check works.
        if (code & 0xFFFF_0000) == 0x8007_0000 {
            return io::Error::from_raw_os_error((code & 0xFFFF) as i32);
        }
        io::Error::other(e)
    }

    /// Closes a process or token handle on drop.
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by a successful Win32 call and is
            // owned exclusively by this guard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// String form of the user SID in an access token.
    fn token_user_sid(token: HANDLE) -> io::Result<String> {
        // SAFETY: all pointers passed below refer to live local buffers whose
        // sizes are passed alongside them; the SID string allocated by
        // ConvertSidToStringSidW is released with LocalFree.
        unsafe {
            let mut needed = 0u32;
            // Fails with ERROR_INSUFFICIENT_BUFFER and reports the size.
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 {
                return Err(io::Error::last_os_error());
            }
            // u64 elements keep the buffer aligned for TOKEN_USER.
            let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &mut needed,
            )
            .map_err(to_io)?;
            let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
            sid_to_string(user.User.Sid)
        }
    }

    /// String form of a SID.
    ///
    /// # Safety
    /// `sid` must point to a valid SID.
    unsafe fn sid_to_string(sid: PSID) -> io::Result<String> {
        let mut sid_str = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut sid_str).map_err(to_io)?;
        let result = sid_str.to_string();
        let _ = LocalFree(HLOCAL(sid_str.0.cast()));
        result.map_err(io::Error::other)
    }

    /// Owner SID of a kernel object (here: the pipe), read from its handle.
    /// Unlike a process-token query, this works even when the pipe is served
    /// by an elevated or SYSTEM process.
    fn object_owner_sid(handle: HANDLE) -> io::Result<String> {
        // SAFETY: `handle` is valid for the call; the returned security
        // descriptor (which owns the SID memory) is freed with LocalFree
        // after the SID has been converted to a string.
        unsafe {
            let mut owner = PSID::default();
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                Some(&mut descriptor),
            )
            .map_err(to_io)?;
            let result = sid_to_string(owner);
            let _ = LocalFree(HLOCAL(descriptor.0));
            result
        }
    }

    /// SID string of the user running the current process.
    pub fn current_user_sid() -> io::Result<String> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
        // closing; the token handle is owned by `Handle`.
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(to_io)?;
            let token = Handle(token);
            token_user_sid(token.0)
        }
    }

    fn process_user_sid(pid: u32) -> io::Result<String> {
        // SAFETY: handles are owned by `Handle` guards and closed on drop.
        unsafe {
            let process =
                Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).map_err(to_io)?);
            let mut token = HANDLE::default();
            OpenProcessToken(process.0, TOKEN_QUERY, &mut token).map_err(to_io)?;
            let token = Handle(token);
            token_user_sid(token.0)
        }
    }

    fn check_peer_sid(sid: &str, own_sid: &str, what: &str) -> io::Result<()> {
        if sid == own_sid || sid == SYSTEM_SID {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing IPC {what}: unexpected user SID {sid}"),
            ))
        }
    }

    /// Verifies that the process on the client end of `server` runs as the
    /// current user, LocalSystem, or an elevated Administrator.
    ///
    /// Under UAC the GUI runs at Medium integrity while the spawned daemon runs
    /// at High integrity; `OpenProcessToken` from Medium to High fails with
    /// `ERROR_ACCESS_DENIED`. Because the pipe's protected DACL only grants
    /// access to SYSTEM, BUILTIN\Administrators, and `own_sid` (and rejects
    /// remote clients) and the pipe name carries a 128-bit per-session random
    /// nonce, an `AccessDenied` token query indicates a higher-privilege local
    /// peer already permitted by the DACL.
    pub fn verify_client(server: &NamedPipeServer, own_sid: &str) -> io::Result<()> {
        let mut pid = 0u32;
        // SAFETY: the raw handle is valid for the lifetime of `server`.
        unsafe {
            GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle() as isize), &mut pid)
                .map_err(to_io)?;
        }
        match process_user_sid(pid) {
            Ok(sid) if sid == ADMINISTRATORS_SID => Ok(()),
            Ok(sid) => check_peer_sid(&sid, own_sid, "client"),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                // Non-elevated GUI cannot open the token of a UAC-elevated daemon.
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Verifies who serves the pipe (guards against a squatted pipe name).
    ///
    /// The pipe object's owner is read from the client handle and must be the
    /// current user, LocalSystem or BUILTIN\Administrators (an elevated
    /// daemon's default owner). A non-elevated client usually cannot open the
    /// elevated server's process token, so the token check is only a fallback
    /// for when the owner cannot be read.
    fn verify_server(client: &NamedPipeClient, own_sid: &str) -> io::Result<()> {
        let handle = HANDLE(client.as_raw_handle() as isize);
        match object_owner_sid(handle) {
            Ok(owner) if owner == ADMINISTRATORS_SID => Ok(()),
            Ok(owner) => check_peer_sid(&owner, own_sid, "server"),
            Err(_) => {
                let mut pid = 0u32;
                // SAFETY: the raw handle is valid for the lifetime of `client`.
                unsafe {
                    GetNamedPipeServerProcessId(handle, &mut pid).map_err(to_io)?;
                }
                check_peer_sid(&process_user_sid(pid)?, own_sid, "server")
            }
        }
    }

    /// Opens the pipe without allowing the server to impersonate us, then
    /// checks who is serving it.
    pub fn open_client(pipe_path: &str) -> io::Result<NamedPipeClient> {
        let own_sid = current_user_sid()?;
        let client = ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe_path)?;
        verify_server(&client, &own_sid)?;
        Ok(client)
    }

    /// Creates one pipe instance whose DACL grants access only to SYSTEM,
    /// BUILTIN\Administrators (needed for over-the-shoulder UAC elevation), and
    /// `user_sid`, rejecting remote clients. `first` requests first-instance
    /// semantics, which fail if another process already owns the pipe name.
    pub fn create_instance(
        pipe_path: &str,
        user_sid: &str,
        first: bool,
    ) -> io::Result<NamedPipeServer> {
        // Protected DACL: GENERIC_ALL for SYSTEM, Administrators, and the current user only.
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})");
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; the returned
        // descriptor is released with LocalFree after the pipe is created
        // (CreateNamedPipe copies the descriptor).
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                1, // SDDL_REVISION_1
                &mut descriptor,
                None,
            )
            .map_err(to_io)?;
            let mut attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: BOOL(0),
            };
            let result = ServerOptions::new()
                .first_pipe_instance(first)
                .access_inbound(true)
                .access_outbound(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    pipe_path,
                    (&mut attrs as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
                );
            let _ = LocalFree(HLOCAL(descriptor.0));
            result
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionMetrics {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub connection_duration: Duration,
    /// Client tunnel primary address. Either family (`IpNet`): an
    /// IPv6-primary server assigns an IPv6 primary.
    pub client_address: Option<IpNet>,
    /// Server tunnel primary address, same family as `client_address`.
    pub server_address: Option<IpNet>,
    /// Client tunnel secondary address of the opposite family (the optional
    /// IPv4 secondary when the primary is IPv6, and vice versa). The `_v6`
    /// suffix follows the cross-app naming; the value is not necessarily IPv6.
    #[serde(default)]
    pub client_address_v6: Option<IpNet>,
    /// Server tunnel secondary address of the opposite family.
    #[serde(default)]
    pub server_address_v6: Option<IpNet>,
    /// Active outer transport ("TCP", "UDP", "WEBSOCKET" or "GRPC").
    #[serde(default)]
    pub active_protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error(GuiError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientStatus {
    pub status: ConnectionStatus,
    pub metrics: Option<ConnectionMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcMessage {
    StartClient { config_path: PathBuf },
    StopClient,
    GetStatus,
    StatusUpdate(ClientStatus),
    Error(GuiError),
    Shutdown,
}

pub struct IpcServer {
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(windows)]
    pipe_path: String,
    /// SID of the user running this process; the only non-SYSTEM peer allowed.
    #[cfg(windows)]
    user_sid: String,
    /// Listening instance waiting for the next client.
    #[cfg(windows)]
    pending: tokio::sync::Mutex<Option<NamedPipeServer>>,
}

impl IpcServer {
    pub fn new(socket_path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            // The socket lives in a private (0700, owned by us) directory, so
            // no other local user can reach it between bind() and chmod().
            if let Some(parent) = socket_path.parent() {
                if !parent.as_os_str().is_empty() {
                    ensure_private_dir(parent)?;
                }
            }

            // Only ever remove a *stale* socket; never a file, dir, symlink, or live server.
            match fs::symlink_metadata(socket_path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    if std::os::unix::net::UnixStream::connect(socket_path).is_ok() {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "refusing to replace {}: another IPC server is already listening",
                                socket_path.display()
                            ),
                        )
                        .into());
                    }
                    fs::remove_file(socket_path)?;
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to replace {}: exists and is not a socket",
                            socket_path.display()
                        ),
                    )
                    .into())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }

            let listener = UnixListener::bind(socket_path)?;

            // Set socket file permissions to 0600 (user read/write only)
            let permissions = fs::Permissions::from_mode(0o600);
            fs::set_permissions(socket_path, permissions)?;

            info!("IPC server listening on: {:?}", socket_path);
            Ok(Self { listener })
        }

        #[cfg(windows)]
        {
            let pipe_path = winsec::pipe_path_for(socket_path)?;
            let user_sid = winsec::current_user_sid()?;
            // First-instance semantics: fail if the name is already taken, so
            // a squatter cannot pose as the server.
            let first = winsec::create_instance(&pipe_path, &user_sid, true)?;
            info!("IPC server listening on: {}", pipe_path);
            Ok(Self {
                pipe_path,
                user_sid,
                pending: tokio::sync::Mutex::new(Some(first)),
            })
        }
    }

    pub async fn accept(&self) -> Result<IpcConnection> {
        #[cfg(unix)]
        {
            loop {
                let (stream, _) = self.listener.accept().await?;
                // Only ourselves or the root daemon we spawned may talk to us.
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == effective_uid() || cred.uid() == 0 => {
                        return Ok(IpcConnection::new_unix(stream));
                    }
                    Ok(cred) => {
                        warn!("Rejecting IPC peer with unexpected uid {}", cred.uid());
                    }
                    Err(e) => warn!("Rejecting IPC peer: cannot read credentials: {e}"),
                }
            }
        }

        #[cfg(windows)]
        {
            loop {
                let server = match self.pending.lock().await.take() {
                    Some(server) => server,
                    None => winsec::create_instance(&self.pipe_path, &self.user_sid, false)?,
                };
                if let Err(e) = server.connect().await {
                    // One failed connect must not end the accept loop; the
                    // broken instance is dropped and replaced on the next turn.
                    warn!("IPC pipe connect failed: {e}");
                    // Avoid spinning when the failure is deterministic.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                // Queue the next listening instance before serving this one.
                *self.pending.lock().await = Some(winsec::create_instance(
                    &self.pipe_path,
                    &self.user_sid,
                    false,
                )?);
                match winsec::verify_client(&server, &self.user_sid) {
                    Ok(()) => return Ok(IpcConnection::new_windows_server(server)),
                    Err(e) => warn!("Rejecting IPC peer: {e}"),
                }
            }
        }
    }
}

pub struct IpcClient {
    connection: IpcConnection,
}

impl IpcClient {
    pub async fn connect(socket_path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            debug!("Attempting to connect to IPC socket at: {:?}", socket_path);
            let owner = verify_socket_owner(socket_path)?;
            let stream = UnixStream::connect(socket_path).await.map_err(|e| {
                debug!(
                    "Failed to connect to Unix socket at {:?}: {}",
                    socket_path, e
                );
                e
            })?;
            let peer = stream.peer_cred()?;
            if peer.uid() != owner {
                return Err(TurboError::system(format!(
                    "refusing IPC server: peer uid {} does not match socket owner {}",
                    peer.uid(),
                    owner
                )));
            }
            let connection = IpcConnection::new_unix(stream);
            debug!("Successfully connected to IPC socket");
            Ok(Self { connection })
        }

        #[cfg(windows)]
        {
            let pipe_path = winsec::pipe_path_for(socket_path)?;
            let stream = winsec::open_client(&pipe_path)?;
            let connection = IpcConnection::new_windows_client(stream);
            Ok(Self { connection })
        }
    }

    pub async fn send(&mut self, message: &IpcMessage) -> Result<()> {
        self.connection.send(message).await
    }

    pub async fn recv(&mut self) -> Result<IpcMessage> {
        self.connection.recv().await
    }
}

/// IPC connection with properly buffered reader for reliable message reception.
#[cfg(unix)]
pub struct IpcConnection {
    reader: BufReader<ReadHalf<UnixStream>>,
    writer: WriteHalf<UnixStream>,
}

#[cfg(windows)]
pub struct IpcConnection {
    inner: WindowsPipeConnection,
}

#[cfg(windows)]
enum WindowsPipeConnection {
    Server {
        reader: BufReader<tokio::io::ReadHalf<NamedPipeServer>>,
        writer: tokio::io::WriteHalf<NamedPipeServer>,
    },
    Client {
        reader: BufReader<tokio::io::ReadHalf<NamedPipeClient>>,
        writer: tokio::io::WriteHalf<NamedPipeClient>,
    },
}

impl IpcConnection {
    /// Creates a new IPC connection from a Unix stream.
    #[cfg(unix)]
    pub fn new_unix(stream: UnixStream) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        }
    }

    /// Connects to an IPC server at the given path.
    #[cfg(unix)]
    pub async fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self::new_unix(stream))
    }

    /// Creates a new IPC connection from a Windows named pipe server.
    #[cfg(windows)]
    pub fn new_windows_server(stream: NamedPipeServer) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            inner: WindowsPipeConnection::Server {
                reader: BufReader::new(read_half),
                writer: write_half,
            },
        }
    }

    /// Creates a new IPC connection from a Windows named pipe client.
    #[cfg(windows)]
    pub fn new_windows_client(stream: NamedPipeClient) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            inner: WindowsPipeConnection::Client {
                reader: BufReader::new(read_half),
                writer: write_half,
            },
        }
    }

    /// Connects to an IPC server at the given path.
    #[cfg(windows)]
    pub async fn connect(path: &Path) -> Result<Self> {
        let pipe_path = winsec::pipe_path_for(path)?;
        let client = winsec::open_client(&pipe_path)?;
        Ok(Self::new_windows_client(client))
    }

    #[cfg(unix)]
    pub async fn send(&mut self, message: &IpcMessage) -> Result<()> {
        let json = serde_json::to_string(message)?;
        debug!("Sending IPC message: {}", json);

        self.writer.write_all(json.as_bytes()).await?;
        self.writer.write_all(b"\n").await?;
        self.writer.flush().await?;

        Ok(())
    }

    #[cfg(windows)]
    pub async fn send(&mut self, message: &IpcMessage) -> Result<()> {
        let json = serde_json::to_string(message)?;
        debug!("Sending IPC message: {}", json);

        match &mut self.inner {
            WindowsPipeConnection::Server { writer, .. } => {
                writer.write_all(json.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
            WindowsPipeConnection::Client { writer, .. } => {
                writer.write_all(json.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }
        }

        Ok(())
    }

    #[cfg(unix)]
    pub async fn recv(&mut self) -> Result<IpcMessage> {
        let line = read_bounded_line(&mut self.reader).await?;
        debug!("Received IPC message: {}", line.trim());
        let message: IpcMessage = serde_json::from_str(line.trim())?;
        Ok(message)
    }

    #[cfg(windows)]
    pub async fn recv(&mut self) -> Result<IpcMessage> {
        let line = match &mut self.inner {
            WindowsPipeConnection::Server { reader, .. } => read_bounded_line(reader).await?,
            WindowsPipeConnection::Client { reader, .. } => read_bounded_line(reader).await?,
        };

        debug!("Received IPC message: {}", line.trim());
        let message: IpcMessage = serde_json::from_str(line.trim())?;
        Ok(message)
    }
}

/// Maximum size of one IPC message line (excluding the newline).
const MAX_IPC_LINE: usize = 64 * 1024;

/// Reads one newline-terminated line, never buffering more than
/// `MAX_IPC_LINE` bytes. A longer line is an error (the caller should drop
/// the connection).
async fn read_bounded_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    let n = (&mut *reader)
        .take(MAX_IPC_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Err(TurboError::system("Connection closed"));
    }
    if buf.last() != Some(&b'\n') && buf.len() > MAX_IPC_LINE {
        return Err(TurboError::system(format!(
            "IPC message exceeds {MAX_IPC_LINE} bytes"
        )));
    }
    String::from_utf8(buf).map_err(|_| TurboError::system("IPC message is not valid UTF-8"))
}

/// Checks that the socket is a real socket owned by the same user as its
/// private parent directory (not group/other writable); returns that owner uid.
#[cfg(unix)]
fn verify_socket_owner(socket_path: &Path) -> Result<u32> {
    let bad = |why: &str| {
        TurboError::system(format!(
            "refusing IPC socket {}: {why}",
            socket_path.display()
        ))
    };
    let meta = fs::symlink_metadata(socket_path)?;
    if !meta.file_type().is_socket() {
        return Err(bad("not a socket"));
    }
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pmeta = fs::symlink_metadata(parent)?;
    if !pmeta.file_type().is_dir() {
        return Err(bad("parent is not a real directory"));
    }
    if pmeta.uid() != meta.uid() {
        return Err(bad("socket and parent directory have different owners"));
    }
    if pmeta.mode() & 0o022 != 0 {
        return Err(bad("parent directory is writable by group or others"));
    }
    Ok(meta.uid())
}

/// Verifies that an IPC socket belongs to `expected_uid` when known.
#[cfg(unix)]
pub fn verify_socket_expected_owner(socket_path: &Path, expected_uid: Option<u32>) -> Result<()> {
    let owner = verify_socket_owner(socket_path)?;
    if let Some(expected) = expected_uid {
        if owner != expected {
            return Err(TurboError::system(format!(
                "refusing IPC socket {}: owner uid {owner} does not match expected uid {expected}",
                socket_path.display()
            )));
        }
    }
    Ok(())
}

/// Opens the daemon log (create+append, mode 0600) without following
/// symlinks or blocking on FIFOs, then verifies it is a regular file with a
/// single link owned by the expected user.
#[cfg(unix)]
pub fn open_log_file_safely(path: &Path) -> io::Result<fs::File> {
    open_log_file_safely_for(path, None)
}

/// Whether a log directory owned by `owner` is acceptable:
/// - When `log_owner_uid` is `Some(uid)` (elevated daemon logging into the
///   unprivileged GUI user's directory), ONLY `owner == uid` is accepted (never
///   root-owned system directories such as `/etc` or `/root`).
/// - Otherwise, only `owner == euid` is accepted.
#[cfg(unix)]
pub(crate) fn log_owner_acceptable(owner: u32, euid: u32, log_owner_uid: Option<u32>) -> bool {
    match log_owner_uid {
        Some(uid) => owner == uid,
        None => owner == euid,
    }
}

/// Opens every component of `dir` without following symlinks using `openat`.
#[cfg(unix)]
fn open_dir_nofollow_walk(dir: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    // On macOS, `/var`, `/tmp`, and `/etc` are SIP-protected root symlinks to
    // `/private/*` (`std::env::temp_dir()` returns `/var/folders/...`).
    // Rewrite only those immutable OS root prefixes so `O_NOFOLLOW` still
    // rejects every user-controlled symlink below them.
    #[cfg(target_os = "macos")]
    let normalized = if let Ok(rest) = dir.strip_prefix("/var") {
        Path::new("/private/var").join(rest)
    } else if let Ok(rest) = dir.strip_prefix("/tmp") {
        Path::new("/private/tmp").join(rest)
    } else if let Ok(rest) = dir.strip_prefix("/etc") {
        Path::new("/private/etc").join(rest)
    } else {
        dir.to_path_buf()
    };
    #[cfg(not(target_os = "macos"))]
    let normalized = dir.to_path_buf();

    let mut cur: Option<OwnedFd> = None;
    for comp in normalized.components() {
        match comp {
            Component::RootDir => {
                let root = CString::new("/").unwrap();
                // SAFETY: static valid C string.
                let fd = unsafe {
                    libc::open(
                        root.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            Component::CurDir => {
                if cur.is_none() {
                    let dot = CString::new(".").unwrap();
                    let fd = unsafe {
                        libc::open(
                            dot.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing '..' component in log directory path",
                ));
            }
            Component::Normal(part) => {
                let c_part = CString::new(part.as_bytes()).map_err(|_| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "NUL byte in log path")
                })?;
                let base_fd = match &cur {
                    Some(d) => d.as_raw_fd(),
                    None => libc::AT_FDCWD,
                };
                // SAFETY: base_fd is a valid directory fd or AT_FDCWD; c_part is NUL-terminated.
                let next_fd = unsafe {
                    libc::openat(
                        base_fd,
                        c_part.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                cur = Some(unsafe { OwnedFd::from_raw_fd(next_fd) });
            }
            Component::Prefix(_) => {}
        }
    }

    cur.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty log parent path"))
}

/// Like [`open_log_file_safely`], additionally accepting directories owned by
/// `log_owner_uid` (and files owned by `log_owner_uid` or `euid`). Every
/// ancestor component is opened with `O_NOFOLLOW` so symlinks anywhere in the
/// path are rejected.
#[cfg(unix)]
pub fn open_log_file_safely_for(path: &Path, log_owner_uid: Option<u32>) -> io::Result<fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let deny = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing log file {}: {why}", path.display()),
        )
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| deny("path has no file name"))?;
    let c_name = CString::new(name.as_bytes()).map_err(|_| deny("path contains a NUL byte"))?;

    // Walk every directory component with O_NOFOLLOW to prevent ancestor
    // symlink traversal, then vet the opened parent directory fd itself.
    let dir = open_dir_nofollow_walk(parent)?;
    let dir_meta = fs::File::from(dir.try_clone()?).metadata()?;
    if !dir_meta.file_type().is_dir() {
        return Err(deny("parent is not a directory"));
    }
    let euid = effective_uid();
    if !log_owner_acceptable(dir_meta.uid(), euid, log_owner_uid) {
        return Err(deny("parent directory owned by an unexpected user"));
    }
    if dir_meta.mode() & 0o022 != 0 {
        return Err(deny("parent directory is writable by group or others"));
    }

    // SAFETY: dir and c_name are valid for the duration of the call.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY
                | libc::O_APPEND
                | libc::O_CREAT
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_NOCTTY
                | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a freshly opened descriptor owned by nobody else.
    let file = unsafe { fs::File::from_raw_fd(raw) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(deny("not a regular file"));
    }
    if meta.nlink() != 1 {
        return Err(deny("file has multiple hard links"));
    }
    // The log file inside the vetted user directory may be owned by either
    // `log_owner_uid` (if pre-existing) or `euid` (if just created by root
    // daemon inside the user's directory).
    let file_owner_ok = meta.uid() == euid || log_owner_uid.is_some_and(|uid| meta.uid() == uid);
    if !file_owner_ok {
        return Err(deny("owned by another user"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Opens and reads a regular config file via `O_NOFOLLOW` directory walk and
/// `openat`, eliminating TOCTOU races between path validation and parsing.
///
/// When `expected_owner_uid` is `Some(uid)`, strictly requires the config file
/// to be owned by `uid` (never allowing root-owned files like `/etc/shadow`).
#[cfg(unix)]
pub fn read_config_file_safely_for(
    path: &Path,
    expected_owner_uid: Option<u32>,
) -> io::Result<String> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

    let deny = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing config file {}: {why}", path.display()),
        )
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| deny("path has no file name"))?;
    let c_name = CString::new(name.as_bytes()).map_err(|_| deny("path contains a NUL byte"))?;

    let dir = open_dir_nofollow_walk(parent)?;
    // SAFETY: dir and c_name are valid for the duration of the call.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a freshly opened descriptor owned exclusively by `file`.
    let file = unsafe { fs::File::from_raw_fd(raw) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(deny(
            "must be a regular file (not a symlink or special file)",
        ));
    }
    if meta.nlink() != 1 {
        return Err(deny("file has multiple hard links"));
    }
    if let Some(expected) = expected_owner_uid {
        if meta.uid() != expected {
            return Err(deny(&format!(
                "owner uid {} does not match invoking user {expected}",
                meta.uid()
            )));
        }
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(deny("config file exceeds 1 MiB limit"));
    }

    let mut content = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > MAX_CONFIG_BYTES {
        return Err(deny("config file exceeds 1 MiB limit"));
    }
    Ok(content)
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Ensure `dir` is a real directory owned by us and not group/other
/// writable, creating it with mode 0700 if absent.
#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(grand) = dir.parent() {
                if !grand.as_os_str().is_empty() && !grand.exists() {
                    fs::create_dir_all(grand)?;
                }
            }
            match fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                // Lost a creation race: fall through to validation.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            fs::symlink_metadata(dir)?
        }
        Err(e) => return Err(e),
    };
    let bad = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing IPC directory {}: {why}", dir.display()),
        )
    };
    if !meta.file_type().is_dir() {
        return Err(bad("not a real directory (symlink or file)"));
    }
    if meta.uid() != effective_uid() {
        return Err(bad("not owned by the current user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(bad("writable by group or others"));
    }
    Ok(())
}

pub fn get_ipc_socket_path(instance_name: &str) -> PathBuf {
    #[cfg(unix)]
    {
        // Use XDG_RUNTIME_DIR if available and the directory exists
        if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR") {
            let runtime_path = PathBuf::from(&runtime_dir);
            if runtime_path.exists() && runtime_path.is_dir() {
                return runtime_path.join(format!("turbo-{instance_name}.sock"));
            }
        }
        // Fall back to a per-user private directory under the temp dir; the
        // server creates it with mode 0700 and refuses to use a foreign one.
        env::temp_dir()
            .join(format!("turbo-{}", effective_uid()))
            .join(format!("turbo-{instance_name}.sock"))
    }

    #[cfg(not(unix))]
    {
        env::temp_dir().join(format!("turbo-{instance_name}.sock"))
    }
}

/// Returns an unpredictable per-session IPC socket/pipe path containing a
/// 128-bit random nonce so no same-user process can pre-squat the Windows
/// named pipe (or Unix socket name) before the GUI creates it.
pub fn get_session_ipc_socket_path(instance_name: &str) -> PathBuf {
    let mut nonce = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let suffix = hex::encode(nonce);
    let tagged = format!("{instance_name}-{suffix}");
    get_ipc_socket_path(&tagged)
}

pub fn get_log_file_path(instance_name: &str) -> PathBuf {
    #[cfg(unix)]
    {
        // Use XDG_STATE_HOME (~/.local/state) for logs, or fall back to XDG_RUNTIME_DIR
        if let Ok(state_dir) = env::var("XDG_STATE_HOME") {
            let state_path = PathBuf::from(&state_dir);
            if state_path.exists() && state_path.is_dir() {
                return state_path.join(format!("turbo-{instance_name}.log"));
            }
        }
        if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR") {
            let runtime_path = PathBuf::from(&runtime_dir);
            if runtime_path.exists() && runtime_path.is_dir() {
                return runtime_path.join(format!("turbo-{instance_name}.log"));
            }
        }
        // Same private per-user directory as the socket. Side effect: it is
        // created here (0700) because the caller computes this path before
        // spawning the elevated daemon; if it cannot be made safe the path is
        // still returned and the daemon falls back to stderr logging.
        let dir = env::temp_dir().join(format!("turbo-{}", effective_uid()));
        if let Err(e) = ensure_private_dir(&dir) {
            warn!("Cannot prepare private log directory: {e}");
        }
        dir.join(format!("turbo-{instance_name}.log"))
    }

    #[cfg(not(unix))]
    {
        env::temp_dir().join(format!("turbo-{instance_name}.log"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metrics() -> ConnectionMetrics {
        ConnectionMetrics {
            bytes_sent: 1,
            bytes_received: 2,
            packets_sent: 3,
            packets_received: 4,
            connection_duration: Duration::from_secs(5),
            client_address: Some("fd00::2/64".parse().unwrap()),
            server_address: Some("fd00::1/64".parse().unwrap()),
            client_address_v6: Some("10.11.12.13/24".parse().unwrap()),
            server_address_v6: Some("10.11.12.1/24".parse().unwrap()),
            active_protocol: Some("WEBSOCKET".to_string()),
        }
    }

    #[test]
    fn metrics_roundtrip_ipv6_primary_with_ipv4_secondary() {
        let metrics = sample_metrics();
        let json = serde_json::to_string(&metrics).unwrap();
        let back: ConnectionMetrics = serde_json::from_str(&json).unwrap();

        assert_eq!(back.client_address, metrics.client_address);
        assert_eq!(back.server_address, metrics.server_address);
        assert_eq!(back.client_address_v6, metrics.client_address_v6);
        assert_eq!(back.server_address_v6, metrics.server_address_v6);
        assert_eq!(back.active_protocol.as_deref(), Some("WEBSOCKET"));
        // Either family survives as an IpNet, not a V4-only value.
        assert!(back.client_address.unwrap().addr().is_ipv6());
        assert!(back.client_address_v6.unwrap().addr().is_ipv4());
    }

    #[test]
    fn metrics_accept_an_old_payload_without_the_new_fields() {
        let json = format!(
            r#"{{"bytes_sent":1,"bytes_received":2,"packets_sent":3,
                "packets_received":4,"connection_duration":{},"client_address":null,
                "server_address":null}}"#,
            serde_json::to_string(&Duration::from_secs(5)).unwrap()
        );
        let metrics: ConnectionMetrics = serde_json::from_str(&json).unwrap();
        assert!(metrics.client_address_v6.is_none());
        assert!(metrics.server_address_v6.is_none());
        assert!(metrics.active_protocol.is_none());
    }

    #[cfg(unix)]
    mod unix_ipc {
        use super::*;
        use std::os::unix::fs::symlink;

        fn scratch(tag: &str) -> PathBuf {
            let d = env::temp_dir().join(format!("turbo-ipc-test-{}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
            d
        }

        #[tokio::test]
        async fn creates_private_dir_and_0600_socket() {
            let base = scratch("mode");
            let dir = base.join("sub");
            let sock = dir.join("a.sock");
            let _srv = IpcServer::new(&sock).unwrap();
            let dm = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let sm = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(dm, 0o700);
            assert_eq!(sm, 0o600);
            let _ = fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn removes_stale_socket() {
            let base = scratch("stale");
            let sock = base.join("a.sock");
            drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
            assert!(fs::symlink_metadata(&sock).unwrap().file_type().is_socket());
            IpcServer::new(&sock).unwrap();
            let _ = fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn refuses_non_socket_at_path() {
            let base = scratch("file");
            let sock = base.join("a.sock");
            fs::write(&sock, b"x").unwrap();
            assert!(IpcServer::new(&sock).is_err());
            assert!(sock.exists());
            let _ = fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn refuses_symlinked_dir() {
            let base = scratch("link");
            let real = base.join("real");
            fs::create_dir(&real).unwrap();
            fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
            let link = base.join("link");
            symlink(&real, &link).unwrap();
            assert!(IpcServer::new(&link.join("a.sock")).is_err());
            let _ = fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn refuses_group_or_other_writable_dir() {
            let base = scratch("perm");
            let dir = base.join("open");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(IpcServer::new(&dir.join("a.sock")).is_err());
            let _ = fs::remove_dir_all(&base);
        }

        #[tokio::test]
        async fn oversize_line_is_rejected() {
            let (a, mut b) = tokio::io::duplex(1 << 20);
            let mut r = BufReader::new(a);
            b.write_all(&vec![b'x'; MAX_IPC_LINE + 10]).await.unwrap();
            assert!(read_bounded_line(&mut r).await.is_err());

            let (a, mut b) = tokio::io::duplex(1 << 20);
            let mut r = BufReader::new(a);
            b.write_all(b"{\"ok\":1}\n").await.unwrap();
            assert_eq!(read_bounded_line(&mut r).await.unwrap(), "{\"ok\":1}\n");
        }

        #[test]
        fn log_open_creates_0600_and_refuses_symlink_and_fifo() {
            let base = scratch("log");
            let log = base.join("a.log");
            open_log_file_safely(&log).unwrap();
            assert_eq!(
                fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o600
            );

            let link = base.join("link.log");
            symlink(&log, &link).unwrap();
            assert!(open_log_file_safely(&link).is_err());

            let fifo = base.join("fifo.log");
            let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: c_fifo is a valid NUL-terminated path.
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
            assert!(open_log_file_safely(&fifo).is_err());

            let hard = base.join("hard.log");
            fs::hard_link(&log, &hard).unwrap();
            assert!(open_log_file_safely(&hard).is_err());
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn log_owner_acceptance() {
            // Without an explicit log_owner_uid, only euid is accepted.
            assert!(log_owner_acceptable(1000, 1000, None));
            assert!(!log_owner_acceptable(0, 1000, None));
            assert!(!log_owner_acceptable(1001, 0, None));
            // When elevated daemon logs for uid 1001, ONLY uid 1001 is
            // accepted — root-owned dirs (/etc, /root) must be refused!
            assert!(log_owner_acceptable(1001, 0, Some(1001)));
            assert!(!log_owner_acceptable(0, 0, Some(1001)));
            assert!(!log_owner_acceptable(1002, 0, Some(1001)));
        }

        #[test]
        fn log_open_tightens_preexisting_0644_to_0600() {
            let base = scratch("log-tighten");
            let log = base.join("preexisting.log");
            fs::write(&log, b"existing\n").unwrap();
            fs::set_permissions(&log, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o644
            );

            open_log_file_safely(&log).unwrap();
            assert_eq!(
                fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let _ = fs::remove_dir_all(&base);
        }

        #[test]
        fn fallback_log_path_is_in_per_user_dir() {
            let state_ok = env::var("XDG_STATE_HOME")
                .map(|d| Path::new(&d).is_dir())
                .unwrap_or(false);
            let run_ok = env::var("XDG_RUNTIME_DIR")
                .map(|d| Path::new(&d).is_dir())
                .unwrap_or(false);
            if state_ok || run_ok {
                return;
            }
            let p = get_log_file_path("x");
            assert_eq!(
                p,
                env::temp_dir()
                    .join(format!("turbo-{}", effective_uid()))
                    .join("turbo-x.log")
            );
            assert!(p.parent().unwrap().is_dir());
        }

        #[test]
        fn fallback_path_is_per_user_private_dir() {
            // Only meaningful when XDG_RUNTIME_DIR is not usable.
            if env::var("XDG_RUNTIME_DIR")
                .map(|d| Path::new(&d).is_dir())
                .unwrap_or(false)
            {
                let p = get_ipc_socket_path("x");
                assert_eq!(p.file_name().unwrap(), "turbo-x.sock");
                return;
            }
            let p = get_ipc_socket_path("x");
            assert_eq!(
                p,
                env::temp_dir()
                    .join(format!("turbo-{}", effective_uid()))
                    .join("turbo-x.sock")
            );
        }
    }
}
