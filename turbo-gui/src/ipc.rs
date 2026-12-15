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
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};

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

            // Only ever remove a stale *socket*; never a file, dir or symlink.
            match fs::symlink_metadata(socket_path) {
                Ok(meta) if meta.file_type().is_socket() => fs::remove_file(socket_path)?,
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
            let pipe_path = format!(
                r"\\.\pipe\{}",
                socket_path.file_name().unwrap().to_string_lossy()
            );
            info!("IPC server will listen on: {}", pipe_path);
            Ok(Self { pipe_path })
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
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .access_inbound(true)
                .reject_remote_clients(true)
                .create(&self.pipe_path)?;
            server.connect().await?;
            Ok(IpcConnection::new_windows_server(server))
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
            let pipe_path = format!(
                r"\\.\pipe\{}",
                socket_path.file_name().unwrap().to_string_lossy()
            );
            let stream = ClientOptions::new().open(&pipe_path)?;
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
        let pipe_name = path.to_string_lossy();
        let client = ClientOptions::new().open(&*pipe_name)?;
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

/// Opens the daemon log (create+append, mode 0600) without following
/// symlinks or blocking on FIFOs, then verifies it is a regular file with a
/// single link owned by root or the current user.
#[cfg(unix)]
pub fn open_log_file_safely(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    let deny = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing log file {}: {why}", path.display()),
        )
    };
    if !meta.file_type().is_file() {
        return Err(deny("not a regular file"));
    }
    if meta.nlink() != 1 {
        return Err(deny("file has multiple hard links"));
    }
    // Root-owned 0600 when the elevated daemon creates it: read it with sudo.
    // (Handing ownership to the GUI user is deliberately not done: choosing
    // the chown target from a re-resolved path is racy.)
    if meta.uid() != 0 && meta.uid() != effective_uid() {
        return Err(deny("owned by another user"));
    }
    Ok(file)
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
            let st = std::process::Command::new("mkfifo").arg(&fifo).status();
            if st.map(|s| s.success()).unwrap_or(false) {
                assert!(open_log_file_safely(&fifo).is_err());
            }

            let hard = base.join("hard.log");
            fs::hard_link(&log, &hard).unwrap();
            assert!(open_log_file_safely(&hard).is_err());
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
