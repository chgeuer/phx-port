#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("phx_port_handoff_native requires Linux or macOS");

mod endpoint_cleanup;
mod endpoint_probe;

use nix::errno::Errno;
#[cfg(target_os = "macos")]
use nix::fcntl::FdFlag;
#[cfg(target_os = "macos")]
use nix::fcntl::{FcntlArg, OFlag, fcntl};
#[cfg(target_os = "macos")]
use nix::sys::socket::accept as socket_accept;
use nix::sys::socket::{
    AddressFamily, Backlog, ControlMessageOwned, MsgFlags, SockFlag, SockType, SockaddrLike,
    SockaddrStorage, UnixAddr, bind, getpeername, getsockopt, listen as socket_listen, recv,
    recvmsg, socket, sockopt,
};
#[cfg(target_os = "linux")]
use nix::sys::socket::{accept4, send};
use rustler::{Atom, Env, Error, LocalPid, Monitor, NifResult, ResourceArc};
use std::collections::HashSet;
use std::fs;
use std::io::IoSliceMut;
#[cfg(target_os = "macos")]
use std::io::{Read, Write};
#[cfg(target_os = "macos")]
use std::os::fd::AsFd;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(target_os = "macos")]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"PHXP";
const VERSION: u8 = 1;
const HEADER_LENGTH: usize = 40;
const MAX_PACKET_LENGTH: usize = 512;
const MAX_SNI_LENGTH: usize = 253;
const TYPE_HELLO: u8 = 1;
const TYPE_READY: u8 = 2;
const TYPE_HANDOFF: u8 = 3;
const TYPE_ADOPTED: u8 = 4;
const TYPE_REJECTED: u8 = 5;
const REJECT_INVALID_DESCRIPTOR: u16 = 1;
const REJECT_DUPLICATE_ID: u16 = 2;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
type Control = OwnedFd;
#[cfg(target_os = "macos")]
type Control = UnixStream;

mod atoms {
    rustler::atoms! {
        ok,
        closed,
        error,
        eagain,
        econnaborted,
        inet,
        inet6,
    }
}

#[derive(Clone, Copy)]
struct EndpointIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TcpAddressFamily {
    Inet,
    Inet6,
}

struct Broker {
    listener: OwnedFd,
    endpoint: endpoint_cleanup::EndpointCleanup,
    connection_ids: Arc<Mutex<HashSet<[u8; 16]>>>,
}

#[rustler::resource_impl]
impl rustler::Resource for Broker {
    const IMPLEMENTS_DOWN: bool = true;

    fn down(&self, _env: Env<'_>, _pid: LocalPid, _monitor: Monitor) {
        self.close();
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.close();
    }
}

impl Broker {
    fn close(&self) {
        self.endpoint.request();
    }
}

struct Receipt {
    client: Mutex<Option<OwnedFd>>,
    control: Mutex<Option<Control>>,
    connection_id: [u8; 16],
    connection_ids: Arc<Mutex<HashSet<[u8; 16]>>>,
}

#[rustler::resource_impl]
impl rustler::Resource for Receipt {}

impl Drop for Receipt {
    fn drop(&mut self) {
        if let Ok(mut ids) = self.connection_ids.lock() {
            ids.remove(&self.connection_id);
        }
    }
}

#[rustler::nif]
fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[rustler::nif(schedule = "DirtyIo")]
fn listen(env: Env<'_>, path: String) -> NifResult<(Atom, ResourceArc<Broker>)> {
    listen_with_policy(env, path, false)
}

#[rustler::nif(schedule = "DirtyIo")]
fn listen_derived(env: Env<'_>, path: String) -> NifResult<(Atom, ResourceArc<Broker>)> {
    listen_with_policy(env, path, true)
}

fn listen_with_policy(
    env: Env<'_>,
    path: String,
    validate_runtime_root: bool,
) -> NifResult<(Atom, ResourceArc<Broker>)> {
    let path = PathBuf::from(path);
    ensure_endpoint_directory(&path, validate_runtime_root).map_err(failure)?;
    let address = UnixAddr::new(&path)
        .map_err(|error| failure(format!("invalid handoff socket path: {error}")))?;
    let parent = path
        .parent()
        .ok_or_else(|| failure("handoff socket has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| failure("handoff socket has no file name"))?;
    let cleanup_path = fs::canonicalize(parent)
        .map_err(|error| failure(format!("cannot resolve handoff directory: {error}")))?
        .join(name);
    let endpoint = endpoint_cleanup::register(cleanup_path).map_err(failure)?;
    let lifecycle = endpoint.lock_path().map_err(failure)?;
    remove_stale_endpoint(&path).map_err(failure)?;

    let listener = create_listener_socket().map_err(failure)?;
    bind(listener.as_raw_fd(), &address)
        .map_err(|error| failure(format!("cannot bind handoff socket: {error}")))?;
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| failure(format!("cannot inspect handoff socket: {error}")))?;
    endpoint
        .set_identity(EndpointIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
        .map_err(failure)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|error| failure(format!("cannot secure handoff socket: {error}")))?;
    socket_listen(
        &listener,
        Backlog::new(128).map_err(|error| failure(error.to_string()))?,
    )
    .map_err(|error| failure(format!("cannot listen on handoff socket: {error}")))?;

    drop(lifecycle);
    let broker = ResourceArc::new(Broker {
        listener,
        endpoint,
        connection_ids: Arc::new(Mutex::new(HashSet::new())),
    });
    env.monitor(&broker, &env.pid())
        .ok_or_else(|| failure("cannot monitor handoff listener owner"))?;
    Ok((atoms::ok(), broker))
}

#[rustler::nif(schedule = "DirtyIo")]
fn close_listener(broker: ResourceArc<Broker>) -> NifResult<Atom> {
    broker.endpoint.finish().map_err(failure)?;
    Ok(atoms::ok())
}

#[rustler::nif(schedule = "DirtyIo")]
fn cleanup_pending() -> NifResult<(Atom, usize)> {
    let failures = endpoint_cleanup::drain_pending().map_err(failure)?;
    Ok((atoms::ok(), failures))
}

#[rustler::nif(schedule = "DirtyIo")]
fn try_accept(
    broker: ResourceArc<Broker>,
) -> NifResult<(Atom, ResourceArc<Receipt>, i32, Atom, String, u32)> {
    if broker.endpoint.is_closed() {
        return Err(Error::Term(Box::new(atoms::closed())));
    }
    let mut control = match accept_control(&broker.listener) {
        Ok(Some(control)) => control,
        Ok(None) => return Err(Error::Term(Box::new(atoms::eagain()))),
        Err(error) => return Err(try_accept_error(&broker, error)),
    };
    if broker.endpoint.is_closed() {
        return Err(Error::Term(Box::new(atoms::closed())));
    }

    authenticate_peer(&control).map_err(|error| try_accept_error(&broker, error))?;
    if peer_closed(&control) {
        return Err(try_accept_error(&broker, ControlError::PeerAborted));
    }
    if let Err(error) = configure_control(&control) {
        if peer_closed(&control) {
            return Err(try_accept_error(&broker, ControlError::PeerAborted));
        }
        return Err(try_accept_error(&broker, error));
    }

    let packet =
        match read_control_frame(&mut control).map_err(|error| try_accept_error(&broker, error))? {
            Some(packet) => packet,
            None => return Err(try_accept_error(&broker, ControlError::PeerAborted)),
        };
    parse_empty_message(&packet, TYPE_HELLO)?;
    send_message(&mut control, &empty_message(TYPE_READY, [0; 16], 0))
        .map_err(|error| try_accept_error(&broker, error))?;

    let (packet, descriptors) =
        receive_descriptor(&mut control).map_err(|error| try_accept_error(&broker, error))?;
    if descriptors.is_empty() && packet.is_empty() {
        return Err(try_accept_error(&broker, ControlError::PeerAborted));
    }

    let (connection_id, peeked_length, sni) = parse_handoff(&packet)?;
    if descriptors.len() != 1 {
        send_response(
            &mut control,
            connection_id,
            TYPE_REJECTED,
            REJECT_INVALID_DESCRIPTOR,
        )
        .map_err(|error| try_accept_error(&broker, error))?;
        return Err(failure(
            "handoff request must contain exactly one descriptor",
        ));
    }

    let client = descriptors
        .into_iter()
        .next()
        .expect("descriptor count checked above");
    let address_family = connected_tcp_address_family(&client);
    if address_family.is_none() {
        send_response(
            &mut control,
            connection_id,
            TYPE_REJECTED,
            REJECT_INVALID_DESCRIPTOR,
        )
        .map_err(|error| try_accept_error(&broker, error))?;
        return Err(failure(
            "handed-off descriptor is not a connected TCP stream socket",
        ));
    }

    // The descriptor's O_NONBLOCK state is deliberately left alone. SCM_RIGHTS
    // shares the sender's open file description instead of copying it, and
    // O_NONBLOCK lives on that description, so the mode we observe here is the
    // sender's and either side can still change it afterwards. Normalizing it
    // is pointless: `:gen_tcp.fdopen/2` sets O_NONBLOCK itself on adoption, and
    // an in-BEAM sender can clear it again later regardless. See the freeze
    // analysis in docs/adversarial-audit.md before adding an fcntl here.
    {
        let mut ids = broker
            .connection_ids
            .lock()
            .map_err(|_| failure("connection ID lock poisoned"))?;
        if !ids.insert(connection_id) {
            drop(ids);
            send_response(
                &mut control,
                connection_id,
                TYPE_REJECTED,
                REJECT_DUPLICATE_ID,
            )
            .map_err(|error| try_accept_error(&broker, error))?;
            return Err(failure("duplicate handoff connection identifier"));
        }
    }

    let fd = client.as_raw_fd();
    let receipt = ResourceArc::new(Receipt {
        client: Mutex::new(Some(client)),
        control: Mutex::new(Some(control)),
        connection_id,
        connection_ids: Arc::clone(&broker.connection_ids),
    });
    let address_family = match address_family.expect("address family checked above") {
        TcpAddressFamily::Inet => atoms::inet(),
        TcpAddressFamily::Inet6 => atoms::inet6(),
    };
    Ok((atoms::ok(), receipt, fd, address_family, sni, peeked_length))
}

fn connected_tcp_address_family(client: &OwnedFd) -> Option<TcpAddressFamily> {
    if !getsockopt(client, sockopt::SockType)
        .is_ok_and(|socket_type| socket_type == SockType::Stream)
    {
        return None;
    }
    getpeername::<SockaddrStorage>(client.as_raw_fd())
        .ok()
        .and_then(|address| match address.family() {
            Some(AddressFamily::Inet) => Some(TcpAddressFamily::Inet),
            Some(AddressFamily::Inet6) => Some(TcpAddressFamily::Inet6),
            _ => None,
        })
}

#[rustler::nif]
fn take_fd(receipt: ResourceArc<Receipt>) -> NifResult<(Atom, i32)> {
    let mut client = receipt
        .client
        .lock()
        .map_err(|_| failure("handoff client lock poisoned"))?;
    let fd = client
        .take()
        .ok_or_else(|| failure("handoff descriptor was already taken"))?
        .into_raw_fd();
    Ok((atoms::ok(), fd))
}

#[rustler::nif]
fn close_client(receipt: ResourceArc<Receipt>) -> NifResult<Atom> {
    let mut client = receipt
        .client
        .lock()
        .map_err(|_| failure("handoff client lock poisoned"))?;
    client.take();
    Ok(atoms::ok())
}

#[rustler::nif(schedule = "DirtyIo")]
fn adopted(receipt: ResourceArc<Receipt>) -> NifResult<Atom> {
    respond(&receipt, TYPE_ADOPTED, 0)?;
    Ok(atoms::ok())
}

#[rustler::nif(schedule = "DirtyIo")]
fn rejected(receipt: ResourceArc<Receipt>, reason_code: u16) -> NifResult<Atom> {
    if reason_code == 0 {
        return Err(failure("rejection reason must be nonzero"));
    }
    respond(&receipt, TYPE_REJECTED, reason_code)?;
    Ok(atoms::ok())
}

#[rustler::nif]
fn close_fd(fd: i32) -> NifResult<Atom> {
    if fd < 0 {
        return Err(failure("invalid descriptor"));
    }
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(atoms::ok())
}

fn respond(receipt: &Receipt, message_type: u8, reason_code: u16) -> NifResult<()> {
    let mut control = receipt
        .control
        .lock()
        .map_err(|_| failure("handoff control lock poisoned"))?;
    let Some(mut socket) = control.take() else {
        return Ok(());
    };
    let result = send_response(
        &mut socket,
        receipt.connection_id,
        message_type,
        reason_code,
    );
    if let Ok(mut ids) = receipt.connection_ids.lock() {
        ids.remove(&receipt.connection_id);
    }
    result.map_err(Error::from)
}

fn ensure_private_directory(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)?;
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect handoff directory {}: {error}",
                path.display()
            ));
        }
    }

    let metadata = fs::symlink_metadata(path).map_err(|error| {
        format!(
            "cannot inspect handoff directory {}: {error}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(format!(
            "handoff directory {} is not a directory",
            path.display()
        ));
    }
    if metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(format!(
            "handoff directory {} belongs to a different user",
            path.display()
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "handoff directory {} must not grant group or other permissions",
            path.display()
        ));
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(format!(
            "cannot create handoff directory {}: {error}",
            path.display()
        )),
    }
}

fn ensure_endpoint_directory(path: &Path, validate_runtime_root: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "handoff socket has no parent directory".to_string())?;
    if validate_runtime_root {
        let runtime_root = parent
            .parent()
            .ok_or_else(|| "handoff directory has no runtime root".to_string())?;
        ensure_private_directory(runtime_root)?;
    }
    ensure_private_directory(parent)
}

fn remove_stale_endpoint(path: &Path) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "cannot inspect handoff endpoint {}: {error}",
                path.display()
            ));
        }
    };
    if !metadata.file_type().is_socket() {
        return Err(format!(
            "refusing to replace non-socket handoff path {}",
            path.display()
        ));
    }
    if endpoint_is_live(path)? {
        return Err(format!(
            "another handoff receiver is already listening at {}",
            path.display()
        ));
    }
    fs::remove_file(path)
        .map_err(|error| format!("cannot remove stale endpoint {}: {error}", path.display()))
}

fn remove_owned_endpoint(path: &Path, identity: EndpointIdentity) -> std::io::Result<()> {
    #[cfg(test)]
    tests::CALLBACK_FILESYSTEM_CALLS.with(|calls| calls.set(calls.get() + 1));

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_socket()
        && metadata.dev() == identity.device
        && metadata.ino() == identity.inode
        && metadata.uid() == nix::unistd::geteuid().as_raw()
    {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn endpoint_is_live(path: &Path) -> Result<bool, String> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    endpoint_probe::is_live(create_client_socket()?, path, deadline)
        .map_err(|error| format!("cannot probe handoff endpoint {}: {error}", path.display()))
}

#[cfg(target_os = "linux")]
fn create_listener_socket() -> Result<OwnedFd, String> {
    socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(|error| format!("cannot create handoff socket: {error}"))
}

#[cfg(target_os = "macos")]
fn create_listener_socket() -> Result<OwnedFd, String> {
    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|error| format!("cannot create handoff socket: {error}"))?;
    set_cloexec(&socket)?;
    set_nonblocking(&socket, true)?;
    set_no_sigpipe(&socket)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn create_client_socket() -> Result<OwnedFd, String> {
    socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|error| format!("cannot create handoff socket: {error}"))
}

#[cfg(target_os = "macos")]
fn create_client_socket() -> Result<OwnedFd, String> {
    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|error| format!("cannot create handoff socket: {error}"))?;
    set_cloexec(&socket)?;
    set_no_sigpipe(&socket)?;
    Ok(socket)
}

#[derive(Debug, Eq, PartialEq)]
enum ControlError {
    PeerAborted,
    Failure(String),
}

impl ControlError {
    fn from_errno(context: &str, error: Errno) -> Self {
        if is_peer_disconnect_errno(error) {
            Self::PeerAborted
        } else {
            Self::Failure(format!("{context}: {error}"))
        }
    }

    fn from_control_io_errno(context: &str, error: Errno) -> Self {
        if is_peer_disconnect_errno(error) || is_control_timeout_errno(error) {
            Self::PeerAborted
        } else {
            Self::Failure(format!("{context}: {error}"))
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn from_io(context: &str, error: std::io::Error) -> Self {
        if is_peer_disconnect_io(&error) {
            Self::PeerAborted
        } else {
            Self::Failure(format!("{context}: {error}"))
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn from_control_io(context: &str, error: std::io::Error) -> Self {
        if is_peer_disconnect_io(&error) || is_control_timeout_io(&error) {
            Self::PeerAborted
        } else {
            Self::Failure(format!("{context}: {error}"))
        }
    }

    fn failure(message: impl Into<String>) -> Self {
        Self::Failure(message.into())
    }
}

impl From<ControlError> for Error {
    fn from(error: ControlError) -> Self {
        match error {
            ControlError::PeerAborted => Error::Term(Box::new(atoms::econnaborted())),
            ControlError::Failure(message) => failure(message),
        }
    }
}

fn try_accept_error(broker: &Broker, error: ControlError) -> Error {
    if broker.endpoint.is_closed() {
        Error::Term(Box::new(atoms::closed()))
    } else {
        error.into()
    }
}

fn is_peer_disconnect_errno(error: Errno) -> bool {
    matches!(
        error,
        Errno::EPIPE | Errno::ECONNRESET | Errno::ENOTCONN | Errno::ECONNABORTED
    )
}

fn is_control_timeout_errno(error: Errno) -> bool {
    error == Errno::EAGAIN || error == Errno::EWOULDBLOCK || error == Errno::ETIMEDOUT
}

#[cfg(any(target_os = "macos", test))]
fn is_peer_disconnect_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
    ) || error
        .raw_os_error()
        .map(Errno::from_raw)
        .is_some_and(is_peer_disconnect_errno)
}

#[cfg(any(target_os = "macos", test))]
fn is_control_timeout_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) || error
        .raw_os_error()
        .map(Errno::from_raw)
        .is_some_and(is_control_timeout_errno)
}

#[cfg(target_os = "linux")]
fn accept_control(listener: &OwnedFd) -> Result<Option<Control>, ControlError> {
    match accept4(listener.as_raw_fd(), SockFlag::SOCK_CLOEXEC) {
        Ok(fd) => Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) })),
        Err(error) if error == Errno::EAGAIN || error == Errno::EWOULDBLOCK => Ok(None),
        Err(Errno::EINTR) => Ok(None),
        Err(error) => Err(ControlError::from_errno(
            "cannot accept handoff connection",
            error,
        )),
    }
}

#[cfg(target_os = "macos")]
fn accept_control(listener: &OwnedFd) -> Result<Option<Control>, ControlError> {
    match socket_accept(listener.as_raw_fd()) {
        Ok(fd) => {
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            set_cloexec(&fd).map_err(ControlError::failure)?;
            set_nonblocking(&fd, false).map_err(ControlError::failure)?;
            Ok(Some(UnixStream::from(fd)))
        }
        Err(error) if error == Errno::EAGAIN || error == Errno::EWOULDBLOCK => Ok(None),
        Err(Errno::EINTR) => Ok(None),
        Err(error) => Err(ControlError::from_errno(
            "cannot accept handoff connection",
            error,
        )),
    }
}

#[cfg(target_os = "linux")]
fn authenticate_peer(control: &Control) -> Result<(), ControlError> {
    let credentials = getsockopt(control, sockopt::PeerCredentials)
        .map_err(|error| ControlError::from_errno("cannot inspect handoff peer", error))?;
    if credentials.uid() != nix::unistd::geteuid().as_raw() {
        return Err(ControlError::failure(
            "handoff peer belongs to a different user",
        ));
    }
    Ok(())
}

fn peer_closed(control: &Control) -> bool {
    let mut byte = [0_u8; 1];
    match recv(
        control.as_raw_fd(),
        &mut byte,
        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
    ) {
        Ok(0) => true,
        Ok(_) | Err(Errno::EAGAIN) | Err(Errno::EINTR) => false,
        Err(error) => is_peer_disconnect_errno(error),
    }
}

#[cfg(target_os = "macos")]
fn authenticate_peer(control: &Control) -> Result<(), ControlError> {
    let (peer_euid, _) = nix::unistd::getpeereid(control)
        .map_err(|error| ControlError::from_errno("cannot inspect handoff peer", error))?;
    if peer_euid != nix::unistd::geteuid() {
        return Err(ControlError::failure(
            "handoff peer belongs to a different user",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_control(control: &Control) -> Result<(), ControlError> {
    let timeout = nix::sys::time::TimeVal::new(
        CONTROL_TIMEOUT.as_secs() as i64,
        i64::from(CONTROL_TIMEOUT.subsec_micros()),
    );
    nix::sys::socket::setsockopt(control, sockopt::ReceiveTimeout, &timeout).map_err(|error| {
        ControlError::from_errno("cannot configure handoff receive timeout", error)
    })?;
    nix::sys::socket::setsockopt(control, sockopt::SendTimeout, &timeout).map_err(|error| {
        ControlError::from_errno("cannot configure handoff send timeout", error)
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn configure_control(control: &Control) -> Result<(), ControlError> {
    control
        .set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|error| {
            ControlError::from_io("cannot configure handoff receive timeout", error)
        })?;
    control
        .set_write_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|error| ControlError::from_io("cannot configure handoff send timeout", error))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_control_frame(control: &mut Control) -> Result<Option<Vec<u8>>, ControlError> {
    let mut packet = vec![0_u8; MAX_PACKET_LENGTH + 1];
    let length = recv(control.as_raw_fd(), &mut packet, MsgFlags::empty()).map_err(|error| {
        ControlError::from_control_io_errno("cannot receive handoff frame", error)
    })?;
    if length == 0 {
        return Ok(None);
    }
    packet.truncate(length);
    Ok(Some(packet))
}

#[cfg(target_os = "macos")]
fn read_control_frame(control: &mut Control) -> Result<Option<Vec<u8>>, ControlError> {
    let mut initial = vec![0_u8; MAX_PACKET_LENGTH + 1];
    let received = control
        .read(&mut initial)
        .map_err(|error| ControlError::from_control_io("cannot read handoff frame", error))?;
    if received == 0 {
        return Ok(None);
    }
    initial.truncate(received);
    complete_frame(control, initial).map(Some)
}

fn receive_descriptor(control: &mut Control) -> Result<(Vec<u8>, Vec<OwnedFd>), ControlError> {
    let mut packet = [0_u8; MAX_PACKET_LENGTH + 1];
    let (packet_length, flags, descriptors) = {
        let mut ancillary = nix::cmsg_space!([i32; 2]);
        let mut iov = [IoSliceMut::new(&mut packet)];
        let message = recvmsg::<UnixAddr>(
            control.as_raw_fd(),
            &mut iov,
            Some(&mut ancillary),
            receive_descriptor_flags(),
        )
        .map_err(|error| {
            ControlError::from_control_io_errno("cannot receive handed-off descriptor", error)
        })?;
        let descriptors = message
            .cmsgs()
            .map_err(|error| {
                ControlError::failure(format!("invalid descriptor control message: {error}"))
            })?
            .flat_map(|control| match control {
                ControlMessageOwned::ScmRights(descriptors) => descriptors,
                _ => Vec::new(),
            })
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
            .collect::<Vec<_>>();
        (message.bytes, message.flags, descriptors)
    };

    #[cfg(target_os = "macos")]
    for descriptor in &descriptors {
        set_cloexec(descriptor).map_err(ControlError::failure)?;
    }
    if flags.intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC) {
        return Err(ControlError::failure(
            "truncated handoff frame or ancillary data",
        ));
    }

    #[cfg(target_os = "linux")]
    let packet = packet[..packet_length].to_vec();
    #[cfg(target_os = "macos")]
    let packet = complete_frame(control, packet[..packet_length].to_vec())?;
    Ok((packet, descriptors))
}

#[cfg(target_os = "linux")]
fn receive_descriptor_flags() -> MsgFlags {
    MsgFlags::MSG_CMSG_CLOEXEC
}

#[cfg(target_os = "macos")]
fn receive_descriptor_flags() -> MsgFlags {
    MsgFlags::empty()
}

#[cfg(target_os = "linux")]
fn send_message(control: &mut Control, packet: &[u8]) -> Result<(), ControlError> {
    let sent = send(control.as_raw_fd(), packet, MsgFlags::MSG_NOSIGNAL).map_err(|error| {
        ControlError::from_control_io_errno("cannot send handoff response", error)
    })?;
    if sent != packet.len() {
        return Err(ControlError::failure(
            "handoff response was only partially sent",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn send_message(control: &mut Control, packet: &[u8]) -> Result<(), ControlError> {
    control
        .write_all(packet)
        .map_err(|error| ControlError::from_control_io("cannot send handoff response", error))
}

fn send_response(
    control: &mut Control,
    connection_id: [u8; 16],
    message_type: u8,
    reason_code: u16,
) -> Result<(), ControlError> {
    send_message(
        control,
        &empty_message(message_type, connection_id, reason_code),
    )
}

fn parse_empty_message(packet: &[u8], expected_type: u8) -> NifResult<()> {
    validate_header(packet, expected_type)?;
    if packet.len() != HEADER_LENGTH || packet[6..40].iter().any(|byte| *byte != 0) {
        return Err(failure("invalid handoff capability message"));
    }
    Ok(())
}

fn parse_handoff(packet: &[u8]) -> NifResult<([u8; 16], u32, String)> {
    validate_header(packet, TYPE_HANDOFF)?;
    let payload_length = usize::from(u16::from_be_bytes([packet[36], packet[37]]));
    if payload_length == 0
        || payload_length > MAX_SNI_LENGTH
        || packet.len() != HEADER_LENGTH + payload_length
        || packet[38..40] != [0, 0]
    {
        return Err(failure("invalid handoff request fields"));
    }
    let connection_id = packet[8..24]
        .try_into()
        .map_err(|_| failure("invalid connection identifier"))?;
    let peeked_length = u32::from_be_bytes(
        packet[24..28]
            .try_into()
            .map_err(|_| failure("invalid peeked length"))?,
    );
    let sni = std::str::from_utf8(&packet[HEADER_LENGTH..])
        .map_err(|_| failure("handoff SNI is not UTF-8"))?
        .to_string();
    Ok((connection_id, peeked_length, sni))
}

fn validate_header(packet: &[u8], expected_type: u8) -> NifResult<()> {
    let frame_length = frame_length_from_header(packet).map_err(failure)?;
    if frame_length != packet.len() {
        return Err(failure("handoff payload length does not match frame"));
    }
    if packet[5] != expected_type {
        return Err(failure("handoff packet has unexpected message type"));
    }
    Ok(())
}

fn frame_length_from_header(header: &[u8]) -> Result<usize, String> {
    if header.len() < HEADER_LENGTH {
        return Err("handoff packet is shorter than its fixed header".to_string());
    }
    if &header[0..4] != MAGIC || header[4] != VERSION {
        return Err("handoff packet header is invalid".to_string());
    }
    if !matches!(
        header[5],
        TYPE_HELLO | TYPE_READY | TYPE_HANDOFF | TYPE_ADOPTED | TYPE_REJECTED
    ) {
        return Err("handoff packet has unknown message type".to_string());
    }
    if header[6..8] != [0, 0] {
        return Err("handoff packet uses unsupported flags".to_string());
    }
    let payload_length = usize::from(u16::from_be_bytes([header[36], header[37]]));
    let frame_length = HEADER_LENGTH
        .checked_add(payload_length)
        .ok_or_else(|| "handoff frame length overflow".to_string())?;
    if frame_length > MAX_PACKET_LENGTH {
        return Err("handoff packet exceeds protocol limit".to_string());
    }
    Ok(frame_length)
}

#[cfg(target_os = "macos")]
fn complete_frame(control: &mut Control, mut frame: Vec<u8>) -> Result<Vec<u8>, ControlError> {
    if frame.len() > MAX_PACKET_LENGTH {
        return Err(ControlError::failure(
            "handoff stream contains bytes beyond the maximum frame",
        ));
    }
    if frame.len() < HEADER_LENGTH {
        read_exact_part(control, &mut frame, HEADER_LENGTH)?;
    }
    let frame_length =
        frame_length_from_header(&frame[..HEADER_LENGTH]).map_err(ControlError::failure)?;
    if frame.len() > frame_length {
        return Err(ControlError::failure(
            "handoff stream contains bytes beyond the declared frame",
        ));
    }
    if frame.len() < frame_length {
        read_exact_part(control, &mut frame, frame_length)?;
    }
    Ok(frame)
}

#[cfg(target_os = "macos")]
fn read_exact_part(
    control: &mut Control,
    frame: &mut Vec<u8>,
    target_length: usize,
) -> Result<(), ControlError> {
    let start = frame.len();
    frame.resize(target_length, 0);
    control
        .read_exact(&mut frame[start..])
        .map_err(|error| ControlError::from_control_io("cannot read handoff frame", error))
}

fn empty_message(message_type: u8, connection_id: [u8; 16], reason_code: u16) -> [u8; 40] {
    let mut packet = [0_u8; HEADER_LENGTH];
    packet[0..4].copy_from_slice(MAGIC);
    packet[4] = VERSION;
    packet[5] = message_type;
    packet[8..24].copy_from_slice(&connection_id);
    packet[38..40].copy_from_slice(&reason_code.to_be_bytes());
    packet
}

#[cfg(target_os = "macos")]
fn set_cloexec(fd: &impl AsFd) -> Result<(), String> {
    fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
        .map_err(|error| format!("cannot set close-on-exec: {error}"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn set_nonblocking(fd: &impl AsFd, enabled: bool) -> Result<(), String> {
    let current = fcntl(fd, FcntlArg::F_GETFL)
        .map(OFlag::from_bits_truncate)
        .map_err(|error| format!("cannot inspect descriptor flags: {error}"))?;
    let updated = if enabled {
        current | OFlag::O_NONBLOCK
    } else {
        current & !OFlag::O_NONBLOCK
    };
    fcntl(fd, FcntlArg::F_SETFL(updated))
        .map_err(|error| format!("cannot configure descriptor flags: {error}"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn set_no_sigpipe(fd: &impl AsFd) -> Result<(), String> {
    let enabled: nix::libc::c_int = 1;
    let result = unsafe {
        nix::libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            nix::libc::SOL_SOCKET,
            nix::libc::SO_NOSIGPIPE,
            (&raw const enabled).cast(),
            std::mem::size_of_val(&enabled) as nix::libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(format!(
            "cannot disable SIGPIPE on handoff socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn failure(message: impl Into<String>) -> Error {
    Error::Term(Box::new(message.into()))
}

rustler::init!("Elixir.PhxPortHandoff.Native");

#[cfg(test)]
mod tests {
    use super::{
        Broker, Control, ControlError, EndpointIdentity, HEADER_LENGTH, MAX_PACKET_LENGTH, Receipt,
        TYPE_ADOPTED, TYPE_HELLO, TYPE_READY, TcpAddressFamily, connected_tcp_address_family,
        create_listener_socket, create_private_directory, empty_message, endpoint_cleanup,
        ensure_endpoint_directory, ensure_private_directory, frame_length_from_header, peer_closed,
        read_control_frame, receive_descriptor, remove_stale_endpoint, send_message, send_response,
    };
    use nix::errno::Errno;
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, bind, socketpair};
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::fs;
    use std::io;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    #[cfg(target_os = "macos")]
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    thread_local! {
        pub(super) static CALLBACK_FILESYSTEM_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    fn broker_at(path: &Path) -> Broker {
        let endpoint = endpoint_cleanup::register(path.to_path_buf()).unwrap();
        let lifecycle = endpoint.lock_path().unwrap();
        let listener = create_listener_socket().unwrap();
        bind(listener.as_raw_fd(), &UnixAddr::new(path).unwrap()).unwrap();
        let metadata = fs::symlink_metadata(path).unwrap();
        endpoint
            .set_identity(EndpointIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            })
            .unwrap();
        drop(lifecycle);
        Broker {
            listener,
            endpoint,
            connection_ids: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn wait_until_removed(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while path.try_exists().unwrap() {
            assert!(Instant::now() < deadline, "endpoint cleanup did not finish");
            assert_eq!(endpoint_cleanup::drain_pending().unwrap(), 0);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn owner_down_callback_does_not_run_filesystem_cleanup_inline() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff.sock");
        let broker = broker_at(&path);
        let before = CALLBACK_FILESYSTEM_CALLS.get();

        // This is the exact operation invoked by the Rustler down callback.
        broker.close();

        assert_eq!(CALLBACK_FILESYSTEM_CALLS.get(), before);
        wait_until_removed(&path);
    }

    #[test]
    fn resource_drop_callback_does_not_run_filesystem_cleanup_inline() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff.sock");
        let broker = broker_at(&path);
        let before = CALLBACK_FILESYSTEM_CALLS.get();

        drop(broker);

        assert_eq!(CALLBACK_FILESYSTEM_CALLS.get(), before);
        wait_until_removed(&path);
    }

    #[test]
    fn deferred_cleanup_preserves_a_replacement_socket() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff.sock");
        let broker = broker_at(&path);
        let replacement_path = directory.path().join("replacement.sock");
        let replacement = create_listener_socket().unwrap();
        bind(
            replacement.as_raw_fd(),
            &UnixAddr::new(&replacement_path).unwrap(),
        )
        .unwrap();
        let identity = fs::symlink_metadata(&replacement_path).unwrap();
        fs::rename(replacement_path, &path).unwrap();

        broker.close();
        assert_eq!(endpoint_cleanup::drain_pending().unwrap(), 0);
        broker.endpoint.finish().unwrap();

        let preserved = fs::symlink_metadata(&path).unwrap();
        assert_eq!(preserved.dev(), identity.dev());
        assert_eq!(preserved.ino(), identity.ino());
    }

    #[test]
    fn same_path_startup_finishes_pending_cleanup_before_binding() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff.sock");
        let retired = broker_at(&path);
        retired.close();

        let replacement = broker_at(&path);
        let identity = fs::symlink_metadata(&path).unwrap();
        assert_eq!(endpoint_cleanup::drain_pending().unwrap(), 0);
        retired.endpoint.finish().unwrap();

        assert!(!replacement.endpoint.is_closed());
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), identity.ino());
        replacement.endpoint.finish().unwrap();
        assert!(!path.try_exists().unwrap());
    }

    #[test]
    fn rejects_oversized_stream_header_before_payload() {
        let mut header = empty_message(TYPE_HELLO, [0; 16], 0);
        header[36..38].copy_from_slice(
            &u16::try_from(MAX_PACKET_LENGTH - HEADER_LENGTH + 1)
                .unwrap()
                .to_be_bytes(),
        );
        assert!(frame_length_from_header(&header).is_err());
    }

    #[test]
    fn private_directory_validation_refuses_open_permissions() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_directory(&path).is_err());
    }

    #[test]
    fn private_directory_creation_tolerates_a_concurrent_creator() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("handoff");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();

        create_private_directory(&path).unwrap();
        ensure_private_directory(&path).unwrap();
    }

    #[test]
    fn endpoint_directory_rejects_symlinked_runtime_root() {
        let directory = tempdir().unwrap();
        let actual = directory.path().join("actual");
        fs::create_dir(&actual).unwrap();
        fs::set_permissions(&actual, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = directory.path().join("runtime");
        symlink(&actual, &runtime).unwrap();
        let endpoint = runtime.join("handoff").join("receiver.sock");

        assert!(ensure_endpoint_directory(&endpoint, true).is_err());
        assert!(!actual.join("handoff").exists());
    }

    #[test]
    fn explicit_endpoint_validates_only_its_private_parent() {
        let directory = tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let handoff = directory.path().join("handoff");
        fs::create_dir(&handoff).unwrap();
        fs::set_permissions(&handoff, fs::Permissions::from_mode(0o700)).unwrap();
        let endpoint = handoff.join("receiver.sock");

        ensure_endpoint_directory(&endpoint, false).unwrap();
    }

    #[test]
    fn active_receipt_does_not_retain_retired_listener() {
        let directory = tempdir().unwrap();
        let endpoint = directory.path().join("handoff.sock");
        let endpoint_after_drop = endpoint.clone();
        let connection_ids = Arc::new(Mutex::new(HashSet::from([[0x5A; 16]])));
        let mut broker = broker_at(&endpoint);
        broker.connection_ids = Arc::clone(&connection_ids);
        let receipt = Receipt {
            client: Mutex::new(None),
            control: Mutex::new(None),
            connection_id: [0x5A; 16],
            connection_ids,
        };

        drop(broker);

        wait_until_removed(&endpoint_after_drop);
        assert_eq!(Arc::strong_count(&receipt.connection_ids), 1);
        drop(receipt);
    }

    #[test]
    fn classifies_connected_ipv4_descriptor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let accepted = OwnedFd::from(accepted);

        assert_eq!(
            connected_tcp_address_family(&accepted),
            Some(TcpAddressFamily::Inet)
        );
        drop(peer);
    }

    #[test]
    fn classifies_connected_ipv6_descriptor_when_available() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let accepted = OwnedFd::from(accepted);

        assert_eq!(
            connected_tcp_address_family(&accepted),
            Some(TcpAddressFamily::Inet6)
        );
        drop(peer);
    }

    #[test]
    fn removes_only_stale_socket_endpoints() {
        let directory = tempdir().unwrap();
        let regular = directory.path().join("regular");
        fs::write(&regular, b"not a socket").unwrap();
        assert!(remove_stale_endpoint(&regular).is_err());

        let stale = directory.path().join("stale.sock");
        let socket = create_listener_socket().unwrap();
        bind(socket.as_raw_fd(), &UnixAddr::new(&stale).unwrap()).unwrap();
        drop(socket);
        remove_stale_endpoint(&stale).unwrap();
        assert!(!stale.exists());
    }

    fn control_pair() -> (Control, Control) {
        #[cfg(target_os = "linux")]
        let sock_type = SockType::SeqPacket;
        #[cfg(target_os = "macos")]
        let sock_type = SockType::Stream;

        let (left, right) =
            socketpair(AddressFamily::Unix, sock_type, None, SockFlag::empty()).unwrap();
        #[cfg(target_os = "linux")]
        {
            (left, right)
        }
        #[cfg(target_os = "macos")]
        {
            let left = UnixStream::from(left);
            let right = UnixStream::from(right);
            super::set_no_sigpipe(&left).unwrap();
            super::set_no_sigpipe(&right).unwrap();
            (left, right)
        }
    }

    #[test]
    fn peer_disconnect_errnos_and_io_kinds_map_to_peer_aborted() {
        for errno in [
            Errno::EPIPE,
            Errno::ECONNRESET,
            Errno::ENOTCONN,
            Errno::ECONNABORTED,
        ] {
            assert_eq!(
                ControlError::from_errno("context", errno),
                ControlError::PeerAborted
            );
        }

        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert_eq!(
                ControlError::from_io("context", io::Error::new(kind, "peer gone")),
                ControlError::PeerAborted
            );
        }

        assert_eq!(
            ControlError::from_errno("cannot receive handoff frame", Errno::EAGAIN),
            ControlError::Failure(format!("cannot receive handoff frame: {}", Errno::EAGAIN))
        );
        assert_eq!(
            ControlError::from_io(
                "cannot read handoff frame",
                io::Error::new(io::ErrorKind::TimedOut, "timed out")
            ),
            ControlError::Failure("cannot read handoff frame: timed out".to_string())
        );

        for errno in [
            Errno::EPIPE,
            Errno::ECONNRESET,
            Errno::ENOTCONN,
            Errno::ECONNABORTED,
            Errno::EAGAIN,
            Errno::EWOULDBLOCK,
            Errno::ETIMEDOUT,
        ] {
            assert_eq!(
                ControlError::from_control_io_errno("context", errno),
                ControlError::PeerAborted
            );
        }

        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
        ] {
            assert_eq!(
                ControlError::from_control_io("context", io::Error::new(kind, "timed out")),
                ControlError::PeerAborted
            );
        }

        for errno in [
            Errno::EMFILE,
            Errno::ENFILE,
            Errno::EACCES,
            Errno::EPERM,
            Errno::EINVAL,
        ] {
            assert_eq!(
                ControlError::from_errno("cannot accept handoff connection", errno),
                ControlError::Failure(format!("cannot accept handoff connection: {errno}"))
            );
            assert_eq!(
                ControlError::from_control_io_errno("cannot receive handoff frame", errno),
                ControlError::Failure(format!("cannot receive handoff frame: {errno}"))
            );
        }
    }

    #[test]
    fn control_io_timeout_returns_peer_aborted_without_disconnect() {
        let (mut receiver, _peer) = control_pair();
        #[cfg(target_os = "linux")]
        {
            let timeout = nix::sys::time::TimeVal::new(0, 50_000);
            nix::sys::socket::setsockopt(&receiver, super::sockopt::ReceiveTimeout, &timeout)
                .unwrap();
        }
        #[cfg(target_os = "macos")]
        {
            receiver
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
        }

        assert_eq!(
            read_control_frame(&mut receiver),
            Err(ControlError::PeerAborted)
        );
        assert!(matches!(
            receive_descriptor(&mut receiver),
            Err(ControlError::PeerAborted)
        ));
    }

    #[test]
    fn send_message_on_closed_peer_returns_peer_aborted_without_sigpipe() {
        let (mut receiver, peer) = control_pair();
        drop(peer);

        let result = send_message(&mut receiver, &empty_message(TYPE_READY, [0; 16], 0));
        assert_eq!(result, Err(ControlError::PeerAborted));
        assert!(peer_closed(&receiver));
    }

    #[test]
    fn read_and_descriptor_receive_handle_closed_peer_cleanly() {
        let (mut receiver, peer) = control_pair();
        drop(peer);

        assert_eq!(read_control_frame(&mut receiver), Ok(None));

        let (mut receiver, peer) = control_pair();
        drop(peer);
        match receive_descriptor(&mut receiver) {
            Ok((packet, descriptors)) => {
                assert!(packet.is_empty());
                assert!(descriptors.is_empty());
            }
            Err(ControlError::PeerAborted) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn send_response_failure_still_releases_connection_id_when_cleaned_up() {
        let (receiver, peer) = control_pair();
        let connection_id = [0x42; 16];
        let connection_ids = Arc::new(Mutex::new(HashSet::from([connection_id])));
        let receipt = Receipt {
            client: Mutex::new(None),
            control: Mutex::new(Some(receiver)),
            connection_id,
            connection_ids: Arc::clone(&connection_ids),
        };
        drop(peer);

        // Mirror respond/3 control & connection_id cleanup without calling
        // rustler::atoms (which require a live BEAM NIF runtime).
        let mut control = receipt.control.lock().unwrap();
        let mut socket = control.take().unwrap();
        let result = send_response(&mut socket, receipt.connection_id, TYPE_ADOPTED, 0);
        receipt
            .connection_ids
            .lock()
            .unwrap()
            .remove(&receipt.connection_id);

        assert_eq!(result, Err(ControlError::PeerAborted));
        assert!(!connection_ids.lock().unwrap().contains(&connection_id));
    }
}
