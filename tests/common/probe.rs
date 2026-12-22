use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::net::{TcpSocket, TcpStream};

// A blocked probe must never share the legitimate QUIC client's 127.0.0.1.
// macOS does not assign 127.0.0.2 by default. Use its existing IPv6 loopback.
pub const HOST: IpAddr = if cfg!(target_os = "macos") {
    IpAddr::V6(Ipv6Addr::LOCALHOST)
} else {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
};
pub const SOURCE: IpAddr = match HOST {
    IpAddr::V6(_) => HOST,
    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
};

pub async fn connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = match SOURCE {
        IpAddr::V6(_) => TcpSocket::new_v6()?,
        IpAddr::V4(_) => TcpSocket::new_v4()?,
    };
    socket.bind((SOURCE, 0).into())?;
    socket.connect(addr).await
}
