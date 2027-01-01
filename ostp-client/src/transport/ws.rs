use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{
    Message, client::IntoClientRequest, http::header::SEC_WEBSOCKET_PROTOCOL,
    protocol::WebSocketConfig,
};

use super::{CarrierKind, CarrierSocket, TLS_HANDSHAKE_TIMEOUT, Transport, UotOptions, UotSocket, WRITE_STALL};

pub async fn connect_ws(target_ip: IpAddr, port: u16, options: UotOptions) -> Result<Transport> {
    let path = options.ws_path.as_deref().filter(|path| path.starts_with('/'))
        .context("ws carrier requires an absolute path")?;
    let scheme = if options.tls.is_some() { "wss" } else { "ws" };
    let host = &options.http_host;
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{host}]") } else { host.to_owned() };
    let mut request = format!("{scheme}://{host}:{port}{path}").into_client_request()
        .map_err(|_| anyhow::anyhow!("invalid WebSocket carrier endpoint"))?;
    request.headers_mut().insert(SEC_WEBSOCKET_PROTOCOL, ostp_core::http_upgrade::OSTP_WS_PROTOCOL.parse()?);

    let socket = if target_ip.is_ipv6() { TcpSocket::new_v6()? } else { TcpSocket::new_v4()? };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        ensure!(crate::bridge::protect_socket(socket.as_raw_fd()), "could not protect the WebSocket carrier socket");
    }
    let stream = timeout(options.connect_timeout, socket.connect((target_ip, port).into()))
        .await.context("WebSocket TCP connection timed out")??;
    stream.set_nodelay(true)?;
    match options.tls {
        Some(tls) => {
            let stream = super::tls::wrap_tls(stream, &tls, TLS_HANDSHAKE_TIMEOUT).await?;
            upgrade(stream, request, CarrierKind::Wss).await
        }
        None => upgrade(stream, request, CarrierKind::Ws).await,
    }
}

async fn upgrade<S>(
    stream: S,
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    kind: CarrierKind,
) -> Result<Transport>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = WebSocketConfig::default().read_buffer_size(8192).write_buffer_size(0)
        .max_message_size(Some(u16::MAX as usize)).max_frame_size(Some(u16::MAX as usize));
    let (mut ws, response) = timeout(
        TLS_HANDSHAKE_TIMEOUT, tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
    ).await.context("WebSocket upgrade timed out")?
        .map_err(|_| anyhow::anyhow!("WebSocket upgrade failed"))?;
    ensure!(
        response.headers().get(SEC_WEBSOCKET_PROTOCOL).and_then(|v| v.to_str().ok())
            == Some(ostp_core::http_upgrade::OSTP_WS_PROTOCOL),
        "server did not negotiate the OSTP WebSocket subprotocol"
    );

    let (tx, mut outgoing) = mpsc::channel::<Bytes>(64);
    let (incoming, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { break };
                    if !matches!(timeout(WRITE_STALL, ws.send(Message::Binary(packet))).await, Ok(Ok(()))) {
                        return;
                    }
                }
                message = ws.next() => match message {
                    Some(Ok(Message::Binary(packet))) => {
                        if !matches!(timeout(WRITE_STALL, incoming.send(packet)).await, Ok(Ok(()))) {
                            return;
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        if !matches!(timeout(WRITE_STALL, ws.flush()).await, Ok(Ok(()))) {
                            return;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => {
                        let _ = timeout(WRITE_STALL, ws.flush()).await;
                        return;
                    }
                    _ => return,
                },
                _ = incoming.closed() => break,
            }
        }
        let _ = timeout(WRITE_STALL, ws.close(None)).await;
    });
    Ok(Transport(CarrierSocket::WebSocket(UotSocket { tx, rx: std::sync::Arc::new(Mutex::new(rx)) }, kind)))
}
