//! 系统代理与环境变量代理解析模块，统一为 HTTP 与 WebSocket 客户端提供代理支持。

use std::io;
use std::net::IpAddr;

use base64::Engine as _;
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// HTTP CONNECT 响应头的最大允许字节数，防止异常代理返回过大报文。
const MAX_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

/// 代理环境变量读取结果。
#[derive(Debug, Default)]
struct ProxyEnv {
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    all_proxy: Option<String>,
    no_proxy: Option<String>,
}

impl ProxyEnv {
    fn from_process() -> Self {
        Self {
            http_proxy: read_non_empty_env(&["HTTP_PROXY", "http_proxy"]),
            https_proxy: read_non_empty_env(&["HTTPS_PROXY", "https_proxy"]),
            all_proxy: read_non_empty_env(&["ALL_PROXY", "all_proxy"]),
            no_proxy: read_non_empty_env(&["NO_PROXY", "no_proxy"]),
        }
    }
}

/// 为 `reqwest::Proxy::custom` 提供动态 HTTP/HTTPS 代理选择。
///
/// 每次请求动态读取环境变量与系统代理，因此用户在运行期间开关或切换系统代理
/// 时会立即生效，无需重启软件。由于当前 `reqwest` 未启用 `socks` 特性，此处仅返回
/// `http` / `https` 代理地址。
pub(crate) fn resolve_http_proxy(url: &Url) -> Option<Url> {
    let proxy = resolve_proxy_for_url(url)?;
    matches!(proxy.scheme(), "http" | "https").then_some(proxy)
}

/// 解析目标 URL 应当使用的代理地址（同时支持 HTTP 与 SOCKS5）。
pub(crate) fn resolve_proxy_for_url(url: &Url) -> Option<Url> {
    let env = ProxyEnv::from_process();
    let host = url.host_str()?;
    let port = url.port_or_known_default();
    let system_proxy = read_system_proxy(url.scheme(), host);
    resolve_proxy_inner(url.scheme(), host, port, &env, system_proxy)
}

/// 通过系统代理或环境变量代理建立 WebSocket 连接；若无需代理则直接连接。
pub(crate) async fn connect_websocket(
    request: Request<()>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, WsError> {
    // 保持与 http_client_builder 一致，确保 rustls 默认加密提供者已初始化。
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let proxy_url = Url::parse(&request.uri().to_string())
        .ok()
        .and_then(|url| resolve_proxy_for_url(&url));

    match proxy_url {
        Some(proxy) => connect_websocket_via_proxy(request, &proxy).await,
        None => tokio_tungstenite::connect_async(request)
            .await
            .map(|(socket, _)| socket),
    }
}

/// 通过指定的 HTTP 或 SOCKS5 代理隧道建立 WebSocket（支持 `ws://` 与 `wss://`）。
async fn connect_websocket_via_proxy(
    request: Request<()>,
    proxy_url: &Url,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, WsError> {
    let target_url = Url::parse(&request.uri().to_string())
        .map_err(|error| WsError::Io(io::Error::new(io::ErrorKind::InvalidInput, error)))?;
    let target_host = target_url.host_str().ok_or_else(|| {
        WsError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket URL missing host",
        ))
    })?;
    let target_port = target_url
        .port_or_known_default()
        .unwrap_or_else(|| default_port_for_scheme(target_url.scheme()));

    tracing::debug!(
        proxy = %redact_proxy_url(proxy_url),
        target_host = %target_host,
        target_port,
        "Connecting WebSocket via system proxy"
    );

    let stream = match proxy_url.scheme() {
        "http" | "https" => open_http_connect_tunnel(proxy_url, target_host, target_port).await?,
        "socks5" | "socks5h" | "socks" => {
            open_socks5_tunnel(proxy_url, target_host, target_port).await?
        }
        other => {
            return Err(WsError::Io(io::Error::other(format!(
                "Unsupported proxy scheme for WebSocket: {other}"
            ))));
        }
    };

    tokio_tungstenite::client_async_tls(request, stream)
        .await
        .map(|(socket, _)| socket)
}

/// 通过 HTTP `CONNECT` 代理建立到目标主机和端口的原始 TCP 隧道。
async fn open_http_connect_tunnel(
    proxy_url: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, WsError> {
    let (proxy_host, proxy_port) = proxy_endpoint(proxy_url)?;
    let mut stream = TcpStream::connect((proxy_host.as_str(), proxy_port))
        .await
        .map_err(WsError::Io)?;

    let authority = format_authority(target_host, target_port);
    let mut connect_request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );

    if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
        let credentials = format!(
            "{}:{}",
            proxy_url.username(),
            proxy_url.password().unwrap_or("")
        );
        let encoded = crate::base64_standard().encode(credentials.as_bytes());
        connect_request.push_str("Proxy-Authorization: Basic ");
        connect_request.push_str(&encoded);
        connect_request.push_str("\r\n");
    }
    connect_request.push_str("\r\n");

    stream
        .write_all(connect_request.as_bytes())
        .await
        .map_err(WsError::Io)?;

    // 逐字节读取响应头直到 `\r\n\r\n`，避免预读消耗后续 TLS/WebSocket 字节流。
    let mut response = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() >= MAX_CONNECT_RESPONSE_BYTES {
            return Err(WsError::Io(io::Error::other(
                "HTTP proxy CONNECT response header exceeded limit",
            )));
        }
        let read = stream.read(&mut byte).await.map_err(WsError::Io)?;
        if read == 0 {
            return Err(WsError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP proxy closed connection before CONNECT completed",
            )));
        }
        response.push(byte[0]);
    }

    let header_text = String::from_utf8_lossy(&response);
    let status_line = header_text.lines().next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if !status_code.starts_with("200") {
        return Err(WsError::Io(io::Error::other(format!(
            "HTTP proxy CONNECT failed: {status_line}"
        ))));
    }

    Ok(stream)
}

/// 通过 SOCKS5 代理（RFC 1928 / RFC 1929）建立到目标主机的 TCP 隧道，默认由代理侧解析域名。
async fn open_socks5_tunnel(
    proxy_url: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, WsError> {
    let (proxy_host, proxy_port) = proxy_endpoint(proxy_url)?;
    let mut stream = TcpStream::connect((proxy_host.as_str(), proxy_port))
        .await
        .map_err(WsError::Io)?;

    let has_auth = !proxy_url.username().is_empty() || proxy_url.password().is_some();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await.map_err(WsError::Io)?;

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(WsError::Io)?;
    if method_reply[0] != 0x05 {
        return Err(WsError::Io(io::Error::other(
            "Invalid SOCKS5 proxy version response",
        )));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 if has_auth => {
            let user = proxy_url.username().as_bytes();
            let pass = proxy_url.password().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 proxy credentials exceed 255 bytes",
                )));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user);
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass);
            stream.write_all(&auth_req).await.map_err(WsError::Io)?;

            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(WsError::Io)?;
            if auth_reply[1] != 0x00 {
                return Err(WsError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 proxy authentication failed",
                )));
            }
        }
        method => {
            return Err(WsError::Io(io::Error::other(format!(
                "SOCKS5 proxy rejected authentication method: 0x{method:02x}"
            ))));
        }
    }

    let bare_host = strip_ipv6_brackets(target_host);
    let mut connect_req = Vec::with_capacity(6 + bare_host.len() + 2);
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match bare_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            connect_req.push(0x01);
            connect_req.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            connect_req.push(0x04);
            connect_req.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            // 使用域名类型 0x03，交由代理端执行 DNS 解析以绕开本地 DNS 污染或虚拟网卡劫持。
            let domain = bare_host.as_bytes();
            if domain.len() > 255 {
                return Err(WsError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Target hostname exceeds SOCKS5 255-byte limit",
                )));
            }
            connect_req.push(0x03);
            connect_req.push(domain.len() as u8);
            connect_req.extend_from_slice(domain);
        }
    }
    connect_req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&connect_req).await.map_err(WsError::Io)?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(WsError::Io)?;
    if reply_head[0] != 0x05 {
        return Err(WsError::Io(io::Error::other(
            "Invalid SOCKS5 CONNECT response version",
        )));
    }
    if reply_head[1] != 0x00 {
        return Err(WsError::Io(io::Error::other(format!(
            "SOCKS5 proxy CONNECT failed with code 0x{:02x}",
            reply_head[1]
        ))));
    }

    // 读取并丢弃代理返回的绑定地址与端口，确保流指针停在目标数据首字节。
    let remaining = match reply_head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut domain_len = [0u8; 1];
            stream
                .read_exact(&mut domain_len)
                .await
                .map_err(WsError::Io)?;
            usize::from(domain_len[0]) + 2
        }
        atyp => {
            return Err(WsError::Io(io::Error::other(format!(
                "Invalid SOCKS5 reply address type: 0x{atyp:02x}"
            ))));
        }
    };
    let mut discard = vec![0u8; remaining];
    stream.read_exact(&mut discard).await.map_err(WsError::Io)?;

    Ok(stream)
}

/// 解析代理 URL 中的连接主机与端口。
fn proxy_endpoint(proxy_url: &Url) -> Result<(String, u16), WsError> {
    let host = proxy_url.host_str().ok_or_else(|| {
        WsError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Proxy URL missing host",
        ))
    })?;
    let port = proxy_url
        .port_or_known_default()
        .unwrap_or_else(|| default_port_for_scheme(proxy_url.scheme()));
    Ok((strip_ipv6_brackets(host).to_owned(), port))
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    match scheme {
        "https" | "wss" => 443,
        "socks5" | "socks5h" | "socks" => 1080,
        _ => 80,
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn redact_proxy_url(proxy_url: &Url) -> String {
    let host = proxy_url.host_str().unwrap_or("<unknown>");
    let port = proxy_url
        .port_or_known_default()
        .unwrap_or_else(|| default_port_for_scheme(proxy_url.scheme()));
    format!("{}://{}:{}", proxy_url.scheme(), host, port)
}

fn read_non_empty_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// 综合环境变量与系统代理，决定目标请求最终使用的代理地址。
fn resolve_proxy_inner(
    scheme: &str,
    host: &str,
    port: Option<u16>,
    env: &ProxyEnv,
    system_proxy: Option<Url>,
) -> Option<Url> {
    // 本机回环地址始终直连，避免本地核心服务、Anki、VRCX 或本地模型受代理影响。
    if is_loopback_host(host) {
        return None;
    }

    if let Some(no_proxy) = env.no_proxy.as_deref()
        && matches_no_proxy(host, port, no_proxy)
    {
        return None;
    }

    let is_secure = matches!(scheme, "https" | "wss");
    let env_candidate = if is_secure {
        env.https_proxy
            .as_deref()
            .or(env.all_proxy.as_deref())
            .or(env.http_proxy.as_deref())
    } else {
        env.http_proxy.as_deref().or(env.all_proxy.as_deref())
    };

    if let Some(raw) = env_candidate
        && let Some(parsed) = parse_proxy_url(raw, "http")
    {
        return Some(parsed);
    }

    system_proxy
}

fn is_loopback_host(host: &str) -> bool {
    let bare = strip_ipv6_brackets(host).to_ascii_lowercase();
    if bare == "localhost" || bare.ends_with(".localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_proxy_url(raw: &str, default_scheme: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("{default_scheme}://{trimmed}")
    };
    let parsed = Url::parse(&normalized).ok()?;
    parsed.host_str()?;
    Some(parsed)
}

/// 匹配标准 `NO_PROXY` 逗号分隔规则。
fn matches_no_proxy(host: &str, port: Option<u16>, no_proxy: &str) -> bool {
    let target_host = strip_ipv6_brackets(host).to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let rule = entry.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }

        let (rule_host, rule_port) = split_rule_host_port(&rule);
        if let Some(expected_port) = rule_port
            && port != Some(expected_port)
        {
            continue;
        }

        let normalized_rule = strip_ipv6_brackets(rule_host);
        if normalized_rule.contains('*') {
            if wildcard_match(normalized_rule, &target_host) {
                return true;
            }
            continue;
        }

        let suffix = normalized_rule.trim_start_matches('.');
        if target_host == suffix || target_host.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

fn split_rule_host_port(rule: &str) -> (&str, Option<u16>) {
    if let Some(rest) = rule.strip_prefix('[')
        && let Some((ipv6, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok());
        return (ipv6, port);
    }
    if rule.matches(':').count() == 1
        && let Some((host, port_str)) = rule.split_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (rule, None)
}

/// 解析 Windows 注册表 `ProxyServer` 字段（兼容单地址与分协议分号格式）。
#[cfg(any(windows, test))]
fn parse_windows_proxy_server(raw: &str, target_scheme: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.contains('=') {
        return parse_proxy_url(trimmed, "http");
    }

    let mut http_entry: Option<&str> = None;
    let mut https_entry: Option<&str> = None;
    let mut socks_entry: Option<&str> = None;

    for part in trimmed.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "http" => http_entry = Some(value),
            "https" => https_entry = Some(value),
            "socks" | "socks5" => socks_entry = Some(value),
            _ => {}
        }
    }

    let is_secure = matches!(target_scheme, "https" | "wss");
    if is_secure {
        if let Some(entry) = https_entry.or(http_entry) {
            return parse_proxy_url(entry, "http");
        }
    } else if let Some(entry) = http_entry {
        return parse_proxy_url(entry, "http");
    }

    socks_entry.and_then(|entry| parse_proxy_url(entry, "socks5"))
}

/// 匹配 Windows 注册表 `ProxyOverride` 分号分隔规则（支持 `<local>` 与通配符 `*`）。
#[cfg(any(windows, test))]
fn matches_windows_proxy_override(host: &str, override_list: &str) -> bool {
    let target_host = strip_ipv6_brackets(host).to_ascii_lowercase();
    for entry in override_list.split(';') {
        let rule = entry.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "<local>" {
            // Windows 中 `<local>` 表示不含点号的局域网短主机名。
            if !target_host.contains('.') && !target_host.contains(':') {
                return true;
            }
            continue;
        }
        let rule_without_scheme = rule
            .split_once("://")
            .map_or(rule.as_str(), |(_, rest)| rest);
        let (rule_host, _) = split_rule_host_port(rule_without_scheme);
        if wildcard_match(strip_ipv6_brackets(rule_host), &target_host) {
            return true;
        }
    }
    false
}

/// 简单通配符匹配（仅支持 `*` 匹配任意长度字符），用于 `ProxyOverride` 和 `NO_PROXY`。
fn wildcard_match(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut remainder = text;

    if let Some(first) = parts.first()
        && !first.is_empty()
    {
        let Some(rest) = remainder.strip_prefix(first) else {
            return false;
        };
        remainder = rest;
    }

    if let Some(last) = parts.last()
        && !last.is_empty()
    {
        let Some(rest) = remainder.strip_suffix(last) else {
            return false;
        };
        remainder = rest;
    }

    if parts.len() <= 2 {
        return true;
    }

    for middle in &parts[1..parts.len() - 1] {
        if middle.is_empty() {
            continue;
        }
        let Some(pos) = remainder.find(middle) else {
            return false;
        };
        remainder = &remainder[pos + middle.len()..];
    }

    true
}

#[cfg(windows)]
fn read_system_proxy(target_scheme: &str, target_host: &str) -> Option<Url> {
    read_windows_internet_settings_proxy(target_scheme, target_host)
}

#[cfg(not(windows))]
fn read_system_proxy(_target_scheme: &str, _target_host: &str) -> Option<Url> {
    None
}

/// 从 Windows 当前用户注册表 `Internet Settings` 读取系统代理配置。
#[cfg(windows)]
fn read_windows_internet_settings_proxy(target_scheme: &str, target_host: &str) -> Option<Url> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn encode_wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wide_name = encode_wide(name);
        let mut value_type = REG_VALUE_TYPE::default();
        let mut buf = [0u8; 4];
        let mut size = buf.len() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status == ERROR_SUCCESS && value_type == REG_DWORD && size == 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn query_string(hkey: HKEY, name: &str) -> Option<String> {
        let wide_name = encode_wide(name);
        let mut value_type = REG_VALUE_TYPE::default();
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS
            || size == 0
            || (value_type != REG_SZ && value_type != REG_EXPAND_SZ)
        {
            return None;
        }

        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(size as usize);

        let utf16: Vec<u16> = buf
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let text = String::from_utf16_lossy(&utf16);
        let trimmed = text.trim_end_matches('\0').trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    let subkey = encode_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            None,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    if query_dword(hkey, "ProxyEnable") != Some(1) {
        return None;
    }

    if let Some(override_list) = query_string(hkey, "ProxyOverride")
        && matches_windows_proxy_override(target_host, &override_list)
    {
        return None;
    }

    let server = query_string(hkey, "ProxyServer")?;
    parse_windows_proxy_server(&server, target_scheme)
}

#[cfg(test)]
mod tests {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    use super::*;

    #[test]
    fn parses_single_and_per_protocol_windows_proxy_server() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:10808", "wss")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:10808/"
        );
        assert_eq!(
            parse_windows_proxy_server(
                "http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892",
                "wss"
            )
            .unwrap()
            .as_str(),
            "http://127.0.0.1:7891/"
        );
        assert_eq!(
            parse_windows_proxy_server(
                "http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892",
                "http"
            )
            .unwrap()
            .as_str(),
            "http://127.0.0.1:7890/"
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:10808", "wss")
                .unwrap()
                .as_str(),
            "socks5://127.0.0.1:10808"
        );
    }

    #[test]
    fn matches_windows_override_and_no_proxy_rules() {
        let override_list = "<local>;localhost;127.*;10.*;192.168.*;*.internal.test";
        assert!(matches_windows_proxy_override("intranet", override_list));
        assert!(matches_windows_proxy_override("localhost", override_list));
        assert!(matches_windows_proxy_override("127.0.0.1", override_list));
        assert!(matches_windows_proxy_override(
            "api.internal.test",
            override_list
        ));
        assert!(!matches_windows_proxy_override(
            "generativelanguage.googleapis.com",
            override_list
        ));

        assert!(matches_no_proxy(
            "generativelanguage.googleapis.com",
            Some(443),
            "localhost,.googleapis.com"
        ));
        assert!(!matches_no_proxy(
            "generativelanguage.googleapis.com",
            Some(443),
            "localhost,127.0.0.1"
        ));
    }

    #[test]
    fn resolves_env_priority_and_always_bypasses_loopback() {
        let system = Some(Url::parse("http://127.0.0.1:10808").unwrap());
        let empty_env = ProxyEnv::default();

        // 回环地址即便存在系统代理也必须直连。
        assert!(
            resolve_proxy_inner("ws", "127.0.0.1", Some(9000), &empty_env, system.clone())
                .is_none()
        );
        assert!(
            resolve_proxy_inner("http", "localhost", Some(8080), &empty_env, system.clone())
                .is_none()
        );
        assert!(
            resolve_proxy_inner("http", "[::1]", Some(8080), &empty_env, system.clone()).is_none()
        );

        // 无环境变量时回退到系统代理。
        assert_eq!(
            resolve_proxy_inner(
                "wss",
                "generativelanguage.googleapis.com",
                Some(443),
                &empty_env,
                system.clone()
            )
            .unwrap()
            .as_str(),
            "http://127.0.0.1:10808/"
        );

        // 显式环境变量优先于系统代理。
        let custom_env = ProxyEnv {
            https_proxy: Some("http://127.0.0.1:7890".into()),
            ..ProxyEnv::default()
        };
        assert_eq!(
            resolve_proxy_inner(
                "wss",
                "generativelanguage.googleapis.com",
                Some(443),
                &custom_env,
                system
            )
            .unwrap()
            .as_str(),
            "http://127.0.0.1:7890/"
        );
    }

    #[tokio::test]
    async fn connects_websocket_through_http_connect_proxy() {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_task = tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let msg = ws.next().await.unwrap().unwrap();
            ws.send(msg).await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).await.unwrap();
                req.push(byte[0]);
            }
            let first_line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap()
                .to_owned();
            let target = first_line.split_whitespace().nth(1).unwrap().to_owned();
            let mut upstream = TcpStream::connect(&target).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let request = format!("ws://{ws_addr}/live")
            .into_client_request()
            .unwrap();
        let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
        let mut socket = connect_websocket_via_proxy(request, &proxy_url)
            .await
            .unwrap();
        socket
            .send(Message::Text("hello-proxy".into()))
            .await
            .unwrap();
        let echoed = socket.next().await.unwrap().unwrap();
        assert_eq!(echoed, Message::Text("hello-proxy".into()));
        let _ = socket.close(None).await;

        ws_task.await.unwrap();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn connects_websocket_through_socks5_proxy() {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_task = tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let msg = ws.next().await.unwrap().unwrap();
            ws.send(msg).await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            client.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0..3], [0x05, 0x01, 0x00]);
            assert_eq!(head[3], 0x01);
            let mut addr_port = [0u8; 6];
            client.read_exact(&mut addr_port).await.unwrap();
            let ip =
                std::net::Ipv4Addr::new(addr_port[0], addr_port[1], addr_port[2], addr_port[3]);
            let port = u16::from_be_bytes([addr_port[4], addr_port[5]]);
            let mut upstream = TcpStream::connect((ip, port)).await.unwrap();

            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let request = format!("ws://{ws_addr}/live")
            .into_client_request()
            .unwrap();
        let proxy_url = Url::parse(&format!("socks5://{proxy_addr}")).unwrap();
        let mut socket = connect_websocket_via_proxy(request, &proxy_url)
            .await
            .unwrap();
        socket
            .send(Message::Text("hello-socks5".into()))
            .await
            .unwrap();
        let echoed = socket.next().await.unwrap().unwrap();
        assert_eq!(echoed, Message::Text("hello-socks5".into()));
        let _ = socket.close(None).await;

        ws_task.await.unwrap();
        proxy_task.abort();
    }
}
