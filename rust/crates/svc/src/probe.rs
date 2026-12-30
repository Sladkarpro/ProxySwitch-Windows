//! HTTPS tunnel probe (`Test-TunnelReachable`, task 3.5).

use reqwest::{Client, ClientBuilder};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
pub const HEDGE_DELAY: Duration = Duration::from_millis(1_500);
pub const PROBE_URLS: [&str; 2] = ["https://1.1.1.1/cdn-cgi/trace", "https://api.ipify.org"];
const PROBE_ENDPOINTS: [(&str, &str); 2] =
    [("cloudflare", PROBE_URLS[0]), ("ipify", PROBE_URLS[1])];

static RING_PROVIDER: Once = Once::new();
static PREFERRED_ENDPOINT_INDEX: AtomicUsize = AtomicUsize::new(0);

fn client_builder() -> ClientBuilder {
    RING_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    Client::builder()
        .no_proxy()
        // Like the legacy curl process, verify that a new client can connect.
        // An old HTTP/2 stream can survive after new CONNECTs stop working.
        .http1_only()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

pub fn build_client() -> Result<Client, String> {
    client_builder()
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент пробы: {e}"))
}

/// Parses `ip=<addr>` (Cloudflare trace) or plain IPv4 body (`api.ipify.org`) and verifies
/// `expected_exit_ip` when set.
pub fn parse_exit_ip(body: &str, expected: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    let candidate = body
        .lines()
        .find_map(|line| line.trim().strip_prefix("ip="))
        .unwrap_or_else(|| body.trim())
        .trim();
    let ip: Ipv4Addr = candidate.parse().ok()?;
    if expected.is_some_and(|exp| exp != ip) {
        return None;
    }
    Some(ip)
}

pub async fn probe_tunnel(
    client: &Client,
    expected: Option<Ipv4Addr>,
    failed: impl FnMut(&str, &str, Duration),
) -> Option<(u32, Ipv4Addr)> {
    probe_endpoints_hedged(
        client,
        PROBE_ENDPOINTS,
        &PREFERRED_ENDPOINT_INDEX,
        HEDGE_DELAY,
        expected,
        failed,
    )
    .await
}

async fn probe_endpoints_hedged(
    client: &Client,
    endpoints: [(&str, &str); 2],
    preferred_index: &AtomicUsize,
    hedge_delay: Duration,
    expected: Option<Ipv4Addr>,
    mut failed: impl FnMut(&str, &str, Duration),
) -> Option<(u32, Ipv4Addr)> {
    let first_index = preferred_index.load(Ordering::Relaxed) % endpoints.len();
    let second_index = 1 - first_index;
    let (first_name, first_url) = endpoints[first_index];
    let (second_name, second_url) = endpoints[second_index];

    let mut first_future = Box::pin(probe_endpoint_timed(client, first_url, expected));
    let first_before_hedge = tokio::select! {
        result = &mut first_future => Some(result),
        _ = tokio::time::sleep(hedge_delay) => None,
    };

    if let Some(first_result) = first_before_hedge {
        match first_result {
            Ok((latency_ms, ip)) => return Some((latency_ms, ip)),
            Err((reason, elapsed)) => {
                failed(first_name, &reason, elapsed);
                return match probe_endpoint_timed(client, second_url, expected).await {
                    Ok((latency_ms, ip)) => {
                        preferred_index.store(second_index, Ordering::Relaxed);
                        Some((latency_ms, ip))
                    }
                    Err((second_reason, second_elapsed)) => {
                        failed(second_name, &second_reason, second_elapsed);
                        None
                    }
                };
            }
        }
    }

    let mut second_future = Box::pin(probe_endpoint_timed(client, second_url, expected));
    tokio::select! {
        first_result = &mut first_future => match first_result {
            Ok((latency_ms, ip)) => Some((latency_ms, ip)),
            Err((reason, elapsed)) => {
                failed(first_name, &reason, elapsed);
                match second_future.await {
                    Ok((latency_ms, ip)) => {
                        preferred_index.store(second_index, Ordering::Relaxed);
                        Some((latency_ms, ip))
                    }
                    Err((second_reason, second_elapsed)) => {
                        failed(second_name, &second_reason, second_elapsed);
                        None
                    }
                }
            }
        },
        second_result = &mut second_future => match second_result {
            Ok((latency_ms, ip)) => {
                preferred_index.store(second_index, Ordering::Relaxed);
                Some((latency_ms, ip))
            }
            Err((second_reason, second_elapsed)) => {
                failed(second_name, &second_reason, second_elapsed);
                match first_future.await {
                    Ok((latency_ms, ip)) => Some((latency_ms, ip)),
                    Err((reason, elapsed)) => {
                        failed(first_name, &reason, elapsed);
                        None
                    }
                }
            }
        },
    }
}

async fn probe_endpoint_timed(
    client: &Client,
    url: &str,
    expected: Option<Ipv4Addr>,
) -> Result<(u32, Ipv4Addr), (String, Duration)> {
    let started = Instant::now();
    match probe_endpoint(client, url, expected).await {
        Ok(ip) => {
            let latency_ms = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            Ok((latency_ms, ip))
        }
        Err(reason) => Err((reason, started.elapsed())),
    }
}

async fn probe_endpoint(
    client: &Client,
    url: &str,
    expected: Option<Ipv4Addr>,
) -> Result<Ipv4Addr, String> {
    let response = client.get(url).send().await.map_err(|error| {
        match (error.is_connect(), error.is_timeout()) {
            (true, true) => "connect_timeout",
            (true, false) => "connect_failed",
            (false, true) => "response_timeout",
            (false, false) => "request_failed",
        }
    })?;
    if !response.status().is_success() {
        return Err(format!("http_{}", response.status().as_u16()));
    }
    let body = response.text().await.map_err(|error| {
        if error.is_timeout() {
            "body_timeout"
        } else {
            "body_failed"
        }
    })?;
    let ip = parse_exit_ip(&body, None).ok_or("invalid_exit_ip")?;
    if expected.is_some_and(|expected| expected != ip) {
        return Err("exit_ip_mismatch".into());
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn builds_client_with_ring_and_no_proxy() {
        assert!(build_client().is_ok());
    }

    #[tokio::test]
    async fn each_probe_opens_a_new_tcp_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            while let Ok((socket, peer)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    while socket.read_line(&mut line).await.unwrap_or(0) > 0 {
                        if line == "\r\n" {
                            let body = peer.port().to_string();
                            let reply = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            if socket.get_mut().write_all(reply.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        line.clear();
                    }
                });
            }
        });
        let client = build_client().unwrap();
        let peer_port = || async { client.get(&url).send().await.unwrap().text().await.unwrap() };
        assert_ne!(peer_port().await, peer_port().await);
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_probe_records_the_http_status_or_exit_check() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, body) in [("503 Busy", ""), ("200 OK", "203.0.113.2")] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = BufReader::new(&mut socket);
                let mut line = String::new();
                while request.read_line(&mut line).await.unwrap() > 0 && line != "\r\n" {
                    line.clear();
                }
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let client = build_client().unwrap();
        for reason in ["http_503", "exit_ip_mismatch"] {
            assert_eq!(
                probe_endpoint(&client, &url, Some(Ipv4Addr::LOCALHOST))
                    .await
                    .unwrap_err(),
                reason
            );
        }
        server.await.unwrap();
    }

    #[test]
    fn parses_cloudflare_trace_and_ipify_and_checks_expected_ip() {
        let trace = "fl=12f34\nip=198.51.100.7\nts=1700000000\n";
        assert_eq!(
            parse_exit_ip(trace, None),
            Some(Ipv4Addr::new(198, 51, 100, 7))
        );
        assert_eq!(
            parse_exit_ip(trace, Some(Ipv4Addr::new(198, 51, 100, 7))),
            Some(Ipv4Addr::new(198, 51, 100, 7))
        );
        assert_eq!(
            parse_exit_ip(trace, Some(Ipv4Addr::new(203, 0, 113, 1))),
            None
        );
        assert_eq!(
            parse_exit_ip(" 203.0.113.9 \r\n", None),
            Some(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert_eq!(parse_exit_ip("2001:db8::1", None), None);
        assert_eq!(parse_exit_ip("not-an-ip", None), None);
    }

    #[tokio::test]
    async fn hedged_probe_switches_to_faster_secondary_and_remembers_it() {
        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_url = format!("http://{}/", slow_listener.local_addr().unwrap());
        let fast_url = format!("http://{}/", fast_listener.local_addr().unwrap());

        let slow_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let slow_hits_task = std::sync::Arc::clone(&slow_hits);
        let slow_server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = slow_listener.accept().await {
                slow_hits_task.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let fast_server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = fast_listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut socket);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 && line != "\r\n" {
                        line.clear();
                    }
                    let body = "198.51.100.42";
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });

        let client = build_client().unwrap();
        let preferred = AtomicUsize::new(0);
        let endpoints = [("slow", slow_url.as_str()), ("fast", fast_url.as_str())];

        let first_started = Instant::now();
        let first_result = probe_endpoints_hedged(
            &client,
            endpoints,
            &preferred,
            Duration::from_millis(80),
            None,
            |_, _, _| {},
        )
        .await;
        assert_eq!(
            first_result.map(|(_, ip)| ip),
            Some(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert!(first_started.elapsed() < Duration::from_secs(1));
        assert_eq!(preferred.load(Ordering::Relaxed), 1);

        let hits_after_first = slow_hits.load(Ordering::Relaxed);
        let second_result = probe_endpoints_hedged(
            &client,
            endpoints,
            &preferred,
            Duration::from_millis(80),
            None,
            |_, _, _| {},
        )
        .await;
        assert_eq!(
            second_result.map(|(_, ip)| ip),
            Some(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert_eq!(slow_hits.load(Ordering::Relaxed), hits_after_first);

        slow_server.abort();
        fast_server.abort();
    }
}
