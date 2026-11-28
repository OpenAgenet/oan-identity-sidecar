// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

//! Minimal protected HTTP ingress. It deliberately implements only the proxy
//! boundary; protocol parsing and cryptographic verification stay in Runtime.

use crate::{
    config::Config,
    headers::strip_untrusted_identity_headers,
    runtime_connector::{local_runtime_transport, AuthenticatedRuntimeConnector},
};
use base64::Engine;
use futures_util::StreamExt;
use serde_json::Value;
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

const READ_TIMEOUT: Duration = Duration::from_secs(15);
const BACKEND_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_REQUEST_HEADERS: usize = 320 * 1024;
const MAX_REQUEST_BODY: usize = 256 * 1024;
const MAX_RESPONSE: usize = 1024 * 1024;

pub async fn serve(config: Config) -> Result<(), String> {
    config.validate_serving().map_err(|e| e.to_string())?;
    let bind = config.ingress_bind.clone().ok_or("ingress_bind_required")?;
    let bearer = config
        .runtime_bearer
        .clone()
        .ok_or("runtime_bearer_required")?;
    let caller = config.caller_id.clone().ok_or("caller_id_required")?;
    let backend_token = config
        .backend_auth_token
        .clone()
        .ok_or("backend_auth_token_required")?;
    let listener = TcpListener::bind(&bind)
        .await
        .map_err(|_| "ingress_bind_failed")?;
    let shared = Arc::new(config);
    loop {
        let (socket, _) = listener
            .accept()
            .await
            .map_err(|_| "ingress_accept_failed")?;
        let cfg = shared.clone();
        let bearer = bearer.clone();
        let caller = caller.clone();
        let backend_token = backend_token.clone();
        tokio::spawn(async move {
            let mut socket = socket;
            let mut response_started = false;
            if let Err(code) = handle(
                &mut socket,
                cfg,
                bearer,
                caller,
                backend_token,
                &mut response_started,
            )
            .await
            {
                eprintln!("sidecar request failed: {code}");
                // Requests that fail before an HTTP response is written get a
                // bounded fallback response. `write_error` returns `Ok(())`
                // after successfully writing a response, so this branch never
                // appends a second HTTP response to an already completed one.
                if !response_started && code != "response_already_started" {
                    let _ = write_error(&mut socket, 502, "sidecar_request_failed").await;
                }
            }
        });
    }
}

async fn handle(
    mut socket: &mut tokio::net::TcpStream,
    config: Arc<Config>,
    bearer: String,
    caller: String,
    backend_token: String,
    response_started: &mut bool,
) -> Result<(), String> {
    let mut bytes = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = timeout(READ_TIMEOUT, socket.read(&mut chunk))
            .await
            .map_err(|_| "ingress_read_timeout")?
            .map_err(|_| "ingress_read_failed")?;
        if n == 0 {
            return Err("ingress_connection_closed".into());
        }
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            if header_end > MAX_REQUEST_HEADERS {
                return write_error(&mut socket, 413, "request_too_large").await;
            }
            break;
        }
        if bytes.len() > MAX_REQUEST_HEADERS {
            return write_error(&mut socket, 413, "request_too_large").await;
        }
    }
    let head = String::from_utf8(bytes[..header_end].to_vec()).map_err(|_| "invalid_http")?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or("invalid_http")?;
    let mut first_parts = first.split_whitespace();
    let method = first_parts.next().ok_or("invalid_http")?;
    let target = first_parts.next().ok_or("invalid_http")?;
    let version = first_parts.next().ok_or("invalid_http")?;
    if version != "HTTP/1.1"
        || first_parts.next().is_some()
        || target.starts_with("http://")
        || target.starts_with("https://")
    {
        return write_error(&mut socket, 400, "invalid_target").await;
    }
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').ok_or("invalid_http")?;
        let key = k.trim().to_ascii_lowercase();
        if headers.contains_key(&key) {
            return write_error(&mut socket, 400, "duplicate_header").await;
        }
        headers.insert(key, v.trim().to_string());
    }
    if headers.contains_key("transfer-encoding") {
        return write_error(&mut socket, 400, "unsupported_transfer_encoding").await;
    }
    let length = match headers.get("content-length") {
        Some(value) => match value.parse::<usize>() {
            Ok(length) => length,
            Err(_) => return write_error(&mut socket, 400, "invalid_content_length").await,
        },
        None => 0,
    };
    if length > MAX_REQUEST_BODY || header_end + length > MAX_REQUEST_HEADERS + MAX_REQUEST_BODY {
        return write_error(&mut socket, 413, "request_too_large").await;
    }
    while bytes.len() < header_end + length {
        let n = timeout(READ_TIMEOUT, socket.read(&mut chunk))
            .await
            .map_err(|_| "ingress_read_timeout")?
            .map_err(|_| "ingress_read_failed")?;
        if n == 0 {
            return Err("ingress_connection_closed".into());
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let body = bytes[header_end..header_end + length].to_vec();
    let encoded = headers
        .get("x-oan-envelope")
        .ok_or("missing_oan_envelope")?;
    let envelope: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "invalid_oan_envelope")?,
    )
    .map_err(|_| "invalid_oan_envelope")?;
    // Compare the signed HTTP context before dispatch; Runtime subsequently
    // verifies the signature covering this payload. Legacy unbound profiles
    // remain compatible; the reference host requires the new binding.
    if let Some(binding) = envelope.pointer("/message/payload/httpBinding") {
        let expected = serde_json::json!({"method": method, "target": target,
            "mcpSessionId": headers.get("mcp-session-id").map(String::as_str).unwrap_or("")});
        if binding != &expected {
            return Err("http_request_binding_mismatch".into());
        }
    }
    let request_id = headers
        .get("x-oan-request-id")
        .ok_or("missing_oan_request_id")?
        .clone();
    let callback_did = headers.get("x-oan-callback-did").cloned();
    let payload_digest = format!("sha256:{:x}", sha2::Sha256::digest(&body));
    let runtime = AuthenticatedRuntimeConnector::new(
        local_runtime_transport(
            &config.runtime_endpoint,
            config.runtime_owner_uid,
            config.runtime_owner_pid,
        )?,
        bearer,
        caller.clone(),
        config.tenant_id.clone(),
    )
    .map_err(|_| "runtime_credentials_invalid")?;
    let principal = if let Some(callback) = callback_did.as_deref() {
        let context = runtime
            .verify_authenticated_callback(
                &envelope,
                &config.resource_did,
                &request_id,
                &payload_digest,
                callback,
            )
            .await
            .map_err(|e| {
                eprintln!("runtime callback verification failed: {e}");
                "runtime_verification_failed"
            })?;
        if context.audience_did != config.resource_did
            || context.request_id != request_id
            || context.payload_digest != payload_digest
            || context.callback_did.as_deref() != Some(callback)
        {
            return write_error(&mut socket, 401, "callback_binding_mismatch").await;
        }
        crate::VerifiedPrincipal::from_context(
            context,
            &config.resource_did,
            &request_id,
            &payload_digest,
            caller.clone(),
            config.tenant_id.clone(),
        )
        .map_err(|e| {
            eprintln!("runtime verification failed: {e}");
            "runtime_verification_failed"
        })?
    } else {
        match crate::verify_inbound_authenticated(
            &runtime,
            &envelope,
            &config.resource_did,
            &request_id,
            &payload_digest,
        )
        .await
        {
            Ok(principal) => principal,
            Err(error) => {
                eprintln!("inbound verification failed: {error}");
                return Err("runtime_verification_failed".into());
            }
        }
    };
    eprintln!(
        "verified principal subject={} request={}",
        principal.subject_did(),
        principal.request_id()
    );
    // VP is evaluated only after the containing identity envelope has been
    // authenticated, and always before constructing or sending a backend
    // request. Thus every VP failure leaves backend side effects at zero.
    let vp = crate::vp::enforce(
        &runtime,
        crate::vp::VpBoundaryInput {
            mode: config.vp_mode,
            profile: &config.vp_profile,
            max_presentation_bytes: config.vp_max_presentation_bytes,
            timeout_ms: config.vp_runtime_timeout_ms,
            identity_ref: config.vp_identity_ref.as_deref(),
            expected_caller_id: &caller,
            expected_tenant_id: config.tenant_id.as_deref(),
            resource_did: &config.resource_did,
            holder_did: principal.subject_did(),
            method,
            target,
            content_type: headers.get("content-type").map(String::as_str),
            payload_digest: &payload_digest,
            envelope: &envelope,
        },
    )
    .await
    .map_err(|error| {
        // Never log the presentation, challenge, proof or credential body.
        eprintln!("runtime VP verification failed: {error}");
        "vp_verification_failed"
    })?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(BACKEND_TIMEOUT)
        .build()
        .map_err(|_| "backend_client_init_failed")?;
    let base = reqwest::Url::parse(&config.backend_url).map_err(|_| "backend_url_invalid")?;
    let target_url = reqwest::Url::parse(&format!("http://sidecar.invalid{target}"))
        .map_err(|_| "backend_target_invalid")?;
    let mut url = base.clone();
    url.set_path(target_url.path());
    url.set_query(target_url.query());
    let mut req = client
        .request(method.parse().map_err(|_| "invalid_method")?, url)
        .body(body);
    for (k, v) in strip_untrusted_identity_headers(
        &headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>(),
    ) {
        if k != "content-length" && k != "host" && k != "x-oan-envelope" {
            req = req.header(k, v);
        }
    }
    req = req
        .header("x-oan-sidecar-token", backend_token)
        .header("x-oan-verified-principal", principal.subject_did())
        .header("x-oan-request-id", principal.request_id());
    req = match &vp {
        crate::vp::VpBoundaryResult::Disabled => req,
        crate::vp::VpBoundaryResult::NotPresent => req.header("x-oan-vp-status", "not-present"),
        crate::vp::VpBoundaryResult::Verified(verified) => req
            .header("x-oan-vp-status", "verified")
            .header("x-oan-vp-holder", &verified.holder)
            .header("x-oan-vp-receipt-id", &verified.receipt_id),
    };
    // Once the request has been verified, split the ingress socket. Do not
    // treat an EOF on the read half before the backend responds as a client
    // disconnect: HTTP clients such as urllib may half-close their upload
    // side immediately after sending a complete request. The backend request
    // must therefore be allowed to finish first; the read half is used for
    // disconnect detection while streaming the response below.
    let (mut client_reader, mut client_writer) = socket.split();
    // A protocol worker may still be binding its loopback listener when the
    // first request arrives. Retry only transport connection failures within
    // a short bounded window; never retry an HTTP response or business error.
    let mut response = None;
    let mut last_error = None;
    for attempt in 0..100 {
        if !vp.authorization_current() {
            let _ = write_error(&mut client_writer, 401, "vp_authorization_expired").await;
            return Ok(());
        }
        match req
            .try_clone()
            .ok_or("backend_request_clone_failed")?
            .send()
            .await
        {
            Ok(value) => {
                response = Some(value);
                break;
            }
            Err(error) => {
                last_error = Some(error);
                if attempt < 99 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    let response = match response {
        Some(value) => value,
        None => {
            eprintln!(
                "backend request failed after bounded retries: {}",
                last_error
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            );
            let _ = write_error(&mut client_writer, 502, "backend_unavailable").await;
            return Ok(());
        }
    };
    let status = response.status();
    eprintln!(
        "backend response status={} content_type={}",
        status.as_u16(),
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    );
    if config.response_signing {
        let status = response.status();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let mcp_session_id = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let is_stream = content_type.starts_with("text/event-stream");
        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        if is_stream {
            *response_started = true;
            socket.write_all(format!("HTTP/1.1 {}\r\nTransfer-Encoding: chunked\r\nContent-Type: {}\r\n{}Cache-Control: no-store\r\nConnection: close\r\n\r\n", status.as_u16(), content_type, mcp_session_id.as_ref().map(|v| format!("Mcp-Session-Id: {}\r\n", v)).unwrap_or_default()).as_bytes()).await.map_err(|_| "response_write_failed")?;
        }
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| "response_read_failed")?;
            if bytes.len() + chunk.len() > MAX_RESPONSE {
                return Err("response_too_large".into());
            }
            bytes.extend_from_slice(&chunk);
            if is_stream && !chunk.is_empty() {
                write_chunk(socket, &chunk).await?;
            }
        }
        let response_digest = format!("sha256:{:x}", sha2::Sha256::digest(&bytes));
        let response_intent = serde_json::json!({
            "kind": "sidecar-response",
            "requestId": request_id,
            "requestPayloadDigest": payload_digest,
            "payloadDigest": response_digest,
            "audienceDid": principal.subject_did(),
            "originalCallerDid": principal.subject_did(),
            "targetResourceDid": config.resource_did,
            "callbackDid": callback_did,
            "status": status.as_u16(),
            "operation": "response"
        });
        let signed_response =
            runtime
                .sign_authenticated(&response_intent)
                .await
                .map_err(|error| {
                    eprintln!("sidecar response signing failed: {error}");
                    "response_signing_failed"
                })?;
        let encoded_response = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&signed_response).map_err(|_| "response_signing_failed")?);
        if is_stream {
            write_chunk(
                socket,
                format!(
                    "\nevent: oan-response-proof\ndata: {}\n\n",
                    encoded_response
                )
                .as_bytes(),
            )
            .await?;
            socket
                .write_all(b"0\r\n\r\n")
                .await
                .map_err(|_| "response_write_failed")?;
            return Ok(());
        }
        let head = format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nContent-Type: {}\r\n{}X-OAN-Response-Envelope: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            status.as_u16(), bytes.len(), content_type,
            mcp_session_id.map(|v| format!("Mcp-Session-Id: {}\r\n", v)).unwrap_or_default(),
            encoded_response
        );
        socket
            .write_all(head.as_bytes())
            .await
            .map_err(|_| "response_write_failed")?;
        socket
            .write_all(&bytes)
            .await
            .map_err(|_| "response_write_failed")?;
        return Ok(());
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let mut stream = response.bytes_stream();
    let status_line = format!("HTTP/1.1 {}\r\nTransfer-Encoding: chunked\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n", status.as_u16());
    client_writer
        .write_all(status_line.as_bytes())
        .await
        .map_err(|_| "response_already_started")?;
    let peer_closed = wait_for_client_close(&mut client_reader);
    tokio::pin!(peer_closed);
    loop {
        let chunk = tokio::select! {
            next = stream.next() => match next {
                Some(chunk) => chunk.map_err(|_| "response_already_started")?,
                None => break,
            },
            closed = &mut peer_closed => {
                let _ = closed;
                return Err("response_already_started".into());
            }
        };
        let prefix = format!("{:x}\r\n", chunk.len());
        client_writer
            .write_all(prefix.as_bytes())
            .await
            .map_err(|_| "response_already_started")?;
        client_writer
            .write_all(&chunk)
            .await
            .map_err(|_| "response_already_started")?;
        client_writer
            .write_all(b"\r\n")
            .await
            .map_err(|_| "response_already_started")?;
    }
    client_writer
        .write_all(b"0\r\n\r\n")
        .await
        .map_err(|_| "response_already_started")?;
    Ok(())
}

async fn write_chunk(socket: &mut tokio::net::TcpStream, bytes: &[u8]) -> Result<(), String> {
    socket
        .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
        .await
        .map_err(|_| "response_write_failed")?;
    socket
        .write_all(bytes)
        .await
        .map_err(|_| "response_write_failed")?;
    socket
        .write_all(b"\r\n")
        .await
        .map_err(|_| "response_write_failed".to_string())
}

async fn wait_for_client_close(reader: &mut tokio::net::tcp::ReadHalf<'_>) -> Result<(), String> {
    let mut probe = [0u8; 1];
    match reader.read(&mut probe).await {
        // A client may half-close its upload direction after sending a
        // complete request (urllib and several streaming clients do this).
        // EOF on the read half therefore does not prove that the peer has
        // abandoned the response. Keep the observer pending and let a write
        // failure detect a real disconnect.
        Ok(0) => std::future::pending().await,
        Ok(_) => Err("client_protocol_data_after_request".into()),
        Err(_) => std::future::pending().await,
    }
}

async fn write_error<W: AsyncWrite + Unpin>(
    socket: &mut W,
    status: u16,
    code: &str,
) -> Result<(), String> {
    let body = format!("{{\"error\":\"{}\"}}", code);
    let head=format!("HTTP/1.1 {}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",status,body.len());
    socket
        .write_all(head.as_bytes())
        .await
        .map_err(|_| "ingress_write_failed")?;
    socket
        .write_all(body.as_bytes())
        .await
        .map_err(|_| "ingress_write_failed")?;
    Ok(())
}
