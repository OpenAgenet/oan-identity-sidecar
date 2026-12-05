// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use crate::{
    config::VpMode,
    runtime_connector::{AuthenticatedRuntimeConnector, RuntimeIpcTransport},
};
use serde::Deserialize;
use serde_json::{json, Value};

const PRESENTATION_CONTRACT_DIGEST: &str =
    "sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50";
use sha2::Digest;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignedVpPayload {
    presentation_request_id: String,
    presentation: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpBoundaryResult {
    Disabled,
    NotPresent,
    Verified(VerifiedVpPrincipal),
}
impl VpBoundaryResult {
    pub fn authorization_current(&self) -> bool {
        match self {
            Self::Disabled | Self::NotPresent => true,
            Self::Verified(value) => {
                chrono::Utc::now().timestamp_millis() < value.expires_at_unix_ms
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVpPrincipal {
    pub holder: String,
    pub verifier: String,
    pub receipt_id: String,
    pub presentation_request_id: String,
    pub session_id: String,
    pub operation: String,
    pub credential_types: Vec<String>,
    pub expires_at: String,
    expires_at_unix_ms: i64,
}

pub struct VpBoundaryInput<'a> {
    pub mode: VpMode,
    pub profile: &'a str,
    pub max_presentation_bytes: usize,
    pub timeout_ms: u64,
    pub identity_ref: Option<&'a str>,
    pub expected_caller_id: &'a str,
    pub expected_tenant_id: Option<&'a str>,
    pub resource_did: &'a str,
    pub holder_did: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    pub content_type: Option<&'a str>,
    pub payload_digest: &'a str,
    pub envelope: &'a Value,
}

pub async fn enforce<T: RuntimeIpcTransport>(
    runtime: &AuthenticatedRuntimeConnector<T>,
    input: VpBoundaryInput<'_>,
) -> Result<VpBoundaryResult, String> {
    if input.mode == VpMode::Disabled {
        return Ok(VpBoundaryResult::Disabled);
    }
    let Some(raw) = input.envelope.pointer("/message/payload/vp") else {
        return if input.mode == VpMode::Optional {
            Ok(VpBoundaryResult::NotPresent)
        } else {
            Err("vp_required".into())
        };
    };
    let supplied: SignedVpPayload =
        serde_json::from_value(raw.clone()).map_err(|_| "vp_malformed")?;
    if supplied.presentation_request_id.is_empty()
        || supplied.presentation_request_id.len() > 128
        || serde_json::to_vec(&supplied.presentation)
            .map_err(|_| "vp_malformed")?
            .len()
            > input.max_presentation_bytes
        || supplied
            .presentation
            .pointer("/presentationContext/profile")
            .and_then(Value::as_str)
            != Some(input.profile)
        || supplied.presentation.get("holder").and_then(Value::as_str) != Some(input.holder_did)
    {
        return Err("vp_malformed".into());
    }

    let capability_id = format!("vp-cap-{}", short_digest(&supplied.presentation_request_id));
    let capability = runtime
        .presentation(
            json!({
                "schemaVersion": "1", "requestId": capability_id,
                "operation": "presentation.capabilities"
            }),
            input.timeout_ms,
        )
        .await?;
    validate_capability(
        &capability,
        &capability_id,
        input.profile,
        input.max_presentation_bytes,
    )?;

    let session_id =
        bounded_presentation_string(&supplied.presentation, "/presentationContext/sessionId")?;
    let operation =
        bounded_presentation_string(&supplied.presentation, "/presentationContext/operation")?;
    let protocol =
        bounded_presentation_string(&supplied.presentation, "/presentationContext/protocol")?;
    let purpose =
        bounded_presentation_string(&supplied.presentation, "/presentationContext/purpose")?;
    let request_binding_digest = binding_digest(
        input.method,
        input.target,
        input.content_type,
        input.payload_digest,
        input.resource_did,
    );
    let correlation_id = format!("vp-verify-{}", short_digest(input.payload_digest));
    let response = runtime
        .presentation(
            json!({
                "schemaVersion": "1",
                "requestId": correlation_id,
                "operation": "presentation.verify",
                "input": {
                    "context": {
                        "identityRef": input.identity_ref.ok_or("vp_identity_ref_missing")?,
                        "peerDid": input.holder_did,
                        "purpose": purpose,
                        "protocol": protocol,
                        "operation": operation,
                        "sessionId": session_id
                    },
                    "presentation": supplied.presentation,
                    "presentationRequestId": supplied.presentation_request_id
                }
            }),
            input.timeout_ms,
        )
        .await?;
    parse_verified_response(
        response,
        &correlation_id,
        &supplied.presentation_request_id,
        input.resource_did,
        input.holder_did,
        input.expected_caller_id,
        input.expected_tenant_id.unwrap_or(""),
        &session_id,
        &operation,
        &request_binding_digest,
    )
    .map(|principal| VpBoundaryResult::Verified(principal))
}

fn validate_capability(
    value: &Value,
    request_id: &str,
    profile: &str,
    max_bytes: usize,
) -> Result<(), String> {
    let cryptosuites = value
        .pointer("/result/cryptosuites")
        .and_then(Value::as_array);
    if value.get("schemaVersion").and_then(Value::as_str) != Some("1")
        || value.get("requestId").and_then(Value::as_str) != Some(request_id)
        || value.get("decision").and_then(Value::as_str) != Some("allow")
        || value
            .pointer("/result/contractDigest")
            .and_then(Value::as_str)
            != Some(PRESENTATION_CONTRACT_DIGEST)
        || !value
            .pointer("/result/profiles")
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(profile)))
        || !value
            .pointer("/result/operations")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item.as_str() == Some("presentation.verify"))
            })
        || value
            .pointer("/result/maxPresentationBytes")
            .and_then(Value::as_u64)
            .is_none_or(|limit| limit < max_bytes as u64)
        || cryptosuites.is_none_or(|values| {
            values.is_empty()
                || values.iter().any(|value| {
                    value
                        .as_str()
                        .is_none_or(|value| !supported_cryptosuite(value))
                })
                || values
                    .iter()
                    .enumerate()
                    .any(|(index, value)| values[..index].iter().any(|previous| previous == value))
        })
    {
        return Err("vp_runtime_unsupported".into());
    }
    Ok(())
}

fn parse_verified_response(
    value: Value,
    correlation_id: &str,
    presentation_request_id: &str,
    verifier: &str,
    holder: &str,
    caller_id: &str,
    tenant_id: &str,
    session_id: &str,
    operation: &str,
    request_binding_digest: &str,
) -> Result<VerifiedVpPrincipal, String> {
    if value.get("schemaVersion").and_then(Value::as_str) != Some("1")
        || value.get("requestId").and_then(Value::as_str) != Some(correlation_id)
        || value.get("decision").and_then(Value::as_str) != Some("allow")
    {
        return Err("vp_verification_denied".into());
    }
    let result = value.get("result").ok_or("vp_result_malformed")?;
    let receipt = value
        .get("receiptId")
        .and_then(Value::as_str)
        .ok_or("vp_result_malformed")?;
    let valid = result.get("schemaVersion").and_then(Value::as_str) == Some("1")
        && result.get("contractDigest").and_then(Value::as_str)
            == Some(PRESENTATION_CONTRACT_DIGEST)
        && result.get("decision").and_then(Value::as_str) == Some("allow")
        && result.get("receiptId").and_then(Value::as_str) == Some(receipt)
        && result.get("requestId").and_then(Value::as_str) == Some(presentation_request_id)
        && result
            .get("cryptosuite")
            .and_then(Value::as_str)
            .is_some_and(supported_cryptosuite)
        && result.get("holder").and_then(Value::as_str) == Some(holder)
        && result.get("verifier").and_then(Value::as_str) == Some(verifier)
        && result.get("caller").and_then(Value::as_str) == Some(caller_id)
        && result.get("tenant").and_then(Value::as_str) == Some(tenant_id)
        && result.get("sessionId").and_then(Value::as_str) == Some(session_id)
        && result.get("operation").and_then(Value::as_str) == Some(operation)
        && result.get("requestBindingDigest").and_then(Value::as_str)
            == Some(request_binding_digest)
        && result
            .pointer("/presentation/structure")
            .and_then(Value::as_str)
            == Some("valid")
        && result
            .pointer("/presentation/holderProof")
            .and_then(Value::as_str)
            == Some("valid")
        && result
            .pointer("/presentation/requestBinding")
            .and_then(Value::as_str)
            == Some("valid")
        && result
            .pointer("/presentation/replay")
            .and_then(Value::as_str)
            == Some("fresh")
        && result.pointer("/governance/state").and_then(Value::as_str) == Some("active")
        && result
            .pointer("/governance/freshness")
            .and_then(Value::as_str)
            == Some("current");
    if !valid {
        return Err("vp_result_binding_mismatch".into());
    }
    let credentials = result
        .get("credentials")
        .and_then(Value::as_array)
        .ok_or("vp_result_malformed")?;
    if credentials.is_empty()
        || credentials.iter().any(|item| {
            item.get("signature").and_then(Value::as_str) != Some("valid")
                || item.get("status").and_then(Value::as_str) != Some("active")
                || item.get("issuerAuthorization").and_then(Value::as_str) != Some("valid")
                || item.get("claimsPolicy").and_then(Value::as_str) != Some("satisfied")
                || item.get("issuer").and_then(Value::as_str).is_none()
                || item.get("subject").and_then(Value::as_str).is_none()
                || !item
                    .get("cryptosuite")
                    .and_then(Value::as_str)
                    .is_some_and(supported_cryptosuite)
                || !item
                    .get("issuer")
                    .and_then(Value::as_str)
                    .zip(item.get("verificationMethod").and_then(Value::as_str))
                    .is_some_and(|(issuer, method)| method.starts_with(&format!("{issuer}#")))
        })
    {
        return Err("vp_credential_invalid".into());
    }
    if result
        .pointer("/effectiveClaims/subjectDid")
        .and_then(Value::as_str)
        != Some(holder)
    {
        return Err("vp_result_binding_mismatch".into());
    }
    let credential_types = result
        .pointer("/effectiveClaims/credentialTypes")
        .and_then(Value::as_array)
        .ok_or("vp_result_malformed")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or("vp_result_malformed")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let expires_at = result
        .get("expiresAt")
        .and_then(Value::as_str)
        .ok_or("vp_result_malformed")?
        .to_owned();
    let expires_at_unix_ms = chrono::DateTime::parse_from_rfc3339(&expires_at)
        .map_err(|_| "vp_result_malformed")?
        .timestamp_millis();
    if credential_types.is_empty()
        || credential_types
            .iter()
            .any(|value| value.is_empty() || value.len() > 128)
        || !safe_header_token(receipt)
        || expires_at.is_empty()
        || expires_at.len() > 64
    {
        return Err("vp_result_malformed".into());
    }
    Ok(VerifiedVpPrincipal {
        holder: holder.into(),
        verifier: verifier.into(),
        receipt_id: receipt.into(),
        presentation_request_id: presentation_request_id.into(),
        session_id: session_id.into(),
        operation: operation.into(),
        credential_types,
        expires_at,
        expires_at_unix_ms,
    })
}

fn supported_cryptosuite(value: &str) -> bool {
    matches!(
        value,
        "eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024"
    )
}

fn safe_header_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn bounded_presentation_string(value: &Value, pointer: &str) -> Result<String, String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .map(str::to_owned)
        .ok_or("vp_malformed".into())
}

fn binding_digest(
    method: &str,
    target: &str,
    content_type: Option<&str>,
    payload_digest: &str,
    service_ref: &str,
) -> String {
    let mut value = json!({"httpMethod": method, "target": target, "businessPayloadDigest": payload_digest, "serviceRef": service_ref});
    if let Some(content_type) = content_type.filter(|value| !value.is_empty()) {
        value
            .as_object_mut()
            .unwrap()
            .insert("contentType".into(), Value::String(content_type.into()));
    }
    format!(
        "sha256:{:x}",
        sha2::Sha256::digest(canonical_json(&value).as_bytes())
    )
}

fn short_digest(value: &str) -> String {
    format!("{:x}", sha2::Sha256::digest(value.as_bytes()))[..24].to_owned()
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => v.to_string(),
        Value::String(v) => serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into()),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(k, v)| format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical_json(v)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    struct MockTransport {
        calls: Arc<Mutex<usize>>,
        stale: bool,
    }
    struct SlowTransport;
    impl RuntimeIpcTransport for SlowTransport {
        async fn round_trip(&self, _frame: Vec<u8>) -> Result<Vec<u8>, String> {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            Err("unexpected_completion".into())
        }
    }
    impl RuntimeIpcTransport for MockTransport {
        async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
            *self.calls.lock().unwrap() += 1;
            let request: Value = serde_json::from_slice(&frame).unwrap();
            let inner = &request["frame"];
            let request_id = inner["requestId"].as_str().unwrap();
            let presentation = if inner["operation"] == "presentation.capabilities" {
                json!({"schemaVersion":"1","requestId":request_id,"decision":"allow","result":{
                    "schemaVersion":"1","contractDigest":"sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50","profiles":["oan-vp"],"cryptosuites":["eddsa-jcs-2022","mldsa44-jcs-2024"],
                    "maxPresentationBytes":196608,"operations":["presentation.verify"]}})
            } else {
                let supplied = &inner["input"]["presentation"];
                let holder = supplied["holder"].as_str().unwrap();
                let context = &supplied["presentationContext"];
                let binding = binding_digest(
                    "POST",
                    "/tools/run",
                    Some("application/json"),
                    "sha256:body",
                    "did:oan:TEST:resource",
                );
                json!({"schemaVersion":"1","requestId":request_id,"decision":"allow","receiptId":"receipt-1","result":{
                    "schemaVersion":"1","contractDigest":"sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50","decision":"allow","receiptId":"receipt-1","requestId":"presentation-request-1","cryptosuite":"mldsa44-jcs-2024",
                    "caller":"sidecar","tenant":"tenant-a","holder":holder,"verifier":"did:oan:TEST:resource","sessionId":context["sessionId"],"operation":context["operation"],
                    "requestBindingDigest":binding,"presentation":{"structure":"valid","holderProof":"valid","requestBinding":"valid","replay":"fresh"},
                    "credentials":[{"type":"ExampleCredential","issuer":"did:oan:TEST:issuer","subject":holder,
                        "cryptosuite":"eddsa-jcs-2022","verificationMethod":"did:oan:TEST:issuer#key-1",
                        "signature":"valid","status":"active","issuerAuthorization":"valid","claimsPolicy":"satisfied"}],
                    "governance":{"state":"active","freshness":if self.stale {"stale"} else {"current"}},
                    "effectiveClaims":{"subjectDid":holder,"credentialTypes":["ExampleCredential"]},"expiresAt":"2099-11-28T09:00:00Z"}})
            };
            Ok(serde_json::to_vec(&json!({"version":"oan-runtime-ipc-v1","callerId":"sidecar","tenantId":"tenant-a","presentation":presentation})).unwrap())
        }
    }
    fn envelope() -> Value {
        json!({"message":{"payload":{"vp":{"presentationRequestId":"presentation-request-1","presentation":{
            "holder":"did:oan:TEST:holder","presentationContext":{"profile":"oan-vp","sessionId":"session-1","operation":"tool.run","protocol":"mcp","purpose":"invoke"}
        }}}}})
    }
    fn input<'a>(envelope: &'a Value, mode: VpMode) -> VpBoundaryInput<'a> {
        VpBoundaryInput {
            mode,
            profile: "oan-vp",
            max_presentation_bytes: 4096,
            timeout_ms: 1000,
            identity_ref: Some("resource-local"),
            expected_caller_id: "sidecar",
            expected_tenant_id: Some("tenant-a"),
            resource_did: "did:oan:TEST:resource",
            holder_did: "did:oan:TEST:holder",
            method: "POST",
            target: "/tools/run",
            content_type: Some("application/json"),
            payload_digest: "sha256:body",
            envelope,
        }
    }
    fn connector(
        stale: bool,
        calls: Arc<Mutex<usize>>,
    ) -> AuthenticatedRuntimeConnector<MockTransport> {
        AuthenticatedRuntimeConnector::new(
            MockTransport { calls, stale },
            "x".repeat(32),
            "sidecar".into(),
            Some("tenant-a".into()),
        )
        .unwrap()
    }

    fn verified_response() -> Value {
        json!({
            "schemaVersion":"1","requestId":"correlation-1","decision":"allow","receiptId":"receipt-1",
            "result":{"schemaVersion":"1","contractDigest":"sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50","decision":"allow","receiptId":"receipt-1","requestId":"presentation-request-1","cryptosuite":"mldsa44-jcs-2024",
                "caller":"sidecar","tenant":"tenant-a","holder":"did:oan:TEST:holder","verifier":"did:oan:TEST:resource",
                "sessionId":"session-1","operation":"tool.run","requestBindingDigest":"sha256:binding",
                "presentation":{"structure":"valid","holderProof":"valid","requestBinding":"valid","replay":"fresh"},
                "credentials":[{"type":"ExampleCredential","issuer":"did:oan:TEST:issuer","subject":"did:oan:TEST:holder",
                    "cryptosuite":"eddsa-jcs-2022","verificationMethod":"did:oan:TEST:issuer#key-1",
                    "signature":"valid","status":"active","issuerAuthorization":"valid","claimsPolicy":"satisfied"}],
                "governance":{"state":"active","freshness":"current"},
                "effectiveClaims":{"subjectDid":"did:oan:TEST:holder","credentialTypes":["ExampleCredential"]},
                "expiresAt":"2099-11-28T09:00:00Z"}
        })
    }

    fn parse_response(value: Value) -> Result<VerifiedVpPrincipal, String> {
        parse_verified_response(
            value,
            "correlation-1",
            "presentation-request-1",
            "did:oan:TEST:resource",
            "did:oan:TEST:holder",
            "sidecar",
            "tenant-a",
            "session-1",
            "tool.run",
            "sha256:binding",
        )
    }
    #[test]
    fn request_binding_is_stable_and_changes_with_business_input() {
        let a = binding_digest(
            "POST",
            "/tools/run",
            Some("application/json"),
            "sha256:aa",
            "did:oan:TEST:11111111111111111111111111111111",
        );
        let b = binding_digest(
            "POST",
            "/tools/run",
            Some("application/json"),
            "sha256:bb",
            "did:oan:TEST:11111111111111111111111111111111",
        );
        assert!(a.starts_with("sha256:"));
        assert_ne!(a, b);
    }
    #[tokio::test]
    async fn disabled_and_optional_absence_never_contact_runtime() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(false, calls.clone());
        let absent = json!({"message":{"payload":{}}});
        assert_eq!(
            enforce(&runtime, input(&envelope(), VpMode::Disabled))
                .await
                .unwrap(),
            VpBoundaryResult::Disabled
        );
        assert_eq!(
            enforce(&runtime, input(&absent, VpMode::Optional))
                .await
                .unwrap(),
            VpBoundaryResult::NotPresent
        );
        assert_eq!(*calls.lock().unwrap(), 0);
    }
    #[tokio::test]
    async fn required_absence_and_stale_governance_fail_before_backend() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(true, calls.clone());
        let absent = json!({"message":{"payload":{}}});
        assert_eq!(
            enforce(&runtime, input(&absent, VpMode::Required))
                .await
                .unwrap_err(),
            "vp_required"
        );
        assert_eq!(
            enforce(&runtime, input(&envelope(), VpMode::Required))
                .await
                .unwrap_err(),
            "vp_result_binding_mismatch"
        );
        assert_eq!(*calls.lock().unwrap(), 2);
    }
    #[tokio::test]
    async fn optional_mode_never_downgrades_a_present_but_invalid_presentation() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(true, calls.clone());
        assert_eq!(
            enforce(&runtime, input(&envelope(), VpMode::Optional))
                .await
                .unwrap_err(),
            "vp_result_binding_mismatch"
        );
        assert_eq!(*calls.lock().unwrap(), 2);
    }
    #[tokio::test]
    async fn request_substitution_and_runtime_timeout_fail_closed() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(false, calls);
        let source = envelope();
        let mut changed = input(&source, VpMode::Required);
        changed.target = "/tools/other";
        assert_eq!(
            enforce(&runtime, changed).await.unwrap_err(),
            "vp_result_binding_mismatch"
        );

        let slow = AuthenticatedRuntimeConnector::new(
            SlowTransport,
            "x".repeat(32),
            "sidecar".into(),
            Some("tenant-a".into()),
        )
        .unwrap();
        assert_eq!(
            slow.presentation(
                json!({"schemaVersion":"1","requestId":"timeout","operation":"presentation.capabilities"}),
                1,
            )
            .await
            .unwrap_err(),
            "runtime_ipc_timeout"
        );
    }
    #[tokio::test]
    async fn verified_result_is_reduced_to_minimum_read_only_principal() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(false, calls.clone());
        let result = enforce(&runtime, input(&envelope(), VpMode::Required))
            .await
            .unwrap();
        let VpBoundaryResult::Verified(principal) = result else {
            panic!("expected verified")
        };
        assert_eq!(principal.holder, "did:oan:TEST:holder");
        assert_eq!(principal.receipt_id, "receipt-1");
        assert_eq!(principal.credential_types, vec!["ExampleCredential"]);
        assert_eq!(*calls.lock().unwrap(), 2);
    }
    #[tokio::test]
    async fn capability_is_renegotiated_for_each_protected_request() {
        let calls = Arc::new(Mutex::new(0));
        let runtime = connector(false, calls.clone());
        for _ in 0..2 {
            assert!(matches!(
                enforce(&runtime, input(&envelope(), VpMode::Required))
                    .await
                    .unwrap(),
                VpBoundaryResult::Verified(_)
            ));
        }
        assert_eq!(*calls.lock().unwrap(), 4);
    }
    #[tokio::test]
    async fn mldsa_presentation_size_limit_is_enforced_before_runtime_work() {
        let mut value = envelope();
        value["message"]["payload"]["vp"]["presentation"]["proof"] = json!({
            "type":"DataIntegrityProof","cryptosuite":"mldsa44-jcs-2024",
            "verificationMethod":"did:oan:TEST:holder#key-mldsa44",
            "proofPurpose":"authentication","proofValue":format!("u{}", "A".repeat(3227))
        });
        let presentation_bytes =
            serde_json::to_vec(value.pointer("/message/payload/vp/presentation").unwrap())
                .unwrap()
                .len();

        let accepted_calls = Arc::new(Mutex::new(0));
        let mut accepted = input(&value, VpMode::Required);
        accepted.max_presentation_bytes = presentation_bytes;
        assert!(matches!(
            enforce(&connector(false, accepted_calls.clone()), accepted)
                .await
                .unwrap(),
            VpBoundaryResult::Verified(_)
        ));
        assert_eq!(*accepted_calls.lock().unwrap(), 2);

        let rejected_calls = Arc::new(Mutex::new(0));
        let mut rejected = input(&value, VpMode::Required);
        rejected.max_presentation_bytes = presentation_bytes - 1;
        assert_eq!(
            enforce(&connector(false, rejected_calls.clone()), rejected)
                .await
                .unwrap_err(),
            "vp_malformed"
        );
        assert_eq!(*rejected_calls.lock().unwrap(), 0);
    }
    #[test]
    fn runtime_allow_result_rejects_cross_boundary_mutations() {
        assert!(parse_response(verified_response()).is_ok());
        for (pointer, replacement) in [
            ("/requestId", json!("other-correlation")),
            ("/result/requestId", json!("other-request")),
            ("/result/cryptosuite", json!("unknown-suite")),
            ("/result/caller", json!("other-sidecar")),
            ("/result/tenant", json!("tenant-b")),
            ("/result/holder", json!("did:oan:TEST:other-holder")),
            ("/result/verifier", json!("did:oan:TEST:other-resource")),
            ("/result/sessionId", json!("session-2")),
            ("/result/operation", json!("tool.admin")),
            ("/result/requestBindingDigest", json!("sha256:other")),
            ("/result/presentation/replay", json!("replayed")),
            ("/result/governance/freshness", json!("stale")),
            ("/result/credentials/0/status", json!("revoked")),
            ("/result/credentials/0/cryptosuite", json!("unknown-suite")),
            (
                "/result/credentials/0/verificationMethod",
                json!("did:oan:TEST:attacker#key-1"),
            ),
            (
                "/result/effectiveClaims/subjectDid",
                json!("did:oan:TEST:other-holder"),
            ),
            ("/result/expiresAt", json!("not-a-time")),
        ] {
            let mut value = verified_response();
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert!(parse_response(value).is_err(), "{pointer}");
        }
        let mut header_injection = verified_response();
        header_injection["receiptId"] = json!("receipt-1\r\nx-oan-admin:true");
        header_injection["result"]["receiptId"] = header_injection["receiptId"].clone();
        assert_eq!(
            parse_response(header_injection).unwrap_err(),
            "vp_result_malformed"
        );
    }

    #[test]
    fn runtime_capability_rejects_unknown_empty_and_duplicate_cryptosuites() {
        let capability = || {
            json!({
                "schemaVersion":"1","requestId":"capability-1","decision":"allow","result":{
                    "contractDigest":PRESENTATION_CONTRACT_DIGEST,"profiles":["oan-vp"],
                    "operations":["presentation.verify"],"maxPresentationBytes":196608,
                    "cryptosuites":["eddsa-jcs-2022","mldsa44-jcs-2024"]
                }
            })
        };
        assert!(validate_capability(&capability(), "capability-1", "oan-vp", 4096).is_ok());
        for suites in [
            json!([]),
            json!(["unknown-suite"]),
            json!(["mldsa44-jcs-2024", "mldsa44-jcs-2024"]),
        ] {
            let mut value = capability();
            value["result"]["cryptosuites"] = suites;
            assert_eq!(
                validate_capability(&value, "capability-1", "oan-vp", 4096).unwrap_err(),
                "vp_runtime_unsupported"
            );
        }
    }
    #[test]
    fn authorization_context_expiration_is_enforced_at_dispatch_time() {
        let expired = VpBoundaryResult::Verified(VerifiedVpPrincipal {
            holder: "did:oan:TEST:holder".into(),
            verifier: "did:oan:TEST:resource".into(),
            receipt_id: "receipt".into(),
            presentation_request_id: "request".into(),
            session_id: "session".into(),
            operation: "tool.run".into(),
            credential_types: vec!["ExampleCredential".into()],
            expires_at: "2000-01-01T00:00:00Z".into(),
            expires_at_unix_ms: 946684800000,
        });
        assert!(!expired.authorization_current());
        assert!(VpBoundaryResult::Disabled.authorization_current());
    }
}
