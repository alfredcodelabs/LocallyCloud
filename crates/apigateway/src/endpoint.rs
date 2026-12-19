//! REST endpoint configuration shared by management and deployed invocation checks.
use serde_json::Value;

use crate::error::ApiGwError;

pub(crate) use locallycloud_core::endpoint::ApiGatewayEndpoint as InvokeEndpoint;

#[cfg(test)]
mod invocation_tests {
    use super::*;

    #[test]
    fn invocation_urls_preserve_protocol_port_and_aws_paths() {
        for (origin, http, websocket) in [
            ("https://aws.localhost:14566", "https", "wss"),
            ("http://127.0.0.1:4566", "http", "ws"),
            ("https://[::1]:14566", "https", "wss"),
        ] {
            let endpoint = InvokeEndpoint::parse(origin).unwrap();
            let port = if origin.ends_with(":4566") {
                4566
            } else {
                14566
            };
            assert_eq!(
                endpoint.url("api123", "us-east-1", false),
                format!("{http}://api123.execute-api.us-east-1.amazonaws.localhost:{port}")
            );
            assert_eq!(
                endpoint.url("api123", "us-east-1", true),
                format!("{websocket}://api123.execute-api.us-east-1.amazonaws.localhost:{port}")
            );
        }
        assert!(InvokeEndpoint::parse("file:///tmp/socket").is_err());
        for invalid in [
            "https://aws.localhost:65536",
            "https://aws.localhost:0",
            "https://user:secret@aws.localhost:4566",
        ] {
            assert!(InvokeEndpoint::parse(invalid).is_err());
        }
        assert_eq!(
            InvokeEndpoint::parse("https://dev.example.test:14566")
                .unwrap()
                .url("api123", "us-west-2", false),
            "https://api123.execute-api.us-west-2.dev.example.test:14566"
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EndpointType {
    Edge,
    Regional,
    Private,
}

impl EndpointType {
    fn parse(value: &Value) -> Result<Self, ApiGwError> {
        match value.as_str() {
            Some("EDGE") => Ok(Self::Edge),
            Some("REGIONAL") => Ok(Self::Regional),
            Some("PRIVATE") => Ok(Self::Private),
            _ => Err(ApiGwError::BadRequest("Invalid endpoint type".into())),
        }
    }
}

pub(crate) fn is_private(configuration: &Value) -> Result<bool, ApiGwError> {
    if configuration.is_null() {
        return Ok(false);
    }
    let configuration = configuration
        .as_object()
        .ok_or_else(|| ApiGwError::BadRequest("endpointConfiguration must be an object".into()))?;
    let Some(types) = configuration.get("types") else {
        return Ok(false);
    };
    let types = types
        .as_array()
        .filter(|types| !types.is_empty() && types.len() <= 3)
        .ok_or_else(|| ApiGwError::BadRequest("Invalid endpointConfiguration.types".into()))?;
    let mut private = false;
    for kind in types {
        private |= EndpointType::parse(kind)? == EndpointType::Private;
    }
    if private && types.len() != 1 {
        return Err(ApiGwError::BadRequest(
            "PRIVATE must be the sole endpoint type".into(),
        ));
    }
    Ok(private)
}

pub(crate) fn validate_change(previous: &Value, next: &Value) -> Result<(), ApiGwError> {
    is_private(next)?;
    if is_private(previous)?
        && next
            .get("types")
            .and_then(Value::as_array)
            .is_none_or(|types| types.iter().any(|kind| kind.as_str() == Some("EDGE")))
    {
        return Err(ApiGwError::BadRequest(
            "Cannot change a private API to an edge-optimized API".into(),
        ));
    }
    Ok(())
}
