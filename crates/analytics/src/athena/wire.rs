//! Bind Athena's two wire formats to the same internal operation inputs.

use super::{target, AthenaError, CONTENT_TYPE};
use bytes::Bytes;
use http::{header, Method};
use locallycloud_core::{handler::ServiceRequest, registry::AwsProtocol};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value};
use std::borrow::Cow;

const REST_CONTENT_TYPE: &str = "application/json";

#[derive(Clone, Copy)]
pub(super) enum Protocol {
    JsonRpc,
    Rest,
}

impl Protocol {
    pub(super) fn for_path(path: &str) -> Self {
        if path == "/" {
            Self::JsonRpc
        } else {
            Self::Rest
        }
    }

    pub(super) fn content_type(self) -> &'static str {
        match self {
            Self::JsonRpc => CONTENT_TYPE,
            Self::Rest => REST_CONTENT_TYPE,
        }
    }

    pub(super) fn error_protocol(self) -> AwsProtocol {
        match self {
            Self::JsonRpc => AwsProtocol::Json11,
            Self::Rest => AwsProtocol::RestJson,
        }
    }

    pub(super) fn decode(self, request: &ServiceRequest) -> Result<(&str, Bytes), AthenaError> {
        if matches!(self, Self::JsonRpc)
            && (request.method != Method::POST || request.uri.query().is_some())
        {
            return Err(invalid("Athena only accepts POST requests at /"));
        }
        if matches!(self, Self::JsonRpc) || !request.body.is_empty() {
            let expected = self.content_type();
            let media_type = request
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .map(str::trim);
            if !media_type.is_some_and(|value| value.eq_ignore_ascii_case(expected)) {
                return Err(AthenaError::InvalidRequest(format!(
                    "Content-Type must be {expected}"
                )));
            }
        }
        match self {
            Self::JsonRpc => Ok((target(&request.headers)?, request.body.clone())),
            Self::Rest => rest_input(request),
        }
    }
}

#[derive(Clone, Copy)]
enum Query {
    Page,
    Executions,
    Results,
    DeleteWorkGroup,
    None,
}

impl Query {
    fn parse(self, key: &str, value: Cow<'_, str>) -> Result<Value, AthenaError> {
        match (self, key) {
            (Self::Page | Self::Executions | Self::Results, "NextToken")
            | (Self::Executions, "WorkGroup")
            | (Self::Results, "QueryResultType") => Ok(value.into_owned().into()),
            (Self::Page | Self::Executions | Self::Results, "MaxResults") => value
                .parse::<i64>()
                .map(Value::from)
                .map_err(|_| invalid("MaxResults must be an integer")),
            (Self::DeleteWorkGroup, "RecursiveDeleteOption") => value
                .parse::<bool>()
                .map(Value::from)
                .map_err(|_| invalid("RecursiveDeleteOption must be true or false")),
            _ => Err(invalid("Unknown Athena query parameter")),
        }
    }
}

struct Route<'a> {
    operation: &'static str,
    label: Option<(&'static str, &'a str)>,
    query: Query,
    json_body: bool,
}

impl<'a> Route<'a> {
    fn new(operation: &'static str) -> Self {
        Self {
            operation,
            label: None,
            query: Query::None,
            json_body: false,
        }
    }

    fn label(mut self, key: &'static str, value: &'a str) -> Self {
        self.label = Some((key, value));
        self
    }

    fn query(mut self, query: Query) -> Self {
        self.query = query;
        self
    }

    fn json_body(mut self) -> Self {
        self.json_body = true;
        self
    }
}

// Methods, labels and query bindings follow the Athena REST-JSON SDK model:
// https://docs.aws.amazon.com/athena/latest/ug/sdk-request-format.html
fn route<'a>(method: &Method, path: &'a str) -> Option<Route<'a>> {
    let mut segments = path.strip_prefix('/')?.splitn(4, '/');
    let route = match (
        method,
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (&Method::POST, Some("query-executions"), None, None, None) => {
            Route::new("StartQueryExecution").json_body()
        }
        (&Method::GET, Some("query-executions"), None, None, None) => {
            Route::new("ListQueryExecutions").query(Query::Executions)
        }
        (&Method::GET, Some("query-executions"), Some(id), None, None) => {
            Route::new("GetQueryExecution").label("QueryExecutionId", id)
        }
        (&Method::GET, Some("query-executions"), Some(id), Some("results"), None) => {
            Route::new("GetQueryResults")
                .label("QueryExecutionId", id)
                .query(Query::Results)
        }
        (&Method::POST, Some("query-executions"), Some(id), Some("stop"), None) => {
            Route::new("StopQueryExecution").label("QueryExecutionId", id)
        }
        (&Method::GET, Some("query-executions"), Some(id), Some("result-stream"), None) => {
            Route::new("GetQueryResultStream").label("QueryExecutionId", id)
        }
        (&Method::POST, Some("workgroups"), None, None, None) => {
            Route::new("CreateWorkGroup").json_body()
        }
        (&Method::GET, Some("workgroups"), None, None, None) => {
            Route::new("ListWorkGroups").query(Query::Page)
        }
        (&Method::GET, Some("workgroups"), Some(group), None, None) => {
            Route::new("GetWorkGroup").label("WorkGroup", group)
        }
        (&Method::PATCH, Some("workgroups"), Some(group), None, None) => {
            Route::new("UpdateWorkGroup")
                .label("WorkGroup", group)
                .json_body()
        }
        (&Method::DELETE, Some("workgroups"), Some(group), None, None) => {
            Route::new("DeleteWorkGroup")
                .label("WorkGroup", group)
                .query(Query::DeleteWorkGroup)
        }
        (&Method::GET, Some("engine-versions"), None, None, None) => {
            Route::new("ListEngineVersions").query(Query::Page)
        }
        _ => return None,
    };
    Some(route)
}

pub(super) fn rest_operation(method: &Method, path: &str) -> Option<&'static str> {
    route(method, path).map(|route| route.operation)
}

fn rest_input(request: &ServiceRequest) -> Result<(&'static str, Bytes), AthenaError> {
    let route = route(&request.method, request.uri.path())
        .ok_or_else(|| invalid("The requested Athena operation is not supported"))?;
    let mut body = if request.body.is_empty() {
        Map::new()
    } else {
        serde_json::from_slice::<Map<String, Value>>(&request.body)
            .map_err(|_| invalid("Request body is invalid"))?
    };
    if !route.json_body && !body.is_empty() {
        return Err(invalid(
            "This Athena operation does not accept a request body",
        ));
    }
    if let Some((key, raw)) = route.label {
        let value = percent_decode(raw)?;
        if value.is_empty() || value.contains(['/', '\0']) {
            return Err(invalid("Invalid Athena path parameter"));
        }
        insert(&mut body, key, value.into_owned().into())?;
    }
    if let Some(query) = request.uri.query().filter(|query| !query.is_empty()) {
        for member in query.split('&') {
            let (key, value) = member
                .split_once('=')
                .ok_or_else(|| invalid("Invalid Athena query parameter"))?;
            let key = percent_decode(key)?;
            let value = route.query.parse(&key, percent_decode(value)?)?;
            insert(&mut body, &key, value)?;
        }
    }
    let body = serde_json::to_vec(&body).map_err(|_| AthenaError::Internal)?;
    Ok((route.operation, Bytes::from(body)))
}

fn insert(body: &mut Map<String, Value>, key: &str, value: Value) -> Result<(), AthenaError> {
    if body.insert(key.to_owned(), value).is_some() {
        return Err(invalid("Duplicate Athena request parameter"));
    }
    Ok(())
}

fn percent_decode(raw: &str) -> Result<Cow<'_, str>, AthenaError> {
    let bytes = raw.as_bytes();
    if bytes.iter().enumerate().any(|(offset, byte)| {
        *byte == b'%'
            && !bytes
                .get(offset + 1..offset + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(invalid("Invalid Athena URI encoding"));
    }
    percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| invalid("Invalid Athena URI encoding"))
}

fn invalid(message: &str) -> AthenaError {
    AthenaError::InvalidRequest(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue};
    use serde_json::json;

    fn request(method: Method, uri: &str, body: &'static str) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        if !body.is_empty() {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(REST_CONTENT_TYPE),
            );
        }
        ServiceRequest {
            method,
            uri: uri.parse().unwrap(),
            headers,
            body: Bytes::from_static(body.as_bytes()),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "athena-rest-test".into(),
        }
    }

    #[test]
    fn binds_rest_members_without_mutating_the_signed_request() {
        let original = request(
            Method::GET,
            "/query-executions/test%2Did/results?MaxResults=2&NextToken=a%2Bb%3D&QueryResultType=DATA_ROWS",
            "",
        );
        let (operation, body) = Protocol::Rest.decode(&original).unwrap();
        assert_eq!(operation, "GetQueryResults");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"QueryExecutionId":"test-id","MaxResults":2,"NextToken":"a+b=","QueryResultType":"DATA_ROWS"})
        );
        assert!(original.body.is_empty());
        assert!(original.uri.path().contains("%2D"));
    }

    #[test]
    fn rejects_malformed_bindings_and_body_overrides() {
        for request in [
            request(Method::PATCH, "/workgroups/one", r#"{"WorkGroup":"two"}"#),
            request(
                Method::GET,
                "/query-executions?MaxResults=1&Max%52esults=2",
                "",
            ),
            request(Method::GET, "/query-executions?MaxResults=no", ""),
            request(Method::GET, "/query-executions?NextToken=%x0", ""),
            request(Method::GET, "/query-executions?NextToken=%FF", ""),
            request(Method::GET, "/query-executions/id%2Fresults", ""),
            request(Method::GET, "/query-executions/id/results/extra", ""),
            request(
                Method::DELETE,
                "/workgroups/one?RecursiveDeleteOption=1",
                "",
            ),
        ] {
            assert!(matches!(
                Protocol::Rest.decode(&request),
                Err(AthenaError::InvalidRequest(_))
            ));
        }
    }
}
