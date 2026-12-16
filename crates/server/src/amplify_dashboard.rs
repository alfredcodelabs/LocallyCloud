//! Read-only projections for the Amplify console. App and branch records may
//! contain credentials or environment variables, so never forward raw records.
use axum::response::{IntoResponse, Response};
use serde_json::Value;

const MAX_RESPONSE: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum View {
    Apps,
    Branches,
    Jobs,
    Job,
    Gen3Apps,
    Environments,
    Deployments,
    Deployment,
}

impl View {
    pub(crate) fn parse(service: &str, path: &str) -> Option<(Self, http::Uri)> {
        if path.len() > 8192 || !path.starts_with("/apps") {
            return None;
        }
        let uri = path.parse::<http::Uri>().ok()?;
        let parts = uri.path().split('/').collect::<Vec<_>>();
        if parts
            .iter()
            .skip(1)
            .any(|part| part.is_empty() || matches!(*part, "." | ".."))
        {
            return None;
        }
        let view = match (service, parts.as_slice()) {
            ("amplify", ["", "apps"]) => Self::Apps,
            ("amplify", ["", "apps", _, "branches"]) => Self::Branches,
            ("amplify", ["", "apps", _, "branches", _, "jobs"]) => Self::Jobs,
            ("amplify", ["", "apps", _, "branches", _, "jobs", _]) => Self::Job,
            ("amplifygen3", ["", "apps"]) => Self::Gen3Apps,
            ("amplifygen3", ["", "apps", _, "environments"]) => Self::Environments,
            ("amplifygen3", ["", "apps", _, "environments", _, "deployments"]) => Self::Deployments,
            ("amplifygen3", ["", "apps", _, "environments", _, "deployments", _]) => {
                Self::Deployment
            }
            _ => return None,
        };
        if let Some(query) = uri.query() {
            let token = query.strip_prefix("nextToken=")?;
            if matches!(view, Self::Job | Self::Deployment)
                || token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return None;
            }
        }
        Some((view, uri))
    }

    fn project(self, mut body: Value) -> Option<Value> {
        const DEPLOYMENT: &[&str] = &[
            "DeploymentId",
            "Status",
            "CreatedAt",
            "StartedAt",
            "EndedAt",
            "DomainName",
            "StatusReason",
            "StatusReasonCode",
        ];
        match self {
            Self::Job => {
                let steps = body.get_mut("job")?.get_mut("steps")?.as_array_mut()?;
                for step in steps.iter_mut() {
                    select(
                        step,
                        &[
                            "stepName",
                            "status",
                            "startTime",
                            "endTime",
                            "statusReason",
                            "context",
                        ],
                    )?;
                }
                return Some(serde_json::json!({"steps":steps}));
            }
            Self::Deployment => {
                let migration = body.pointer_mut("/Steps/Migration").map(Value::take);
                select(&mut body, DEPLOYMENT)?;
                if let Some(mut step) = migration {
                    select(&mut step, &["Status", "StartedAt", "EndedAt"])?;
                    body["migration"] = step;
                }
                return Some(body);
            }
            _ => {}
        }
        let (key, fields, next): (&str, &[&str], &str) = match self {
            Self::Apps => (
                "apps",
                &["appId", "name", "platform", "updateTime"],
                "nextToken",
            ),
            Self::Branches => (
                "branches",
                &["branchName", "stage", "updateTime"],
                "nextToken",
            ),
            Self::Jobs => (
                "jobSummaries",
                &["jobId", "status", "startTime", "endTime"],
                "nextToken",
            ),
            Self::Gen3Apps => ("Apps", &["AppName", "CreatedAt", "UpdatedAt"], "NextToken"),
            Self::Environments => (
                "Environments",
                &["EnvironmentName", "Type", "CreatedAt", "UpdatedAt"],
                "NextToken",
            ),
            Self::Deployments => ("Deployments", DEPLOYMENT, "NextToken"),
            Self::Job | Self::Deployment => return None,
        };
        let mut entries = body.get_mut(key)?.take();
        for item in entries.as_array_mut()? {
            select(item, fields)?;
        }
        Some(
            serde_json::json!({"items":entries, "nextToken":body.get(next).and_then(Value::as_str)}),
        )
    }

    pub(crate) async fn response(self, response: Response) -> Response {
        if !response.status().is_success() {
            return response;
        }
        let data = axum::body::to_bytes(response.into_body(), MAX_RESPONSE)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .and_then(|body| self.project(body));
        match data {
            Some(value) => axum::Json(value).into_response(),
            None => (
                http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({"message":"Invalid Amplify response"})),
            )
                .into_response(),
        }
    }
}

fn select(item: &mut Value, fields: &[&str]) -> Option<()> {
    item.as_object_mut()?.retain(|key, value| {
        fields.contains(&key.as_str()) && !value.is_object() && !value.is_array()
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_expected_lists_and_deployment_details_are_readable() {
        for path in [
            "/apps",
            "/apps/d1/branches?nextToken=A_B-1",
            "/apps/d1/branches/feature%2F42/jobs/1",
        ] {
            assert!(View::parse("amplify", path).is_some());
        }
        for path in [
            "/apps/d1",
            "/apps/d1/branches/main/deployments",
            "/apps?nextToken=x&extra=1",
            "/apps/d1/branches/../jobs",
            "//remote/apps",
        ] {
            assert!(View::parse("amplify", path).is_none());
        }
        assert!(View::parse(
            "amplifygen3",
            "/apps/site/environments/preview/deployments/123"
        )
        .is_some());
        assert!(View::parse(
            "amplifygen3",
            "/apps/site/environments/preview/branches/api-keys"
        )
        .is_none());
        assert!(View::parse("amplifygen3", "/source-uploads/123").is_none());
    }

    #[test]
    fn expose_only_dashboard_fields() {
        let app = json!({"apps":[{"name":"site","appId":"d1","environmentVariables":{"key":"private"},"basicAuthCredentials":"private"}],"nextToken":"next"});
        assert_eq!(
            View::Apps.project(app),
            Some(json!({"items":[{"name":"site","appId":"d1"}],"nextToken":"next"}))
        );
        let details = json!({"DeploymentId":"abc","SourceConfig":{"token":"private"},"Steps":{"Migration":{"Status":"SUCCEEDED","AppliedMigrationNames":["private"]}}});
        assert_eq!(
            View::Deployment.project(details),
            Some(json!({"DeploymentId":"abc","migration":{"Status":"SUCCEEDED"}}))
        );
    }
}
