//! CloudFormation resources for the native repository-free Amplify Hosting service.

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::Map;

use super::*;

pub(crate) const APP: &str = "AWS::Amplify::App";
pub(crate) const BRANCH: &str = "AWS::Amplify::Branch";
const SERVICE: &str = "amplify";
const APPS_PATH: &str = "/apps";

#[derive(Clone, Copy)]
pub(super) enum Resource {
    App,
    Branch,
}

impl Resource {
    fn member(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Branch => "branch",
        }
    }

    fn path(self, physical_id: &str) -> Result<String, CfnError> {
        let invalid = || CfnError::ResourceFailed("Invalid Amplify resource ARN".into());
        let (_, id) = physical_id.split_once(":apps/").ok_or_else(invalid)?;
        match self {
            Self::App if !id.is_empty() && !id.contains('/') => {
                Ok(format!("{APPS_PATH}/{}", path_label(id)))
            }
            Self::Branch => {
                let (app, branch) = id.split_once("/branches/").ok_or_else(invalid)?;
                Ok(format!("{}/{}", branches_path(app), path_label(branch)))
            }
            Self::App => Err(invalid()),
        }
    }

    fn resolve(self, response: &Value, logical_id: &str) -> Result<ResolvedResource, CfnError> {
        // Both AWS provider schemas declare Arn as the primary identifier.
        let fields: &[(&str, &str)] = match self {
            Self::App => &[
                ("appArn", "Arn"),
                ("appId", "AppId"),
                ("name", "AppName"),
                ("defaultDomain", "DefaultDomain"),
            ],
            Self::Branch => &[("branchArn", "Arn"), ("branchName", "BranchName")],
        };
        let response = &response[self.member()];
        let attributes = fields
            .iter()
            .map(|(wire, name)| {
                Ok((
                    (*name).into(),
                    required_response_string(response, wire, logical_id)?,
                ))
            })
            .collect::<Result<BTreeMap<String, String>, CfnError>>()?;
        Ok(ResolvedResource {
            ref_value: attributes.get("Arn").cloned().ok_or(CfnError::Internal)?,
            attributes,
        })
    }

    fn body(self, logical_id: &str, props: &Value) -> Result<Value, CfnError> {
        if let Self::App = self {
            required_property(props, "Name", logical_id)?;
        }
        let mut body = Map::new();
        for (property, value) in props.as_object().into_iter().flatten() {
            let field = match (self, property.as_str()) {
                (Self::App, "Name") => "name",
                (Self::App, "Platform") => "platform",
                (Self::App, "Repository") => "repository",
                (Self::Branch, "AppId") => continue,
                (Self::Branch, "BranchName") => "branchName",
                (Self::Branch, "Framework") => "framework",
                (Self::Branch, "Stage") => "stage",
                (Self::Branch, "EnableAutoBuild") => "enableAutoBuild",
                (_, "Description") => "description",
                (_, "EnvironmentVariables") => {
                    body.insert(
                        "environmentVariables".into(),
                        environment(logical_id, value)?,
                    );
                    continue;
                }
                (Self::App, "EnableBranchAutoDeletion")
                | (
                    Self::Branch,
                    "EnablePullRequestPreview" | "EnablePerformanceMode" | "EnableSkewProtection",
                ) if value.as_bool() == Some(false) => {
                    continue;
                }
                (_, "Tags") if value.as_array().is_some_and(Vec::is_empty) => continue,
                _ => {
                    return Err(CfnError::ResourceFailed(format!(
                        "{logical_id} Amplify property {property} is unsupported"
                    )));
                }
            };
            body.insert(field.into(), value.clone());
        }
        Ok(Value::Object(body))
    }
}

fn path_label(value: &str) -> impl std::fmt::Display + '_ {
    utf8_percent_encode(value, NON_ALPHANUMERIC)
}

fn branches_path(app: &str) -> String {
    format!("{APPS_PATH}/{}/branches", path_label(app))
}

fn environment(logical_id: &str, value: &Value) -> Result<Value, CfnError> {
    let invalid = || {
        CfnError::Validation(format!(
            "{logical_id} requires EnvironmentVariables entries with a unique Name and a string Value"
        ))
    };
    let variables = value.as_array().ok_or_else(invalid)?;
    let mut map = Map::new();
    for variable in variables {
        let pair = variable
            .as_object()
            .filter(|pair| pair.len() == 2)
            .ok_or_else(invalid)?;
        let name = pair
            .get("Name")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let value = pair
            .get("Value")
            .filter(|value| value.is_string())
            .ok_or_else(invalid)?;
        if map.insert(name.into(), value.clone()).is_some() {
            return Err(invalid());
        }
    }
    Ok(Value::Object(map))
}

impl Provisioner {
    pub(super) async fn create_amplify(
        &self,
        logical_id: &str,
        resource: Resource,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let mut body = resource.body(logical_id, props)?;
        let path = match resource {
            Resource::App => APPS_PATH.into(),
            Resource::Branch => {
                // A repository-free CloudFormation branch has no automatic builds.
                if props.get("EnableAutoBuild").is_none() {
                    body["enableAutoBuild"] = json!(false);
                }
                branches_path(&required_property(props, "AppId", logical_id)?)
            }
        };
        let response = self
            .call_json(SERVICE, Method::POST, &path, body, logical_id)
            .await?;
        resource.resolve(&response, logical_id)
    }

    pub(super) async fn update_amplify(
        &self,
        logical_id: &str,
        resource: Resource,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
        replacement: Replacement,
    ) -> Result<ResolvedResource, CfnError> {
        if matches!(resource, Resource::Branch)
            && previous.get("Stage").is_some() != props.get("Stage").is_some()
        {
            // UpdateBranch cannot restore the unset stage. The forward update
            // rejects the transition before dispatch, so the branch is unchanged.
            return match replacement {
                Replacement::Update(_) => Err(CfnError::ResourceFailed(format!(
                    "{logical_id} cannot add or remove Stage in an in-place Amplify branch update"
                ))),
                Replacement::Rollback => Ok(current.clone()),
            };
        }
        let mut body = resource.body(logical_id, props)?;
        reset_removed_property(
            &mut body,
            previous,
            props,
            "Description",
            "description",
            json!(""),
        );
        reset_removed_property(
            &mut body,
            previous,
            props,
            "EnvironmentVariables",
            "environmentVariables",
            json!({}),
        );
        if let Resource::Branch = resource {
            body.as_object_mut()
                .ok_or(CfnError::Internal)?
                .remove("branchName");
            reset_removed_property(
                &mut body,
                previous,
                props,
                "Framework",
                "framework",
                json!(""),
            );
        }
        let response = self
            .call_json(
                SERVICE,
                Method::POST,
                &resource.path(&current.ref_value)?,
                body,
                logical_id,
            )
            .await?;
        resource.resolve(&response, logical_id)
    }

    pub(super) async fn delete_amplify(
        &self,
        resource: Resource,
        physical_id: &str,
    ) -> Result<(), CfnError> {
        let (status, body) = self
            .call(
                SERVICE,
                Method::DELETE,
                &resource.path(physical_id)?,
                json_host(),
                Bytes::new(),
            )
            .await?;
        if status == http::StatusCode::NOT_FOUND.as_u16() {
            return Ok(());
        }
        provisioning_json_response(SERVICE, resource.member(), status, &body)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_arn_keeps_the_entire_name_in_one_path_segment() {
        let arn = "arn:aws:amplify:us-east-1:000000000000:apps/d123/branches/release/β?1#%2F";
        assert_eq!(
            Resource::Branch.path(arn).unwrap(),
            "/apps/d123/branches/release%2F%CE%B2%3F1%23%252F"
        );
        assert!(Resource::App.path(arn).is_err());
    }

    #[test]
    fn environment_variables_convert_to_the_wire_map_and_reject_duplicate_names() {
        let props = json!({
            "AppId": "d123",
            "BranchName": "main",
            "EnvironmentVariables": [{"Name": "STAGE", "Value": "prod"}],
        });
        assert_eq!(
            Resource::Branch.body("Branch", &props).unwrap(),
            json!({"branchName": "main", "environmentVariables": {"STAGE": "prod"}})
        );
        let mut duplicate = props;
        duplicate["EnvironmentVariables"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Name": "STAGE", "Value": "dev"}));
        assert!(Resource::Branch.body("Branch", &duplicate).is_err());
    }

    #[tokio::test]
    async fn rejected_stage_transition_rolls_back_without_calling_amplify() {
        let provisioner = Provisioner::new(Weak::new(), "us-east-1".into(), "000000000000".into());
        let current = ResolvedResource {
            ref_value: "arn:aws:amplify:us-east-1:000000000000:apps/d123/branches/main".into(),
            attributes: BTreeMap::new(),
        };
        let explicit = json!({"AppId": "d123", "BranchName": "main", "Stage": "PRODUCTION"});
        let implicit = json!({"AppId": "d123", "BranchName": "main"});
        for (before, after) in [(&explicit, &implicit), (&implicit, &explicit)] {
            let error = provisioner
                .update(
                    "Branch",
                    BRANCH,
                    &current,
                    before,
                    after,
                    Replacement::Update(ResourcePolicy::Delete),
                )
                .await
                .unwrap_err();
            assert!(matches!(error, CfnError::ResourceFailed(reason) if reason.contains("Stage")));
            let restored = provisioner
                .update(
                    "Branch",
                    BRANCH,
                    &current,
                    after,
                    before,
                    Replacement::Rollback,
                )
                .await
                .unwrap();
            assert_eq!(restored.ref_value, current.ref_value);
        }
    }
}
