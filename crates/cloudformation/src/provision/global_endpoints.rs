//! Provision global endpoints through the native owning APIs, including async failures.
use super::*;
const EVENTS: &str = "AWS::Events::Endpoint";
const MRAP: &str = "AWS::S3::MultiRegionAccessPoint";
const POLICY: &str = "AWS::S3::MultiRegionAccessPointPolicy";
const MAX_XML_BYTES: usize = 256 * 1024;
const MAX_EVENT_ENDPOINT_NAME: usize = 64;
const MAX_MRAP_NAME: usize = 50;
fn explicit_name(props: &Value) -> Result<Option<&str>, CfnError> {
    if !props.is_object() {
        return Err(CfnError::Validation(
            "Global endpoint Properties must be an object".into(),
        ));
    }
    match props.get("Name") {
        None => Ok(None),
        Some(Value::String(name)) if !name.is_empty() => Ok(Some(name)),
        _ => Err(CfnError::Validation(
            "Global endpoint Name must be a non-empty string".into(),
        )),
    }
}
fn field(xml: &str, name: &str) -> Result<String, CfnError> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut selected = false;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element)) => {
                selected = element.local_name().as_ref() == name
            }
            Ok(quick_xml::events::Event::Text(text)) if selected => {
                return quick_xml::escape::unescape(text.as_ref())
                    .map(|text| text.into_owned())
                    .map_err(|_| CfnError::Internal)
            }
            Ok(quick_xml::events::Event::End(_)) => selected = false,
            Ok(quick_xml::events::Event::Eof) => {
                return Err(CfnError::ResourceFailed(format!(
                    "Missing {name} in native control response"
                )))
            }
            Err(_) => return Err(CfnError::Internal),
            _ => {}
        }
    }
}
impl Provisioner {
    pub(super) async fn global_events_endpoint(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
        current: Option<&ResolvedResource>,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical,
            EVENTS,
            props,
            &[
                "Name",
                "Description",
                "RoutingConfig",
                "ReplicationConfig",
                "EventBuses",
                "RoleArn",
            ],
        )?;
        let name = explicit_name(props)?
            .map(str::to_owned)
            .or_else(|| current.map(|current| current.ref_value.clone()))
            .unwrap_or_else(|| generate_name(stack, logical, MAX_EVENT_ENDPOINT_NAME));
        let mut body = props
            .as_object()
            .cloned()
            .ok_or_else(|| CfnError::Validation("Endpoint Properties must be an object".into()))?;
        body.insert("Name".into(), json!(name));
        let body = Value::Object(body);
        let operation = if current.is_some() {
            "UpdateEndpoint"
        } else {
            "CreateEndpoint"
        };
        self.call_aws_json("events", &format!("AWSEvents.{operation}"), body, logical)
            .await?;
        let result = self
            .call_aws_json(
                "events",
                "AWSEvents.DescribeEndpoint",
                json!({"Name":name}),
                logical,
            )
            .await;
        let result = match result {
            Ok(value) => value,
            Err(error) if current.is_none() => {
                let cleanup = self.delete_global_events_endpoint(&name).await;
                return match cleanup {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(with_cleanup_failure(error, cleanup)),
                };
            }
            Err(error) => return Err(error),
        };
        let mut attributes = BTreeMap::new();
        for key in ["Arn", "EndpointId", "EndpointUrl", "State"] {
            let value = result
                .get(key)
                .and_then(Value::as_str)
                .ok_or(CfnError::Internal)?;
            attributes.insert(key.into(), value.into());
        }
        attributes.insert(
            "StateReason".into(),
            result
                .get("StateReason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
        );
        Ok(ResolvedResource {
            ref_value: name,
            attributes,
        })
    }
    pub(super) async fn delete_global_events_endpoint(&self, name: &str) -> Result<(), CfnError> {
        self.call_aws_json(
            "events",
            "AWSEvents.DeleteEndpoint",
            json!({"Name":name}),
            name,
        )
        .await
        .map(|_| ())
    }
    async fn mrap_call(
        &self,
        method: Method,
        path: &str,
        body: String,
    ) -> Result<String, CfnError> {
        let mut headers = path_host();
        headers.insert(
            "x-amz-account-id",
            HeaderValue::from_str(&self.account).map_err(|_| CfnError::Internal)?,
        );
        headers.insert("content-type", HeaderValue::from_static("application/xml"));
        let (status, body) = self.call("s3", method, path, headers, body.into()).await?;
        if !(200..300).contains(&status) {
            return Err(CfnError::ResourceFailed(format!(
                "Native S3 Control request failed ({status})"
            )));
        }
        if body.len() > MAX_XML_BYTES {
            return Err(CfnError::Internal);
        }
        String::from_utf8(body.to_vec()).map_err(|_| CfnError::Internal)
    }
    async fn mrap_mutation(
        &self,
        operation: &str,
        path: &str,
        details: String,
    ) -> Result<(), CfnError> {
        // Each lifecycle invocation has a distinct token. SDK retries use the same
        // operation record; rollback is a new invocation with different parameters.
        let token = uuid::Uuid::new_v4().simple().to_string();
        let xml=self.mrap_call(Method::POST,&format!("/v20180820/async-requests/mrap/{path}"),format!("<{operation}Request><ClientToken>{token}</ClientToken><Details>{details}</Details></{operation}Request>")).await?;
        let token = field(&xml, "RequestTokenARN")?;
        let status = self
            .mrap_call(
                Method::GET,
                &format!("/v20180820/async-requests/mrap/{}", enc(&token)),
                String::new(),
            )
            .await?;
        // The native MRAP commit finishes before acknowledgement. Never convert a
        // failed or unfinished operation into CREATE_COMPLETE.
        if field(&status, "RequestStatus")? != "SUCCEEDED" {
            return Err(CfnError::ResourceFailed(format!(
                "Native MRAP {operation} did not succeed"
            )));
        }
        Ok(())
    }
    async fn mrap_report(&self, name: &str) -> Result<String, CfnError> {
        self.mrap_call(
            Method::GET,
            &format!("/v20180820/mrap/instances/{}", enc(name)),
            String::new(),
        )
        .await
    }
    pub(super) async fn global_s3_endpoint(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical,
            MRAP,
            props,
            &["Name", "PublicAccessBlockConfiguration", "Regions"],
        )?;
        let name = explicit_name(props)?
            .map(str::to_owned)
            .unwrap_or_else(|| generate_name(stack, logical, MAX_MRAP_NAME).to_ascii_lowercase());
        let regions = props
            .get("Regions")
            .and_then(Value::as_array)
            .filter(|regions| !regions.is_empty())
            .ok_or_else(|| CfnError::Validation("MRAP Regions is required".into()))?;
        let mut members = String::new();
        for member in regions {
            ensure_known_properties(
                logical,
                "AWS::S3::MultiRegionAccessPoint.Region",
                member,
                &["Bucket", "BucketAccountId"],
            )?;
            let bucket = required_property(member, "Bucket", logical)?;
            members.push_str(&format!("<Region><Bucket>{}</Bucket>", xml_escape(&bucket)));
            if let Some(account) = member.get("BucketAccountId") {
                let account = account.as_str().ok_or_else(|| {
                    CfnError::Validation("BucketAccountId must be a string".into())
                })?;
                members.push_str(&format!(
                    "<BucketAccountId>{}</BucketAccountId>",
                    xml_escape(account)
                ));
            }
            members.push_str("</Region>");
        }
        let mut details = format!(
            "<Name>{}</Name><Regions>{members}</Regions>",
            xml_escape(&name)
        );
        if let Some(block) = props.get("PublicAccessBlockConfiguration") {
            details.push_str(&public_access_block_xml(
                logical,
                MRAP,
                "PublicAccessBlock",
                block,
            )?);
        }
        self.mrap_mutation("CreateMultiRegionAccessPoint", "create", details)
            .await?;
        let report = match self.mrap_report(&name).await {
            Ok(report) => report,
            Err(error) => {
                return match self.delete_global_s3_endpoint(&name).await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(with_cleanup_failure(error, cleanup)),
                };
            }
        };
        Ok(ResolvedResource {
            ref_value: name,
            attributes: BTreeMap::from([
                ("Alias".into(), field(&report, "Alias")?),
                ("CreatedAt".into(), field(&report, "CreatedAt")?),
            ]),
        })
    }
    pub(super) async fn delete_global_s3_endpoint(&self, name: &str) -> Result<(), CfnError> {
        self.mrap_mutation(
            "DeleteMultiRegionAccessPoint",
            "delete",
            format!("<Name>{}</Name>", xml_escape(name)),
        )
        .await
    }
    pub(super) async fn global_s3_policy(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(logical, POLICY, props, &["MrapName", "Policy"])?;
        let name = required_property(props, "MrapName", logical)?;
        let policy = props
            .get("Policy")
            .filter(|value| value.is_object())
            .ok_or_else(|| CfnError::Validation("MRAP Policy must be a JSON object".into()))?;
        self.mrap_mutation(
            "PutMultiRegionAccessPointPolicy",
            "put-policy",
            format!(
                "<Name>{}</Name><Policy>{}</Policy>",
                xml_escape(&name),
                xml_escape(&policy.to_string())
            ),
        )
        .await?;
        let status = self
            .mrap_call(
                Method::GET,
                &format!("/v20180820/mrap/instances/{}/policystatus", enc(&name)),
                String::new(),
            )
            .await?;
        let public = field(&status, "IsPublic")?;
        if !matches!(public.as_str(), "true" | "false") {
            return Err(CfnError::Internal);
        }
        Ok(ResolvedResource {
            ref_value: name,
            attributes: BTreeMap::from([("PolicyStatus.IsPublic".into(), public)]),
        })
    }
    pub(super) async fn delete_global_s3_policy(&self, name: &str) -> Result<(), CfnError> {
        let point = self.mrap_report(name).await?;
        let alias = field(&point, "Alias")?;
        let arn = format!("arn:aws:s3::{}:accesspoint/{alias}", self.account);
        let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":format!("arn:aws:iam::{}:root",self.account)},"Action":"s3:*","Resource":[arn,format!("{arn}/object/*")]}]});
        self.global_s3_policy(name, &json!({"MrapName":name,"Policy":policy}))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    async fn bucket(registry: &Arc<ServiceRegistry>, name: &str, location: &str) {
        let handler = registry.native_handler(&ServiceName::new("s3")).unwrap();
        let request = ServiceRequest {
            method: Method::PUT,
            uri: format!("/{name}").parse().unwrap(),
            headers: path_host(),
            body: location.to_string().into(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "cfn-endpoint-test".into(),
        };
        assert_eq!(handler.handle(request).await.status(), 200);
    }
    #[tokio::test]
    async fn mrap_lifecycle_uses_actual_alias_and_checks_async_failures_and_policy_reset() {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_iam_sts::register(&registry);
        locallycloud_s3::service::register(&registry);
        bucket(&registry, "east-member", "").await;
        bucket(&registry,"west-member","<CreateBucketConfiguration><LocationConstraint>us-west-2</LocationConstraint></CreateBucketConfiguration>").await;
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        assert!(
            provisioner
                .provision(
                    "MalformedName",
                    "stack",
                    MRAP,
                    &json!({"Name":false,"Regions":[{"Bucket":"east-member"}]})
                )
                .await
                .is_err(),
            "An invalid explicit Name must not generate and create a replacement name"
        );
        assert!(provisioner.provision("MalformedBlock","stack",MRAP,&json!({"Name":"malformed-block","Regions":[{"Bucket":"east-member"}],"PublicAccessBlockConfiguration":false})).await.is_err(),"An invalid access block must not silently use defaults");
        let props =
            json!({"Name":"geo","Regions":[{"Bucket":"east-member"},{"Bucket":"west-member"}]});
        let point = provisioner
            .provision("Global", "stack", MRAP, &props)
            .await
            .unwrap();
        assert_eq!(point.ref_value, "geo");
        let alias = &point.attributes["Alias"];
        assert!(alias.ends_with(".mrap"));
        let arn = format!("arn:aws:s3::000000000000:accesspoint/{alias}/object/*");
        let policy = json!({"MrapName":"geo","Policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"s3:GetObject","Resource":arn}]}});
        let policy_resource = provisioner
            .provision("Policy", "stack", POLICY, &policy)
            .await
            .unwrap();
        assert_eq!(policy_resource.ref_value, "geo");
        // AWS::S3::MultiRegionAccessPointPolicy exposes PolicyStatus.IsPublic.
        assert_eq!(policy_resource.attributes["PolicyStatus.IsPublic"], "false");
        provisioner
            .deprovision(POLICY, &policy_resource.ref_value, &policy)
            .await
            .unwrap();
        let saved = provisioner
            .mrap_call(
                Method::GET,
                "/v20180820/mrap/instances/geo/policy",
                String::new(),
            )
            .await
            .unwrap();
        assert!(saved.contains("s3:*"));
        let failed = json!({"Name":"missing","Regions":[{"Bucket":"absent-member"}]});
        assert!(provisioner
            .provision("Missing", "stack", MRAP, &failed)
            .await
            .is_err());
        assert!(provisioner.mrap_report("missing").await.is_err());
        provisioner
            .deprovision(MRAP, &point.ref_value, &props)
            .await
            .unwrap();
        assert!(provisioner.mrap_report("geo").await.is_err());
        assert!(provisioner
            .provision(
                "Unsupported",
                "stack",
                MRAP,
                &json!({"Name":"bad","Regions":[{"Bucket":"east-member"}],"Unknown":true})
            )
            .await
            .is_err());
        assert!(provisioner.mrap_report("bad").await.is_err());
    }
}
