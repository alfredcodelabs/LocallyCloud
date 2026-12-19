use super::*;
use std::sync::Arc;

fn setup() -> (Arc<ServiceRegistry>, Provisioner) {
    let registry = Arc::new(ServiceRegistry::new());
    locallycloud_ssm::register(&registry);
    let provisioner = Provisioner::new(
        Arc::downgrade(&registry),
        "us-east-1".into(),
        "111111111111".into(),
    );
    (registry, provisioner)
}

async fn get(p: &Provisioner, name: &str) -> Value {
    p.call_aws_json_11(
        "ssm",
        "AmazonSSM.GetParameter",
        json!({"Name":name}),
        "Parameter",
    )
    .await
    .unwrap()["Parameter"]
        .clone()
}

async fn snapshot(p: &Provisioner, name: &str) -> Value {
    let parameter = get(p, name).await;
    let metadata = p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.DescribeParameters",
            json!({"ParameterFilters":[{"Key":"Name","Values":[name]}]}),
            "Parameter",
        )
        .await
        .unwrap();
    let tags = p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.ListTagsForResource",
            json!({"ResourceType":"Parameter","ResourceId":name}),
            "Parameter",
        )
        .await
        .unwrap();
    json!({"Parameter":parameter,"Metadata":metadata["Parameters"][0],"Tags":tags["TagList"]})
}

#[tokio::test]
async fn parameter_lifecycle_uses_native_ssm_and_preserves_physical_identity() {
    let (_registry, p) = setup();
    let initial = json!({"Name":"/product/test/auth-tokens","Type":"String","Value":"fake-first","Description":"Authorizer config","Tags":{"team":"product","remove":"yes"}});
    let resource = p
        .provision(
            "AuthTokensParameter",
            "product-test",
            RESOURCE_TYPE,
            &initial,
        )
        .await
        .unwrap();
    assert_eq!(resource.ref_value, "/product/test/auth-tokens");
    assert_eq!(resource.attributes["Type"], "String");
    assert_eq!(resource.attributes["Value"], "fake-first");
    assert_eq!(
        resource.attributes["Arn"],
        "arn:aws:ssm:us-east-1:111111111111:parameter/product/test/auth-tokens"
    );
    assert_eq!(get(&p, &resource.ref_value).await["Value"], "fake-first");
    assert!(p
        .provision("Duplicate", "other", RESOURCE_TYPE, &initial)
        .await
        .is_err());
    let updated = json!({"Name":resource.ref_value,"Type":"String","Value":"fake-second","Tags":{"team":"payments","new":"yes"}});
    let changed = p
        .update(
            "AuthTokensParameter",
            RESOURCE_TYPE,
            &resource,
            &initial,
            &updated,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    assert_eq!(changed.ref_value, resource.ref_value);
    let actual = get(&p, &resource.ref_value).await;
    assert_eq!(actual["Value"], "fake-second");
    assert_eq!(actual["Version"], 2);
    let tags = p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.ListTagsForResource",
            json!({"ResourceType":"Parameter","ResourceId":resource.ref_value}),
            "Parameter",
        )
        .await
        .unwrap();
    assert_eq!(
        tags["TagList"],
        json!([{"Key":"new","Value":"yes"},{"Key":"team","Value":"payments"}])
    );
    p.delete_ssm_parameter(&resource.ref_value).await.unwrap();
    p.delete_ssm_parameter(&resource.ref_value).await.unwrap();
    assert!(p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.GetParameter",
            json!({"Name":resource.ref_value}),
            "Parameter"
        )
        .await
        .is_err());
}

#[test]
fn template_validation_rejects_missing_fields_secure_strings_and_unknown_properties() {
    for props in [
        json!({"Value":"fake"}),
        json!({"Type":"String"}),
        json!({"Type":"String","Value":""}),
        json!({"Type":"SecureString","Value":"fake"}),
        json!({"Type":"String","Value":"fake","Unknown":true}),
    ] {
        let template =
            json!({"Resources":{"AuthTokensParameter":{"Type":RESOURCE_TYPE,"Properties":props}}});
        assert!(crate::template::Template::parse(&template.to_string()).is_err());
    }
    assert!(crate::template::Template::parse(&json!({"Resources":{"AuthTokensParameter":{"Type":RESOURCE_TYPE,"Properties":{"Type":"String","Value":{"Ref":"Input"}}}}}).to_string()).is_ok());
}

#[tokio::test]
async fn unnamed_parameters_string_lists_and_replacement_use_native_contracts() {
    let (_registry, p) = setup();
    let initial = json!({"Type":"StringList","Value":"first, second","Tags":{"team":"product"}});
    let resource = p
        .provision("Parameter", "product-test", RESOURCE_TYPE, &initial)
        .await
        .unwrap();
    assert!(resource
        .ref_value
        .starts_with("cfn-product-test-parameter-"));
    let actual = get(&p, &resource.ref_value).await;
    assert_eq!(actual["Type"], "StringList");
    assert_eq!(actual["Value"], "first,second");
    assert_eq!(resource.attributes["Value"], "first,second");
    let renamed = json!({"Name":"/product/test/renamed","Type":"String","Value":"replacement"});
    let replacement = p
        .update(
            "Parameter",
            RESOURCE_TYPE,
            &resource,
            &initial,
            &renamed,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    assert_ne!(replacement.ref_value, resource.ref_value);
    assert_eq!(get(&p, &resource.ref_value).await["Value"], "first,second");
    assert!(super::super::defers_replacement(RESOURCE_TYPE));
    p.delete_ssm_parameter(&resource.ref_value).await.unwrap();
    assert_eq!(
        get(&p, &replacement.ref_value).await["Value"],
        "replacement"
    );
    p.delete_ssm_parameter(&replacement.ref_value)
        .await
        .unwrap();
}

#[tokio::test]
async fn invalid_updates_leave_value_version_and_tags_unchanged() {
    let (_registry, p) = setup();
    let initial = json!({"Name":"/product/test/auth-tokens","Type":"String","Value":"original","Tags":{"team":"product"}});
    let resource = p
        .ssm_parameter("Parameter", "test", &initial)
        .await
        .unwrap();
    for update in [
        json!({"Name":resource.ref_value,"Type":"SecureString","Value":"invalid"}),
        json!({"Name":resource.ref_value,"Type":"String","Value":"invalid","Tags":[{"Key":"wrong","Value":"shape"}]}),
        json!({"Name":resource.ref_value,"Type":"String","Value":"invalid","Tier":"Intelligent-Tiering"}),
    ] {
        assert!(p
            .update_ssm_parameter("Parameter", &resource, &initial, &update)
            .await
            .is_err());
        let actual = get(&p, &resource.ref_value).await;
        assert_eq!(actual["Value"], "original");
        assert_eq!(actual["Version"], 1);
        assert_eq!(
            snapshot(&p, &resource.ref_value).await["Tags"],
            json!([{"Key":"team","Value":"product"}])
        );
    }
}

#[tokio::test]
async fn tag_failures_compensate_creation_and_in_place_value_changes() {
    use locallycloud_core::handler::NativeHandler;
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailTagOnce {
        inner: Arc<dyn NativeHandler>,
        armed: AtomicBool,
    }
    #[async_trait::async_trait]
    impl NativeHandler for FailTagOnce {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            if request
                .headers
                .get("x-amz-target")
                .is_some_and(|target| target == "AmazonSSM.AddTagsToResource")
                && self.armed.swap(false, Ordering::SeqCst)
            {
                return http::Response::builder()
                    .status(500)
                    .body(axum::body::Body::from(
                        r#"{"__type":"InternalServerError","message":"synthetic tagging failure"}"#,
                    ))
                    .unwrap();
            }
            self.inner.handle(request).await
        }
    }
    let (registry, p) = setup();
    let wrapper = Arc::new(FailTagOnce {
        inner: registry.native_handler(&ServiceName::new("ssm")).unwrap(),
        armed: AtomicBool::new(true),
    });
    registry.register_native(
        ServiceName::new("ssm"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("AmazonSSM")),
        wrapper.clone(),
    );
    let initial = json!({"Name":"/product/test/compensated","Type":"String","Value":"original","Tags":{"team":"product","remove":"yes"}});
    assert!(p
        .ssm_parameter("Parameter", "test", &initial)
        .await
        .is_err());
    assert!(p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.GetParameter",
            json!({"Name":"/product/test/compensated"}),
            "Parameter"
        )
        .await
        .is_err());
    let resource = p
        .ssm_parameter("Parameter", "test", &initial)
        .await
        .unwrap();
    wrapper.armed.store(true, Ordering::SeqCst);
    let update = json!({"Name":resource.ref_value,"Type":"String","Value":"changed","Tier":"Advanced","Tags":{"team":"payments","new":"yes"}});
    assert!(p
        .update_ssm_parameter("Parameter", &resource, &initial, &update)
        .await
        .is_err());
    let unchanged = get(&p, &resource.ref_value).await;
    assert_eq!(unchanged["Value"], "original");
    assert_eq!(unchanged["Version"], 1);
    let metadata = p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.DescribeParameters",
            json!({"ParameterFilters":[{"Key":"Name","Values":[resource.ref_value]}]}),
            "Parameter",
        )
        .await
        .unwrap();
    assert_eq!(metadata["Parameters"][0]["Tier"], "Standard");
    let tags = p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.ListTagsForResource",
            json!({"ResourceType":"Parameter","ResourceId":resource.ref_value}),
            "Parameter",
        )
        .await
        .unwrap();
    assert_eq!(
        tags["TagList"],
        json!([{"Key":"remove","Value":"yes"},{"Key":"team","Value":"product"}])
    );
}

#[tokio::test]
async fn generated_names_do_not_inherit_ssm_reserved_stack_prefixes() {
    let (_registry, p) = setup();
    for stack in ["ssm-project", "aws-project"] {
        let resource = p
            .ssm_parameter(
                "Parameter",
                stack,
                &json!({"Type":"String","Value":"generated"}),
            )
            .await
            .unwrap();
        assert_eq!(get(&p, &resource.ref_value).await["Value"], "generated");
        p.delete_ssm_parameter(&resource.ref_value).await.unwrap();
    }
}

// CloudFormation permits Advanced, while Parameter Store forbids reverting Advanced to Standard.
// https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-advanced-parameters.html
#[tokio::test]
async fn advanced_creation_promotion_and_tag_only_updates_preserve_values_and_reject_downgrades() {
    let (_registry, p) = setup();
    let maximum_value = "é".repeat(4096);
    assert_eq!(maximum_value.len(), 8192);
    let created_props = json!({"Name":"/product/test/advanced-created","Type":"String","Value":maximum_value,"Tier":"Advanced"});
    let created = p
        .ssm_parameter("Created", "test", &created_props)
        .await
        .unwrap();
    let created_snapshot = snapshot(&p, &created.ref_value).await;
    assert_eq!(
        created_snapshot["Parameter"]["Value"]
            .as_str()
            .unwrap()
            .len(),
        8192
    );
    assert_eq!(created_snapshot["Metadata"]["Tier"], "Advanced");
    let too_large = json!({"Name":"/product/test/advanced-too-large","Type":"String","Value":"x".repeat(8193),"Tier":"Advanced"});
    assert!(p
        .ssm_parameter("TooLarge", "test", &too_large)
        .await
        .is_err());
    assert!(p
        .call_aws_json_11(
            "ssm",
            "AmazonSSM.GetParameter",
            json!({"Name":"/product/test/advanced-too-large"}),
            "Parameter"
        )
        .await
        .is_err());

    let initial = json!({"Name":"/product/test/promoted","Type":"String","Value":"original","Tags":{"team":"product"}});
    let resource = p.ssm_parameter("Promoted", "test", &initial).await.unwrap();
    let promoted_props = json!({"Name":resource.ref_value,"Type":"String","Value":"x".repeat(8192),"Tier":"Advanced","Tags":{"team":"payments"}});
    let promoted = p
        .update_ssm_parameter("Promoted", &resource, &initial, &promoted_props)
        .await
        .unwrap();
    assert_eq!(promoted.ref_value, resource.ref_value);
    assert_eq!(promoted.attributes["Arn"], resource.attributes["Arn"]);
    let promoted_snapshot = snapshot(&p, &resource.ref_value).await;
    assert_eq!(
        promoted_snapshot["Parameter"]["Value"]
            .as_str()
            .unwrap()
            .len(),
        8192
    );
    assert_eq!(promoted_snapshot["Parameter"]["Version"], 2);
    assert_eq!(promoted_snapshot["Metadata"]["Tier"], "Advanced");
    let mut tag_only = promoted_props.clone();
    tag_only["Tags"] = json!({"team":"payments","keep":"yes"});
    let tagged = p
        .update_ssm_parameter("Promoted", &promoted, &promoted_props, &tag_only)
        .await
        .unwrap();
    let unchanged = snapshot(&p, &resource.ref_value).await;
    assert_eq!(unchanged["Parameter"], promoted_snapshot["Parameter"]);
    assert_eq!(unchanged["Metadata"]["Tier"], "Advanced");
    assert_eq!(
        unchanged["Tags"],
        json!([{"Key":"keep","Value":"yes"},{"Key":"team","Value":"payments"}])
    );

    let mut downgrade = tag_only.clone();
    downgrade["Tier"] = "Standard".into();
    downgrade["Value"] = "rejected downgrade".into();
    downgrade["Tags"] = json!({"team":"wrong"});
    let mut oversize = tag_only.clone();
    oversize["Value"] = "x".repeat(8193).into();
    oversize["Tags"] = json!({"unexpected":"tag"});
    for rejected in [downgrade, oversize] {
        assert!(p
            .update_ssm_parameter("Promoted", &tagged, &tag_only, &rejected)
            .await
            .is_err());
        assert_eq!(snapshot(&p, &resource.ref_value).await, unchanged);
    }
    p.delete_ssm_parameter(&created.ref_value).await.unwrap();
    p.delete_ssm_parameter(&resource.ref_value).await.unwrap();
}
