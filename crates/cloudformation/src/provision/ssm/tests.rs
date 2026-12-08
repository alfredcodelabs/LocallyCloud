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
        json!({"Name":resource.ref_value,"Type":"String","Value":"invalid","Tier":"Advanced"}),
    ] {
        assert!(p
            .update_ssm_parameter("Parameter", &resource, &initial, &update)
            .await
            .is_err());
        let actual = get(&p, &resource.ref_value).await;
        assert_eq!(actual["Value"], "original");
        assert_eq!(actual["Version"], 1);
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
    let update = json!({"Name":resource.ref_value,"Type":"String","Value":"changed","Tags":{"team":"payments","new":"yes"}});
    assert!(p
        .update_ssm_parameter("Parameter", &resource, &initial, &update)
        .await
        .is_err());
    assert_eq!(get(&p, &resource.ref_value).await["Value"], "original");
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
