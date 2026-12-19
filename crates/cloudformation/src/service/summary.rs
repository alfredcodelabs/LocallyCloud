//! Template response fields and resource identifiers from AWS responses and public schemas.
use super::*;

pub(super) fn render_template_summary(template: &Template, include_types: bool) -> String {
    let resources = template.resources();
    let params = template
        .parameter_declarations()
        .iter()
        .map(|(name, definition)| {
            let default = definition
                .get("Default")
                .map(|value| text_el("DefaultValue", &value_to_text(value)))
                .unwrap_or_default();
            let description = definition
                .get("Description")
                .and_then(Value::as_str)
                .map(|value| text_el("Description", value))
                .unwrap_or_default();
            let parameter_type = if include_types {
                definition
                    .get("Type")
                    .and_then(Value::as_str)
                    .map(|value| text_el("ParameterType", value))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            format!(
                "<member>{}{}{}{}<NoEcho>{}</NoEcho></member>",
                text_el("ParameterKey", name),
                parameter_type,
                description,
                default,
                parameter_no_echo(definition)
            )
        })
        .collect::<String>();
    let iam = resources
        .iter()
        .filter(|r| r.resource_type == "AWS::IAM::Role")
        .collect::<Vec<_>>();
    let capabilities = if iam.is_empty() {
        String::new()
    } else if iam.iter().any(|r| r.properties.get("RoleName").is_some()) {
        "<Capabilities><member>CAPABILITY_NAMED_IAM</member></Capabilities>".to_string()
    } else {
        "<Capabilities><member>CAPABILITY_IAM</member></Capabilities>".to_string()
    };
    let reason = if iam.is_empty() {
        String::new()
    } else {
        text_el(
            "CapabilitiesReason",
            &format!(
                "The following resource(s) require capabilities: [{}]",
                iam.iter()
                    .map(|r| r.resource_type.as_str())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    };
    let transforms = template
        .declared_transform()
        .map(|name| {
            format!(
                "<DeclaredTransforms><member>{}</member></DeclaredTransforms>",
                xml_escape(name)
            )
        })
        .unwrap_or_default();
    let description = template
        .description()
        .map(|value| text_el("Description", value))
        .unwrap_or_default();
    let types = if include_types {
        let mut grouped = BTreeMap::<&str, Vec<&str>>::new();
        for resource in &resources {
            grouped
                .entry(&resource.resource_type)
                .or_default()
                .push(&resource.logical_id);
        }
        let types = grouped
            .keys()
            .map(|kind| text_el("member", kind))
            .collect::<String>();
        let identifiers = grouped
            .into_iter()
            .map(|(kind, logical_ids)| {
                let logical_ids = logical_ids
                    .into_iter()
                    .map(|id| text_el("member", id))
                    .collect::<String>();
                let identifiers = resource_identifiers(kind)
                    .iter()
                    .map(|id| text_el("member", id))
                    .collect::<String>();
                let identifiers = if identifiers.is_empty() {
                    String::new()
                } else {
                    format!("<ResourceIdentifiers>{identifiers}</ResourceIdentifiers>")
                };
                format!(
                    "<member>{}<LogicalResourceIds>{logical_ids}</LogicalResourceIds>{identifiers}</member>",
                    text_el("ResourceType", kind)
                )
            })
            .collect::<String>();
        format!("<Version>2010-09-09</Version><ResourceTypes>{types}</ResourceTypes><ResourceIdentifierSummaries>{identifiers}</ResourceIdentifierSummaries>")
    } else {
        String::new()
    };
    format!(
        "{description}<Parameters>{params}</Parameters>{capabilities}{reason}{transforms}{types}"
    )
}

// The baseline was measured with GetTemplateSummary in us-east-1 on 2026-11-26.
// Later native types use the public schema provenance fixtures below.
fn resource_identifiers(kind: &str) -> &'static [&'static str] {
    match kind {
        crate::provision::amplify::APP | crate::provision::amplify::BRANCH => &["Arn"],
        crate::provision::amplifygen3::APP => &["AppArn", "AppName"],
        crate::provision::amplifygen3::ENVIRONMENT => {
            &["EnvironmentArn", "AppName,EnvironmentName"]
        }
        "AWS::CloudWatch::Alarm" => &["AlarmName"],
        "AWS::KMS::Alias" => &["AliasName"],
        "AWS::ApiGatewayV2::Api" => &["ApiId"],
        "AWS::ApiGatewayV2::Authorizer" => &["ApiId,AuthorizerId"],
        "AWS::ApiGatewayV2::Integration" => &["ApiId,IntegrationId"],
        "AWS::ApiGatewayV2::Route" => &["ApiId,RouteId"],
        "AWS::ApiGatewayV2::Stage" => &["ApiId,StageName"],
        "AWS::ApiGatewayV2::ApiMapping" => &["ApiMappingId,DomainName"],
        "AWS::SNS::Subscription" => &["Arn"],
        "AWS::Events::Rule" => &["Arn", "RuleName"],
        "AWS::Events::EventBusPolicy" => &["EventBusName,StatementId"],
        "AWS::StepFunctions::StateMachine" => &["Arn", "StateMachineName"],
        "AWS::EC2::VPCGatewayAttachment" => &["AttachmentType,VpcId"],
        "AWS::S3::BucketPolicy" => &["Bucket"],
        "AWS::S3::Bucket" => &["BucketName"],
        "AWS::Glue::Table" => &["CatalogId,DatabaseName,Name"],
        "AWS::ECS::Cluster" => &["ClusterName"],
        "AWS::Glue::Database" => &["DatabaseName"],
        "AWS::Athena::WorkGroup"
        | "AWS::SSM::Parameter"
        | "AWS::Events::Endpoint"
        | "AWS::S3::MultiRegionAccessPoint" => &["Name"],
        "AWS::S3::MultiRegionAccessPointPolicy" => &["MrapName"],
        "AWS::KinesisFirehose::DeliveryStream" => &["DeliveryStreamName"],
        "AWS::ApiGateway::Deployment" => &["DeploymentId,RestApiId"],
        "AWS::ApiGateway::DomainName" | "AWS::ApiGatewayV2::DomainName" => &["DomainName"],
        "AWS::ApiGateway::BasePathMapping" => &["DomainName,BasePath"],
        "AWS::SES::EmailIdentity" => &["EmailIdentity"],
        "AWS::Lambda::Version" => &["FunctionArn"],
        "AWS::Lambda::Function" => &["FunctionName"],
        "AWS::Lambda::LayerVersion" => &["LayerVersionArn"],
        "AWS::Lambda::LayerVersionPermission" => &["Id"],
        "AWS::Lambda::Permission" => &["FunctionName,Id"],
        "AWS::Lambda::EventInvokeConfig" => &["FunctionName,Qualifier"],
        "AWS::Route53::HealthCheck" => &["HealthCheckId"],
        "AWS::EC2::SecurityGroup"
        | "AWS::EC2::SecurityGroupEgress"
        | "AWS::EC2::SecurityGroupIngress"
        | "AWS::EC2::SubnetRouteTableAssociation"
        | "AWS::EC2::VPCEndpoint"
        | "AWS::Lambda::EventSourceMapping"
        | "AWS::Route53::HostedZone"
        | "AWS::SNS::TopicPolicy"
        | "AWS::SQS::QueuePolicy" => &["Id"],
        "AWS::EC2::InternetGateway" => &["InternetGatewayId"],
        "AWS::KMS::Key" => &["KeyId"],
        "AWS::ElasticLoadBalancingV2::Listener" => &["ListenerArn"],
        "AWS::ElasticLoadBalancingV2::LoadBalancer" => &["LoadBalancerArn"],
        "AWS::Logs::LogGroup" => &["LogGroupName"],
        "AWS::Logs::LogStream" => &["LogGroupName,LogStreamName"],
        "AWS::Logs::SubscriptionFilter" => &["FilterName,LogGroupName"],
        "AWS::Events::EventBus" | "AWS::Kinesis::Stream" | "AWS::Scheduler::Schedule" => &["Name"],
        "AWS::Pipes::Pipe" => &["Name", "Arn"],
        "AWS::Route53::RecordSet" => &["Name,HostedZoneId,Type,SetIdentifier"],
        "AWS::EC2::NatGateway" => &["NatGatewayId"],
        "AWS::EC2::EIP" => &["PublicIp,AllocationId"],
        "AWS::SQS::Queue" => &["QueueUrl"],
        "AWS::ApiGateway::RestApi" => &["RestApiId"],
        "AWS::ApiGateway::Authorizer" => &["RestApiId,AuthorizerId"],
        "AWS::ApiGateway::Resource" => &["RestApiId,ResourceId"],
        "AWS::ApiGateway::Method" => &["RestApiId,ResourceId,HttpMethod"],
        "AWS::IAM::Role" => &["RoleName"],
        "AWS::EC2::RouteTable" => &["RouteTableId"],
        "AWS::EC2::Route" => &["RouteTableId,CidrBlock"],
        "AWS::ECS::Service" => &["ServiceArn,Cluster"],
        "AWS::EC2::Subnet" => &["SubnetId"],
        "AWS::DynamoDB::Table" => &["TableName"],
        "AWS::DynamoDB::GlobalTable" => &["TableName", "Arn", "StreamArn"],
        "AWS::ElasticLoadBalancingV2::TargetGroup" => &["TargetGroupArn"],
        "AWS::ECS::TaskDefinition" => &["TaskDefinitionArn"],
        "AWS::SNS::Topic" => &["TopicArn"],
        "AWS::EC2::VPC" => &["VpcId"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_summary_matches_the_recorded_aws_identifiers_and_capabilities() {
        let oracle: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/aws-template-summary-20261126.json"
        ))
        .unwrap();
        let template = Template::parse(oracle["input"]["TemplateBody"].as_str().unwrap()).unwrap();
        let xml = render_template_summary(&template, true);
        assert!(xml.contains("<Version>2010-09-09</Version>"));
        assert!(xml.contains(&text_el(
            "CapabilitiesReason",
            oracle["response"]["CapabilitiesReason"].as_str().unwrap()
        )));
        let expected = oracle["response"]["ResourceIdentifierSummaries"]
            .as_array()
            .unwrap();
        for row in expected {
            let kind = row["ResourceType"].as_str().unwrap();
            let ids = row["LogicalResourceIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| text_el("member", id.as_str().unwrap()))
                .collect::<String>();
            let identifiers = row["ResourceIdentifiers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| text_el("member", id.as_str().unwrap()))
                .collect::<String>();
            assert!(xml.contains(&format!("<member>{}<LogicalResourceIds>{ids}</LogicalResourceIds><ResourceIdentifiers>{identifiers}</ResourceIdentifiers></member>",text_el("ResourceType", kind))), "{kind}");
        }
        assert_eq!(
            expected.len() + 15, // Additional resource identifiers have schema or observed coverage below.
            crate::provision::SUPPORTED_RESOURCE_TYPES.len()
        );
        assert!(!xml.contains("<DeclaredTransforms>"));
        let xml = render_template_summary(&template, false);
        assert!(!xml.contains("<Version>") && !xml.contains("<ResourceIdentifierSummaries>"));
    }

    #[test]
    fn summaries_group_logical_ids_by_resource_type_and_omit_empty_capabilities() {
        let template = Template::parse(r#"{"Resources":{"First":{"Type":"AWS::SQS::Queue"},"Second":{"Type":"AWS::SQS::Queue"}}}"#).unwrap();
        let xml = render_template_summary(&template, true);
        assert!(xml.contains("<ResourceTypes><member>AWS::SQS::Queue</member></ResourceTypes>"));
        assert!(xml.contains("<LogicalResourceIds><member>First</member><member>Second</member></LogicalResourceIds><ResourceIdentifiers><member>QueueUrl</member></ResourceIdentifiers>"));
        assert!(!xml.contains("<Capabilities>") && !xml.contains("<CapabilitiesReason>"));
    }

    #[test]
    fn event_bus_policy_identifiers_match_aws_get_template_summary() {
        // Observed using GetTemplateSummary in us-east-1 on 2026-12-17.
        let template =
            Template::parse(r#"{"Resources":{"Policy":{"Type":"AWS::Events::EventBusPolicy"}}}"#)
                .unwrap();
        let summary = render_template_summary(&template, true);
        assert!(summary.contains(
            "<ResourceIdentifiers><member>EventBusName,StatementId</member></ResourceIdentifiers>"
        ));
    }

    #[test]
    fn every_native_resource_has_measured_or_schema_identifiers() {
        for kind in crate::provision::SUPPORTED_RESOURCE_TYPES {
            assert!(!resource_identifiers(kind).is_empty(), "{kind}");
        }
    }

    #[test]
    fn additional_resource_identifiers_match_public_schemas() {
        for fixture in [
            include_str!("../../tests/fixtures/aws-amplify-app-identifiers.json"),
            include_str!("../../tests/fixtures/aws-amplify-branch-identifiers.json"),
            include_str!("../../tests/fixtures/aws-amplifygen3-app-identifiers.json"),
            include_str!("../../tests/fixtures/aws-amplifygen3-environment-identifiers.json"),
            include_str!("../../tests/fixtures/aws-sns-topicpolicy-identifiers.json"),
            include_str!("../../tests/fixtures/aws-logs-subscriptionfilter-identifiers.json"),
            include_str!("../../tests/fixtures/aws-events-endpoint-identifiers.json"),
            include_str!("../../tests/fixtures/aws-s3-multiregionaccesspoint-identifiers.json"),
            include_str!(
                "../../tests/fixtures/aws-s3-multiregionaccesspointpolicy-identifiers.json"
            ),
        ] {
            let schema: Value = serde_json::from_str(fixture).unwrap();
            let kind = schema["typeName"].as_str().unwrap();
            let identifiers: Vec<_> = std::iter::once(&schema["primaryIdentifier"])
                .chain(
                    schema["additionalIdentifiers"]
                        .as_array()
                        .into_iter()
                        .flatten(),
                )
                .map(|group| {
                    let mut fields: Vec<_> = group
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|field| {
                            field
                                .as_str()
                                .unwrap()
                                .strip_prefix("/properties/")
                                .unwrap()
                        })
                        .collect();
                    fields.sort_unstable();
                    fields.join(",")
                })
                .collect();
            assert_eq!(resource_identifiers(kind), identifiers);
            let template = Template::parse(
                &serde_json::json!({"Resources":{"Resource":{"Type":kind}}}).to_string(),
            )
            .unwrap();
            let members: String = identifiers
                .iter()
                .map(|identifier| text_el("member", identifier))
                .collect();
            assert!(render_template_summary(&template, true).contains(&format!(
                "<ResourceIdentifiers>{members}</ResourceIdentifiers>"
            )));
        }
    }

    #[test]
    fn v2_authorizer_identifiers_match_the_public_cloudformation_schema() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/aws-apigatewayv2-authorizer-identifiers.json"
        ))
        .unwrap();
        let kind = schema["typeName"].as_str().unwrap();
        assert!(crate::provision::is_supported_resource_type(kind));
        let mut fields = schema["primaryIdentifier"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().strip_prefix("/properties/").unwrap())
            .collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(resource_identifiers(kind), &[fields.join(",")]);
        let template =
            Template::parse(r#"{"Resources":{"Auth":{"Type":"AWS::ApiGatewayV2::Authorizer"}}}"#)
                .unwrap();
        assert!(render_template_summary(&template, true).contains(
            "<ResourceIdentifiers><member>ApiId,AuthorizerId</member></ResourceIdentifiers>"
        ));
    }

    #[test]
    fn athena_workgroup_identifiers_match_the_public_cloudformation_schema() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/aws-athena-workgroup-identifiers.json"
        ))
        .unwrap();
        let kind = schema["typeName"].as_str().unwrap();
        assert!(crate::provision::is_supported_resource_type(kind));
        let fields = schema["primaryIdentifier"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| {
                field
                    .as_str()
                    .unwrap()
                    .strip_prefix("/properties/")
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(resource_identifiers(kind), fields);
        let template = Template::parse(r#"{"Resources":{"Queries":{"Type":"AWS::Athena::WorkGroup","Properties":{"Name":"queries"}}}}"#).unwrap();
        let xml = render_template_summary(&template, true);
        assert!(xml.contains("<ResourceType>AWS::Athena::WorkGroup</ResourceType>"));
        assert!(xml.contains("<ResourceIdentifiers><member>Name</member></ResourceIdentifiers>"));
    }
    #[test]
    fn ssm_parameter_summary_uses_the_public_schema_identifier() {
        let schema: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/aws-ssm-parameter-identifiers.json"
        ))
        .unwrap();
        assert_eq!(
            schema["primaryIdentifier"],
            serde_json::json!(["/properties/Name"])
        );
        assert_eq!(
            resource_identifiers(schema["typeName"].as_str().unwrap()),
            &["Name"]
        );
        let template=Template::parse(r#"{"Resources":{"AuthTokensParameter":{"Type":"AWS::SSM::Parameter","Properties":{"Type":"String","Value":"fake"}}}}"#).unwrap();
        let xml = render_template_summary(&template, true);
        assert!(xml.contains("<ResourceType>AWS::SSM::Parameter</ResourceType>"));
        assert!(xml.contains("<ResourceIdentifiers><member>Name</member></ResourceIdentifiers>"));
    }

    #[test]
    fn lambda_layer_summaries_match_the_public_cloudformation_schemas() {
        for (kind, fixture) in [
            (
                "AWS::Lambda::LayerVersion",
                include_str!("../../tests/fixtures/aws-lambda-layerversion-identifiers.json"),
            ),
            (
                "AWS::Lambda::LayerVersionPermission",
                include_str!(
                    "../../tests/fixtures/aws-lambda-layerversionpermission-identifiers.json"
                ),
            ),
        ] {
            let schema: Value = serde_json::from_str(fixture).unwrap();
            assert_eq!(schema["typeName"], kind);
            assert!(crate::provision::is_supported_resource_type(kind));
            let identifiers = schema["primaryIdentifier"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| {
                    field
                        .as_str()
                        .unwrap()
                        .strip_prefix("/properties/")
                        .unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(resource_identifiers(kind), identifiers);
            let template = Template::parse(
                &serde_json::json!({"Resources":{"LayerResource":{"Type":kind}}}).to_string(),
            )
            .unwrap();
            let xml = render_template_summary(&template, true);
            let identifiers = identifiers
                .iter()
                .map(|id| text_el("member", id))
                .collect::<String>();
            assert!(xml.contains(&format!(
                "<member>{}<LogicalResourceIds><member>LayerResource</member></LogicalResourceIds><ResourceIdentifiers>{identifiers}</ResourceIdentifiers></member>",
                text_el("ResourceType", kind)
            )), "{kind}");
        }
    }
}
