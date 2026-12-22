//! Opaque EC2 launch user data.
use super::{Ec2Error, Input};
use base64::{engine::general_purpose::STANDARD, Engine as _};

pub(super) const PARAMETER: &str = "UserData";
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html
const MAX_RAW_BYTES: usize = 16 * 1024;
const MAX_ENCODED_BYTES: usize = MAX_RAW_BYTES.div_ceil(3) * 4;

pub(super) fn decode(input: &Input) -> Result<Option<Vec<u8>>, Ec2Error> {
    let Some(encoded) = input.one(PARAMETER)?.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let too_large = || {
        Ec2Error::new(
            "InvalidParameterValue",
            format!("{PARAMETER} must be at most {MAX_RAW_BYTES} bytes before Base64 encoding"),
        )
    };
    if encoded.len() > MAX_ENCODED_BYTES {
        return Err(too_large());
    }
    let data = STANDARD.decode(encoded).map_err(|_| {
        Ec2Error::new(
            "InvalidParameterValue",
            format!("{PARAMETER} must be valid Base64"),
        )
    })?;
    if data.len() > MAX_RAW_BYTES {
        return Err(too_large());
    }
    Ok(Some(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability_tests::TestDb;
    use crate::tests::{call, id, instance_network, mock_runtime};
    use crate::{Ec2Handler, LOCAL_IMAGE_HTTP_ID, LOCAL_IMAGE_HTTP_INSTANCE_TYPE};

    const ACCOUNT: &str = "111";
    const REGION: &str = "us-east-1";

    fn user_data_query(data: &[u8]) -> String {
        form_urlencoded::byte_serialize(STANDARD.encode(data).as_bytes()).collect()
    }

    async fn launch_query(handler: &Ec2Handler) -> String {
        let (_, subnet, _) = instance_network(handler).await;
        format!(
            "Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={LOCAL_IMAGE_HTTP_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}"
        )
    }

    #[tokio::test]
    async fn launch_user_data_survives_restore_and_obeys_idempotency() {
        let db = TestDb::new();
        let mut handler = db.handler(7).unwrap();
        handler.runtime = Some(mock_runtime(false).await);
        let launch = launch_query(&handler).await;

        let data = b"\0ecs\xff\n";
        let tokenized = format!("{launch}&ClientToken=data");
        let form = format!("{tokenized}&UserData={}", user_data_query(data));
        let (status, body) = call(&handler, ACCOUNT, REGION, &form).await;
        assert_eq!(status, 200, "{body}");
        let instance = id(&body, "instanceId");
        assert!(!body.contains(&STANDARD.encode(data)));
        let (status, replay) = call(&handler, ACCOUNT, REGION, &form).await;
        assert_eq!(status, 200, "{replay}");
        assert_eq!(id(&replay, "instanceId"), instance);

        let different = format!("{tokenized}&UserData={}", user_data_query(b"changed"));
        let (status, body) = call(&handler, ACCOUNT, REGION, &different).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>IdempotentParameterMismatch</Code>"));

        let empty_token = format!("{launch}&ClientToken=empty");
        let (status, absent) = call(&handler, ACCOUNT, REGION, &empty_token).await;
        assert_eq!(status, 200, "{absent}");
        let (status, empty) = call(
            &handler,
            ACCOUNT,
            REGION,
            &format!("{empty_token}&UserData="),
        )
        .await;
        assert_eq!(status, 200, "{empty}");
        assert_eq!(id(&absent, "instanceId"), id(&empty, "instanceId"));

        drop(handler);
        let restored = db.handler(7).unwrap();
        let describe =
            format!("Action=DescribeInstanceAttribute&InstanceId={instance}&Attribute=userData");
        let (status, body) = call(&restored, ACCOUNT, REGION, &describe).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(&format!(
            "<userData><value>{}</value></userData>",
            STANDARD.encode(data)
        )));
        let (status, body) = call(&restored, "222", REGION, &describe).await;
        assert_eq!(status, 400, "{body}");
        assert!(!body.contains(&STANDARD.encode(data)));
    }

    #[tokio::test]
    async fn invalid_user_data_creates_neither_instance_nor_network_interface() {
        let handler = Ec2Handler::with_instance_runtime(mock_runtime(false).await);
        let launch = launch_query(&handler).await;
        for value in [
            "not%20base64!".to_owned(),
            user_data_query(&vec![0; MAX_RAW_BYTES + 1]),
            user_data_query(&vec![0; MAX_RAW_BYTES + 3]),
        ] {
            let (status, body) = call(
                &handler,
                ACCOUNT,
                REGION,
                &format!("{launch}&UserData={value}&ClientToken=size-check"),
            )
            .await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("<Code>InvalidParameterValue</Code>"));
        }
        for (operation, element) in [
            ("DescribeInstances", "<instanceId>"),
            ("DescribeNetworkInterfaces", "<networkInterfaceId>"),
        ] {
            let (status, body) =
                call(&handler, ACCOUNT, REGION, &format!("Action={operation}")).await;
            assert_eq!(status, 200, "{body}");
            assert!(!body.contains(element), "{body}");
        }
        let (status, body) = call(
            &handler,
            ACCOUNT,
            REGION,
            &format!(
                "{launch}&UserData={}&ClientToken=size-check",
                user_data_query(&vec![0; MAX_RAW_BYTES])
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
}
