//! Opaque EC2 launch user data.
use super::{Ec2Error, Input};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{de, Deserialize};
use std::fmt;

pub(super) const PARAMETER: &str = "UserData";
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html
const MAX_RAW_BYTES: usize = 16 * 1024;
const MAX_ENCODED_BYTES: usize = MAX_RAW_BYTES.div_ceil(3) * 4;
const ECS_CONFIG_PATH: &str = "/etc/ecs/ecs.config";
const ECS_CLUSTER_ASSIGNMENT: &str = "ECS_CLUSTER=";
const MAX_CLUSTER_NAME_BYTES: usize = 255;
const CLOUD_CONFIG_HEADER: &str = "#cloud-config";
const CLOUD_CONFIG_PLAINTEXT: &str = "text/plain";
// Limit expanded write_files entries, including entries expanded from YAML aliases.
const MAX_CLOUD_CONFIG_WRITES: usize = 128;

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

/// Read a literal ECS cluster from the supported EC2 bootstrap forms without executing UserData.
/// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/bootstrap_container_instance.html
pub fn ecs_cluster_from_user_data(data: &[u8]) -> Option<String> {
    if data.len() > MAX_RAW_BYTES {
        return None;
    }
    let text = std::str::from_utf8(data).ok()?;
    match text.lines().next()?.trim_end_matches([' ', '\t']) {
        CLOUD_CONFIG_HEADER => cluster_from_cloud_config(text),
        _ => cluster_from_script(text).map(str::to_owned),
    }
}

fn cluster_from_script(text: &str) -> Option<&str> {
    let mut lines = text.lines();
    let mut cluster = None;
    while let Some(line) = lines.next() {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with('#') || line == "mkdir -p /etc/ecs" {
            continue;
        }
        let (command, destination) = line.split_once(">>")?;
        if destination.trim_ascii() != ECS_CONFIG_PATH {
            return None;
        }
        let mut words = command.split_ascii_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some("echo"), Some(assignment), None) => {
                cluster = Some(cluster_name(quoted_word(assignment).unwrap_or(assignment))?);
            }
            (Some("cat"), Some(redirect), None) => {
                let delimiter = quoted_word(redirect.strip_prefix("<<")?)?;
                if delimiter.is_empty()
                    || !delimiter
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return None;
                }
                cluster = cluster_in_heredoc(&mut lines, delimiter)?.or(cluster);
            }
            _ => return None,
        }
    }
    cluster
}

#[derive(Deserialize)]
struct CloudConfig {
    #[serde(
        default,
        rename = "write_files",
        deserialize_with = "ecs_config_contents"
    )]
    ecs_config: String,
}

#[derive(Deserialize)]
struct CloudConfigWrite {
    path: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    defer: bool,
    encoding: Option<String>,
    source: Option<de::IgnoredAny>,
}

// https://docs.cloud-init.io/en/latest/reference/modules.html#write-files
fn ecs_config_contents<'de, D: de::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    struct WriteFiles;

    impl<'de> de::Visitor<'de> for WriteFiles {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a list of cloud-init file writes")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut sequence: A) -> Result<String, A::Error> {
            let mut contents = String::new();
            let mut remaining = MAX_CLOUD_CONFIG_WRITES;
            while let Some(file) = sequence.next_element::<CloudConfigWrite>()? {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| de::Error::custom("too many cloud-config file writes"))?;
                if file.path != ECS_CONFIG_PATH {
                    continue;
                }
                if file.defer
                    || file.source.is_some()
                    || file
                        .encoding
                        .as_deref()
                        .is_some_and(|encoding| encoding != CLOUD_CONFIG_PLAINTEXT)
                {
                    return Err(de::Error::custom(
                        "ECS configuration requires early plaintext file content",
                    ));
                }
                if !file.append {
                    contents.clear();
                }
                if file.content.len() > MAX_RAW_BYTES - contents.len() {
                    return Err(de::Error::custom(
                        "ECS configuration exceeds the UserData size limit",
                    ));
                }
                contents.push_str(&file.content);
            }
            Ok(contents)
        }
    }

    deserializer.deserialize_seq(WriteFiles)
}

fn cluster_from_cloud_config(text: &str) -> Option<String> {
    let config: CloudConfig = serde_yaml_ng::from_str(text).ok()?;
    let mut cluster = None;
    for line in config
        .ecs_config
        .lines()
        .filter(|line| line.starts_with(ECS_CLUSTER_ASSIGNMENT))
    {
        cluster = Some(cluster_name(line)?);
    }
    cluster.map(str::to_owned)
}

fn quoted_word(word: &str) -> Option<&str> {
    let quote = word
        .chars()
        .next()
        .filter(|&quote| matches!(quote, '\'' | '"'))?;
    word.strip_prefix(quote)?.strip_suffix(quote)
}

fn cluster_in_heredoc<'a>(
    lines: &mut std::str::Lines<'a>,
    delimiter: &str,
) -> Option<Option<&'a str>> {
    let mut cluster = None;
    for line in lines {
        if line == delimiter {
            return Some(cluster);
        }
        if line.starts_with(ECS_CLUSTER_ASSIGNMENT) {
            cluster = Some(cluster_name(line)?);
        }
    }
    None
}

fn cluster_name(assignment: &str) -> Option<&str> {
    let name = assignment.strip_prefix(ECS_CLUSTER_ASSIGNMENT)?;
    if name.is_empty()
        || name.len() > MAX_CLUSTER_NAME_BYTES
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durability_tests::TestDb;
    use crate::tests::{call, id, instance_network, mock_runtime};
    use crate::{Ec2Handler, LOCAL_IMAGE_HTTP_ID, TEST_INSTANCE_TYPE};

    const ACCOUNT: &str = "111";
    const REGION: &str = "us-east-1";

    fn user_data_query(data: &[u8]) -> String {
        form_urlencoded::byte_serialize(STANDARD.encode(data).as_bytes()).collect()
    }

    async fn launch_query(handler: &Ec2Handler) -> String {
        let (_, subnet, _) = instance_network(handler).await;
        format!(
            "Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}"
        )
    }

    #[test]
    fn ecs_bootstrap_reads_only_literal_cluster_assignments_to_the_agent_config() {
        for (script, cluster) in [
            (
                "#!/bin/bash\necho \"ECS_CLUSTER=workers-dev\" >> /etc/ecs/ecs.config\n",
                Some("workers-dev"),
            ),
            (
                "#!/bin/sh\nmkdir -p /etc/ecs\necho ECS_CLUSTER=workers_2 >>/etc/ecs/ecs.config\n",
                Some("workers_2"),
            ),
            (
                "cat <<'END' >> /etc/ecs/ecs.config\nECS_LOGLEVEL=debug\nECS_CLUSTER=workers\nEND\n",
                Some("workers"),
            ),
            (
                "echo 'ECS_CLUSTER=old' >> /etc/ecs/ecs.config\necho ECS_CLUSTER=new >> /etc/ecs/ecs.config",
                Some("new"),
            ),
            ("# echo ECS_CLUSTER=workers >> /etc/ecs/ecs.config", None),
            ("echo ECS_CLUSTER=workers >> /tmp/ecs.config", None),
            ("echo ECS_CLUSTER=workers >> /etc/ecs/ecs.config.old", None),
            ("echo ECS_CLUSTER=$CLUSTER >> /etc/ecs/ecs.config", None),
            (
                "if false; then\necho ECS_CLUSTER=workers >> /etc/ecs/ecs.config\nfi\n",
                None,
            ),
            (
                "cat <<'END' >> /tmp/setup\necho ECS_CLUSTER=workers >> /etc/ecs/ecs.config\nEND",
                None,
            ),
            (
                "cat <<'END' >> /etc/ecs/ecs.config\nECS_CLUSTER=workers",
                None,
            ),
            ("echo NOT_ECS_CLUSTER=workers >> /etc/ecs/ecs.config", None),
        ] {
            assert_eq!(ecs_cluster_from_user_data(script.as_bytes()).as_deref(), cluster, "{script}");
        }
        assert_eq!(ecs_cluster_from_user_data(b"\xff"), None);
        assert_eq!(ecs_cluster_from_user_data(&[b'#'; MAX_RAW_BYTES + 1]), None);
    }

    #[test]
    fn cloud_config_reads_the_effective_ecs_file() {
        let config = b"#cloud-config
packages: [curl]
runcmd:
  - [echo, ECS_CLUSTER=unrelated]
write_files:
  - path: /etc/other/ecs.config
    content: ECS_CLUSTER=wrong-path
  - path: /etc/ecs/ecs.config
    content: |
      ECS_CLUSTER=original
  - path: /etc/ecs/ecs.config
    encoding: text/plain
    content: |
      ECS_CLUSTER=compute-staging
  - path: /etc/ecs/ecs.config
    append: true
    content: |
      ECS_LOGLEVEL=debug
";
        assert_eq!(
            ecs_cluster_from_user_data(config).as_deref(),
            Some("compute-staging")
        );

        let overwritten = [
            config.as_slice(),
            b"  - path: /etc/ecs/ecs.config\n    content: ECS_LOGLEVEL=info\n",
        ]
        .concat();
        assert_eq!(ecs_cluster_from_user_data(&overwritten), None);

        let appended = [config.as_slice(), b"  - path: /etc/ecs/ecs.config\n    append: true\n    content: ECS_CLUSTER=compute-canary\n"].concat();
        assert_eq!(
            ecs_cluster_from_user_data(&appended).as_deref(),
            Some("compute-canary")
        );
    }

    #[test]
    fn cloud_config_leaves_unsupported_or_unrelated_writes_opaque() {
        for doc in [
            "#cloud-config\nruncmd: ['echo ECS_CLUSTER=unrelated']\n",
            "#cloud-config\nwrite_files: [{path: /tmp/ecs.config, content: ECS_CLUSTER=unrelated}]\n",
            "#cloud-config\nwrite_files: [{path: /etc/ecs/ecs.config, content: ECS_CLUSTER=workers, encoding: b64}]\n",
            "#cloud-config\nwrite_files: [{path: /etc/ecs/ecs.config, content: ECS_CLUSTER=workers, defer: true}]\n",
            "#cloud-config\nwrite_files: [{path: /etc/ecs/ecs.config, content: ECS_CLUSTER=workers, source: {uri: https://example.test/config}}]\n",
            "#cloud-config\nwrite_files: [\n",
            "#cloud-config\nwrite_files: [{path: /etc/ecs/ecs.config, content: ECS_CLUSTER=$CLUSTER}]\n",
        ] {
            assert_eq!(ecs_cluster_from_user_data(doc.as_bytes()), None, "{doc}");
        }

        let mut references = String::from("#cloud-config\nwrite_files:\n  - &write {path: /etc/ecs/ecs.config, content: ECS_CLUSTER=workers}\n");
        references.push_str(&"  - *write\n".repeat(MAX_CLOUD_CONFIG_WRITES));
        assert_eq!(ecs_cluster_from_user_data(references.as_bytes()), None);
    }

    #[tokio::test]
    async fn instance_started_hook_runs_only_on_a_new_running_boot() {
        use std::sync::atomic::Ordering;

        let db = TestDb::new();
        let mut handler = db.handler(7).unwrap();
        let runtime = mock_runtime(false).await;
        handler.runtime = Some(runtime.clone());
        let launch = format!("{}&ClientToken=bootstrap", launch_query(&handler).await);
        let (status, body) = call(&handler, ACCOUNT, REGION, &launch).await;
        assert_eq!(status, 200, "{body}");
        let instance = id(&body, "instanceId");
        assert_eq!(
            runtime.committed_boots.lock().unwrap().as_slice(),
            std::slice::from_ref(&instance)
        );

        assert_eq!(call(&handler, ACCOUNT, REGION, &launch).await.0, 200);
        assert_eq!(
            runtime.committed_boots.lock().unwrap().as_slice(),
            std::slice::from_ref(&instance)
        );

        let stop = format!("Action=StopInstances&InstanceId.1={instance}");
        assert_eq!(call(&handler, ACCOUNT, REGION, &stop).await.0, 200);
        let start = format!("Action=StartInstances&InstanceId.1={instance}");
        runtime.fail_start.store(true, Ordering::SeqCst);
        assert_eq!(call(&handler, ACCOUNT, REGION, &start).await.0, 500);
        assert_eq!(
            runtime.committed_boots.lock().unwrap().as_slice(),
            std::slice::from_ref(&instance)
        );

        runtime.fail_start.store(false, Ordering::SeqCst);
        let (status, body) = call(&handler, ACCOUNT, REGION, &start).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            *runtime.committed_boots.lock().unwrap(),
            [instance.clone(), instance]
        );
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
