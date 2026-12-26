//! Command-line parsing. Configuration comes from environment variables; arguments only
//! select what the process does, so help and version never open state or start services.

use locallycloud_dynamodb::migration::MigrationPolicy;

pub const USAGE: &str = "\
Usage: locallycloud [COMMAND]

Run the LocallyCloud local AWS emulator on one endpoint (default https://aws.localhost:4566).

Commands:
  up                      Start the server in the foreground (also the default)
  down                    Stop the server using the configured state database
  account bootstrap       Provision the configured account credentials offline
  migrate-s3-encryption   Encrypt S3 object bodies stored by an earlier version, then exit
  recover-ec2-orphan <INSTANCE_ID> <BUNDLE>   Recover a selected legacy EC2 guest offline
  migrate-dynamodb --dry-run  Inspect native DynamoDB migration blockers
  migrate-dynamodb --apply    Verify and migrate supported native DynamoDB state offline
    --normalize-legacy-aes256  Explicitly replace legacy AES256 SSE metadata with the
                               default-owned descriptor; SQLCipher encrypts storage, no KMS migration
  runtime <COMMAND>      Install and manage only the Lambda runtimes you use
  pricing status|update [--region REGION]   Show or refresh the local AWS price catalog
  cost estimate|report|optimize [--stack STACK] [--days 1..90] [--region REGION]
    [--profile PROFILE] [--multiplier 1..10000]   Estimate repeats the selected workload
  component <COMMAND>    Install optional native service components

Options:
  -h, --help              Print this help and exit
  -V, --version           Print the version and exit

Configuration uses environment variables. LOCALLYCLOUD_KMS_MASTER_KEY (base64 of
32 bytes) is required to start the server or migrate. See `man locallycloud` and
https://locallycloud.zentostudio.com";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    FinOps(crate::finops_cli::Options),
    AccountBootstrap,
    Serve,
    Stop,
    OciSetupGate(String),
    EcsRootfs(
        crate::ecs_runtime::delegated::Operation,
        Option<std::path::PathBuf>,
    ),
    MigrateS3Encryption,
    RecoverEc2Orphan(String, std::path::PathBuf),
    InspectDynamoDbMigration,
    ApplyDynamoDbMigration(MigrationPolicy),
    Help,
    Version,
    Runtime(crate::runtime_manager::Options),
    Component(crate::component_manager::Options),
}

pub fn parse(arguments: &[String]) -> Result<Command, String> {
    match arguments {
        [group, rest @ ..] if group == "recover-ec2-orphan" => match rest {
            [id, bundle] => Ok(Command::RecoverEc2Orphan(id.clone(), bundle.into())),
            _ => Err(
                "recover-ec2-orphan requires an instance ID and the exact legacy bundle path"
                    .into(),
            ),
        },
        [group, rest @ ..] if matches!(group.as_str(), "cost" | "pricing") => {
            crate::finops_cli::parse(group, rest).map(Command::FinOps)
        }
        [group, action] if group == "account" && action == "bootstrap" => {
            Ok(Command::AccountBootstrap)
        }
        [group, rest @ ..] if group == "migrate-dynamodb" => match rest {
            [flag] if flag == "--dry-run" => Ok(Command::InspectDynamoDbMigration),
            [flag] if flag == "--apply" => {
                Ok(Command::ApplyDynamoDbMigration(MigrationPolicy::Preserve))
            }
            [first, second]
                if matches!(
                    (first.as_str(), second.as_str()),
                    ("--apply", "--normalize-legacy-aes256")
                        | ("--normalize-legacy-aes256", "--apply")
                ) =>
            {
                Ok(Command::ApplyDynamoDbMigration(
                    MigrationPolicy::NormalizeLegacyAes256,
                ))
            }
            _ => Err("migrate-dynamodb requires exactly one of --dry-run or --apply".into()),
        },
        [group, rest @ ..] if group == "component" => {
            crate::component_manager::parse(rest).map(Command::Component)
        }
        [group, rest @ ..] if group == "runtime" => {
            crate::runtime_manager::parse(rest).map(Command::Runtime)
        }
        [] => Ok(Command::Serve),
        [single] => match single.as_str() {
            "-h" | "--help" => Ok(Command::Help),
            "-V" | "--version" => Ok(Command::Version),
            "up" => Ok(Command::Serve),
            "down" => Ok(Command::Stop),
            "migrate-s3-encryption" => Ok(Command::MigrateS3Encryption),
            other => Err(format!("unknown argument: {other}")),
        },
        [flag, address]
            if flag == "--internal-oci-setup-gate"
                && locallycloud_compute::youki::is_setup_address(address) =>
        {
            Ok(Command::OciSetupGate(address.clone()))
        }
        [flag, operation, rest @ ..] if flag == crate::ecs_runtime::delegated::HELPER => {
            use crate::ecs_runtime::delegated::Operation;
            match (Operation::parse(operation), rest) {
                (Some(Operation::Probe), []) => Ok(Command::EcsRootfs(Operation::Probe, None)),
                (Some(op @ (Operation::Unpack | Operation::Trust | Operation::Remove)), [root]) => {
                    Ok(Command::EcsRootfs(op, Some(root.into())))
                }
                _ => Err("invalid ECS rootfs worker arguments".into()),
            }
        }
        [first, ..] => Err(format!("unexpected arguments after {first}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, Command, MigrationPolicy};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn known_commands_and_flags_parse() {
        assert_eq!(parse(&args(&[])), Ok(Command::Serve));
        assert_eq!(parse(&args(&["up"])), Ok(Command::Serve));
        assert_eq!(parse(&args(&["down"])), Ok(Command::Stop));
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["-h"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(parse(&args(&["-V"])), Ok(Command::Version));
        assert_eq!(
            parse(&args(&["migrate-s3-encryption"])),
            Ok(Command::MigrateS3Encryption)
        );
    }

    #[test]
    fn unknown_or_extra_arguments_are_rejected() {
        assert!(parse(&args(&["migrate-s3-encription"])).is_err());
        assert!(parse(&args(&["--port", "4567"])).is_err());
        assert!(parse(&args(&["migrate-s3-encryption", "extra"])).is_err());
    }
    #[test]
    fn legacy_ec2_recovery_requires_an_explicit_instance_and_bundle() {
        let command = "recover-ec2-orphan";
        let id = "i-12345678901234567";
        let bundle = "/cache/locallycloud/oci/locallycloud-i-12345678901234567-1234";
        assert!(parse(&args(&[command])).is_err());
        assert!(parse(&args(&[command, id])).is_err());
        assert!(parse(&args(&[command, id, bundle, "extra"])).is_err());
        assert_eq!(
            parse(&args(&[command, id, bundle])),
            Ok(Command::RecoverEc2Orphan(id.into(), bundle.into()))
        );
    }

    #[test]
    fn dynamodb_migration_requires_explicit_mode() {
        assert_eq!(
            parse(&args(&["migrate-dynamodb", "--dry-run"])),
            Ok(Command::InspectDynamoDbMigration)
        );
        assert_eq!(
            parse(&args(&["migrate-dynamodb", "--apply"])),
            Ok(Command::ApplyDynamoDbMigration(MigrationPolicy::Preserve))
        );
        for flags in [
            ["--apply", "--normalize-legacy-aes256"],
            ["--normalize-legacy-aes256", "--apply"],
        ] {
            assert_eq!(
                parse(&args(&["migrate-dynamodb", flags[0], flags[1]])),
                Ok(Command::ApplyDynamoDbMigration(
                    MigrationPolicy::NormalizeLegacyAes256
                ))
            );
        }
        for values in [
            vec!["migrate-dynamodb"],
            vec!["migrate-dynamodb", "--dry-run", "--apply"],
            vec!["migrate-dynamodb", "--normalize-legacy-aes256"],
            vec!["migrate-dynamodb", "--dry-run", "--normalize-legacy-aes256"],
        ] {
            assert!(parse(&args(&values)).is_err());
        }
    }
}
