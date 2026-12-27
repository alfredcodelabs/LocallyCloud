//! Account/region isolation without shared-subnet grants.
//!
//! Shared subnets require Organizations and RAM, not a lookup across account stores:
//! https://docs.aws.amazon.com/vpc/latest/userguide/vpc-share-prerequisites.html
//! https://docs.aws.amazon.com/vpc/latest/userguide/vpc-share-limitations.html
use super::tests::{call, id};
use super::*;

const OWNER: &str = "111111111111";
const REGION: &str = "us-east-1";

struct Fixture {
    root: std::path::PathBuf,
    database: Arc<StateDb>,
}

impl Fixture {
    async fn new() -> Self {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("ec2-multi-account-{}", Uuid::new_v4()));
        let (root, database) = tokio::task::spawn_blocking(move || {
            StateDb::private_dir(&root).unwrap();
            let database = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
            (root, database)
        })
        .await
        .unwrap();
        Self { root, database }
    }

    async fn handler(&self) -> Ec2Handler {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            let persistence =
                Arc::new(Persistence::new(database, StateCipher::with_key(&[7; 32])).unwrap());
            let handler = Ec2Handler {
                persistence: Some(persistence.clone()),
                ..Ec2Handler::default()
            };
            persistence.restore(&handler).unwrap();
            handler
        })
        .await
        .unwrap()
    }

    async fn rows(&self) -> i64 {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database
                .connection()
                .unwrap()
                .query_row("SELECT count(*) FROM ec2_records", [], |row| row.get(0))
                .unwrap()
        })
        .await
        .unwrap()
    }

    async fn execute(&self, sql: &'static str) {
        let database = self.database.clone();
        tokio::task::spawn_blocking(move || {
            database.connection().unwrap().execute_batch(sql).unwrap();
        })
        .await
        .unwrap();
    }

    async fn cleanup(self) {
        drop(self.database);
        tokio::fs::remove_dir_all(self.root).await.unwrap();
    }
}

struct Topology {
    vpc: String,
    subnet: String,
    group: String,
    eni: String,
}

async fn ok(handler: &Ec2Handler, account: &str, form: &str) -> String {
    let (status, body) = call(handler, account, REGION, form).await;
    assert_eq!(status, 200, "{form}: {body}");
    body
}

async fn topology(handler: &Ec2Handler, account: &str) -> Topology {
    let vpc = ok(
        handler,
        account,
        "Action=CreateVpc&CidrBlock=10.90.0.0%2F16",
    )
    .await;
    assert!(vpc.contains(&format!("<ownerId>{account}</ownerId>")));
    let vpc = id(&vpc, "vpcId");
    let subnet = ok(
        handler,
        account,
        &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.90.1.0%2F24"),
    )
    .await;
    assert!(subnet.contains(&format!("<ownerId>{account}</ownerId>")));
    let subnet = id(&subnet, "subnetId");
    let group = id(
        &ok(
            handler,
            account,
            &format!(
                "Action=CreateSecurityGroup&VpcId={vpc}&GroupName=shared-name&GroupDescription=app"
            ),
        )
        .await,
        "groupId",
    );
    let eni_request = format!("Action=CreateNetworkInterface&SubnetId={subnet}&SecurityGroupId.1={group}&PrivateIpAddress=10.90.1.10&ClientToken=same-token");
    let eni = ok(handler, account, &eni_request).await;
    assert!(eni.contains(&format!("<ownerId>{account}</ownerId>")));
    assert_eq!(ok(handler, account, &eni_request).await, eni);
    let eni = id(&eni, "networkInterfaceId");
    Topology {
        vpc,
        subnet,
        group,
        eni,
    }
}

fn foreign_mutations(topology: &Topology) -> Vec<(String, &'static str)> {
    let Topology {
        vpc,
        subnet,
        group,
        eni,
    } = topology;
    vec![
        (format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.90.2.0%2F24"), "InvalidVpcID.NotFound"),
        (format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=foreign&GroupDescription=foreign"), "InvalidVpcID.NotFound"),
        (format!("Action=CreateNetworkInterface&SubnetId={subnet}&SecurityGroupId.1={group}&ClientToken=foreign-token"), "InvalidSubnetID.NotFound"),
        (format!("Action=DeleteVpc&VpcId={vpc}"), "InvalidVpcID.NotFound"),
        (format!("Action=DeleteSubnet&SubnetId={subnet}"), "InvalidSubnetID.NotFound"),
        (format!("Action=DeleteSecurityGroup&GroupId={group}"), "InvalidGroup.NotFound"),
        (format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}"), "InvalidNetworkInterfaceID.NotFound"),
        (format!("Action=AuthorizeSecurityGroupIngress&GroupId={group}&IpProtocol=tcp&FromPort=80&ToPort=80&CidrIp=0.0.0.0%2F0"), "InvalidGroup.NotFound"),
        (format!("Action=RevokeSecurityGroupIngress&GroupId={group}&IpProtocol=tcp&FromPort=80&ToPort=80&CidrIp=0.0.0.0%2F0"), "InvalidGroup.NotFound"),
        (format!("Action=AuthorizeSecurityGroupEgress&GroupId={group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=80&IpPermissions.1.ToPort=80&IpPermissions.1.IpRanges.1.CidrIp=0.0.0.0%2F0"), "InvalidGroup.NotFound"),
        (format!("Action=RevokeSecurityGroupEgress&GroupId={group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=80&IpPermissions.1.ToPort=80&IpPermissions.1.IpRanges.1.CidrIp=0.0.0.0%2F0"), "InvalidGroup.NotFound"),
        (format!("Action=ModifyVpcAttribute&VpcId={vpc}&EnableDnsSupport.Value=false"), "InvalidVpcID.NotFound"),
    ]
}

#[tokio::test]
async fn rejected_foreign_primitive_mutations_create_no_scope_or_persistent_rows() {
    let fixture = Fixture::new().await;
    let handler = fixture.handler().await;
    let owned = topology(&handler, OWNER).await;
    let initial_rows = fixture.rows().await;
    assert!(initial_rows > 0);
    for (account, region) in [("222222222222", REGION), (OWNER, "us-west-2")] {
        for (form, expected_code) in foreign_mutations(&owned) {
            let (status, body) = call(&handler, account, region, &form).await;
            assert_eq!(status, 400, "{form}: {body}");
            assert!(
                body.contains(&format!("<Code>{expected_code}</Code>")),
                "{form}: {body}"
            );
            assert!(
                !handler
                    .scopes
                    .lock()
                    .unwrap()
                    .contains_key(&(account.into(), region.into())),
                "Rejected {form} created a scope"
            );
            assert_eq!(
                fixture.rows().await,
                initial_rows,
                "Rejected {form} persisted state"
            );
        }
    }
    assert!(handler.vpc_exists(OWNER, REGION, &owned.vpc));
    assert!(ok(
        &handler,
        OWNER,
        &format!(
            "Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={}",
            owned.eni
        )
    )
    .await
    .contains("10.90.1.10"));
    drop(handler);
    let restored = fixture.handler().await;
    assert_eq!(restored.scopes.lock().unwrap().len(), 1);
    assert!(restored.vpc_exists(OWNER, REGION, &owned.vpc));
    assert_eq!(fixture.rows().await, initial_rows);
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn three_accounts_keep_same_names_addresses_and_tokens_independent_after_restart() {
    let fixture = Fixture::new().await;
    let handler = fixture.handler().await;
    let mut accounts = Vec::new();
    for account in [OWNER, "222222222222", "333333333333"] {
        accounts.push((account, topology(&handler, account).await));
    }
    let rows = fixture.rows().await;
    drop(handler);
    let restored = fixture.handler().await;
    for (account, own) in &accounts {
        let listed = ok(&restored, account, "Action=DescribeVpcs").await;
        assert!(listed.contains(&own.vpc));
        assert!(listed.contains(&format!("<ownerId>{account}</ownerId>")));
        for (other_account, foreign) in &accounts {
            if other_account == account {
                continue;
            }
            assert!(!listed.contains(&foreign.vpc));
            for (form, expected_code) in foreign_mutations(foreign) {
                let (status, body) = call(&restored, account, REGION, &form).await;
                assert_eq!(status, 400, "{form}: {body}");
                assert!(
                    body.contains(&format!("<Code>{expected_code}</Code>")),
                    "{form}: {body}"
                );
            }
        }
        let eni_request = format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}&PrivateIpAddress=10.90.1.10&ClientToken=same-token", own.subnet, own.group);
        assert_eq!(
            id(
                &ok(&restored, account, &eni_request).await,
                "networkInterfaceId"
            ),
            own.eni
        );
        let default_eni = ok(
            &restored,
            account,
            &format!(
                "Action=CreateNetworkInterface&SubnetId={}&PrivateIpAddress=10.90.1.11",
                own.subnet
            ),
        )
        .await;
        assert!(default_eni.contains(&format!("<ownerId>{account}</ownerId>")));
        let default_group = restored
            .default_security_group_id(account, REGION, &own.vpc)
            .unwrap();
        assert!(default_eni.contains(&default_group));
    }
    assert!(fixture.rows().await > rows);
    drop(restored);
    fixture.cleanup().await;
}

async fn remaining_foreign_mutations(
    handler: &Ec2Handler,
    owned: &Topology,
) -> Vec<(String, &'static str)> {
    let Topology {
        vpc, subnet, eni, ..
    } = owned;
    let table = id(
        &ok(
            handler,
            OWNER,
            &format!("Action=CreateRouteTable&VpcId={vpc}&ClientToken=owner-route"),
        )
        .await,
        "routeTableId",
    );
    let association = id(
        &ok(
            handler,
            OWNER,
            &format!("Action=AssociateRouteTable&RouteTableId={table}&SubnetId={subnet}"),
        )
        .await,
        "associationId",
    );
    let gateway = id(
        &ok(handler, OWNER, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    ok(
        handler,
        OWNER,
        &format!("Action=AttachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"),
    )
    .await;
    let address = id(
        &ok(handler, OWNER, "Action=AllocateAddress&Domain=vpc").await,
        "allocationId",
    );
    let nat = id(&ok(handler, OWNER, &format!("Action=CreateNatGateway&SubnetId={subnet}&AllocationId={address}&ClientToken=owner-nat")).await,"natGatewayId");
    let endpoint = id(&ok(handler, OWNER, &format!("Action=CreateVpcEndpoint&VpcId={vpc}&VpcEndpointType=Gateway&ServiceName=com.amazonaws.us-east-1.s3&RouteTableId.1={table}&ClientToken=owner-endpoint")).await,"vpcEndpointId");
    vec![
        (format!("Action=CreateRouteTable&VpcId={vpc}&ClientToken=owner-route"), "InvalidVpcID.NotFound"),
        (format!("Action=DeleteRouteTable&RouteTableId={table}"), "InvalidRouteTableID.NotFound"),
        (format!("Action=CreateRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0&NetworkInterfaceId={eni}"), "InvalidRouteTableID.NotFound"),
        (format!("Action=DeleteRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0"), "InvalidRouteTableID.NotFound"),
        (format!("Action=AssociateRouteTable&RouteTableId={table}&SubnetId={subnet}"), "InvalidSubnetID.NotFound"),
        (format!("Action=DisassociateRouteTable&AssociationId={association}"), "InvalidAssociationID.NotFound"),
        (format!("Action=AttachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"), "InvalidVpcID.NotFound"),
        (format!("Action=DetachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"), "InvalidInternetGatewayID.NotFound"),
        (format!("Action=DeleteInternetGateway&InternetGatewayId={gateway}"), "InvalidInternetGatewayID.NotFound"),
        (format!("Action=ReleaseAddress&AllocationId={address}"), "InvalidAllocationID.NotFound"),
        (format!("Action=CreateNatGateway&SubnetId={subnet}&AllocationId={address}&ClientToken=owner-nat"), "InvalidSubnetID.NotFound"),
        (format!("Action=CreateNatGateway&AvailabilityMode=regional&VpcId={vpc}"), "InvalidVpcID.NotFound"),
        (format!("Action=DeleteNatGateway&NatGatewayId={nat}"), "NatGatewayNotFound"),
        (format!("Action=CreateVpcEndpoint&VpcId={vpc}&VpcEndpointType=Gateway&ServiceName=com.amazonaws.us-east-1.s3&RouteTableId.1={table}&ClientToken=owner-endpoint"), "InvalidVpcID.NotFound"),
        (format!("Action=DeleteVpcEndpoints&VpcEndpointId.1={endpoint}"), "InvalidVpcEndpoint.NotFound"),
        (format!("Action=ModifyVpcEndpoint&VpcEndpointId={endpoint}&ResetPolicy=true"), "InvalidVpcEndpointId.NotFound"),
        (format!("Action=CreateNatGateway&AvailabilityMode=regional&VpcId={vpc}&SubnetId={subnet}"), "InvalidParameterCombination"),
        (format!("Action=CreateNatGateway&VpcId={vpc}&SubnetId={subnet}&AllocationId={address}"), "InvalidParameterCombination"),
        ("Action=CreateNatGateway&AvailabilityMode=regional".into(), "MissingParameter"),
        ("Action=CreateNatGateway".into(), "MissingParameter"),
    ]
}

#[tokio::test]
async fn all_existing_resource_mutations_reject_foreign_scopes_before_side_effects() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let runtime = super::tests::mock_runtime(false).await;
    handler.runtime = Some(runtime.clone());
    let owned = topology(&handler, OWNER).await;
    let mut mutations = foreign_mutations(&owned);
    mutations.extend(remaining_foreign_mutations(&handler, &owned).await);
    let instance = id(&ok(&handler, OWNER, &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken=owner-instance",owned.subnet, owned.group)).await,"instanceId");
    mutations.extend([
        (format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken=owner-instance", owned.subnet,owned.group), "InvalidSubnetID.NotFound"),
        (format!("Action=TerminateInstances&InstanceId.1={instance}"), "InvalidInstanceID.NotFound"),
        (format!("Action=StartInstances&InstanceId.1={instance}"), "InvalidInstanceID.NotFound"),
    ]);
    let initial_rows = fixture.rows().await;
    let initial_starts = runtime.starts.load(std::sync::atomic::Ordering::SeqCst);
    for (account, region) in [("222222222222", REGION), (OWNER, "us-west-2")] {
        for (form, expected_code) in &mutations {
            let form = form.replace(
                "com.amazonaws.us-east-1.",
                &format!("com.amazonaws.{region}."),
            );
            let (status, body) = call(&handler, account, region, &form).await;
            // Bulk endpoint deletion reports an unresolved ID within a successful response.
            let (expected_status, code_tag) = if *expected_code == "InvalidVpcEndpoint.NotFound" {
                assert!(body.contains("<unsuccessful><item>"), "{form}: {body}");
                (200, "code")
            } else {
                (400, "Code")
            };
            assert_eq!(status, expected_status, "{form}: {body}");
            assert!(
                body.contains(&format!("<{code_tag}>{expected_code}</{code_tag}>")),
                "{form}: {body}"
            );
            assert!(
                !handler
                    .scopes
                    .lock()
                    .unwrap()
                    .contains_key(&(account.into(), region.into())),
                "Rejected {form} created a scope"
            );
            assert_eq!(
                fixture.rows().await,
                initial_rows,
                "Rejected {form} persisted state"
            );
        }
    }
    assert_eq!(
        runtime.starts.load(std::sync::atomic::Ordering::SeqCst),
        initial_starts
    );
    assert!(runtime.has_running_instances());
    assert!(ok(
        &handler,
        OWNER,
        &format!("Action=DescribeInstances&InstanceId.1={instance}")
    )
    .await
    .contains("<name>running</name>"));
    drop(handler);
    let restored = fixture.handler().await;
    assert_eq!(restored.scopes.lock().unwrap().len(), 1);
    assert_eq!(fixture.rows().await, initial_rows);
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn failed_first_resource_commit_does_not_create_an_account_scope() {
    let fixture = Fixture::new().await;
    let handler = fixture.handler().await;
    fixture.execute("CREATE TRIGGER reject_account_creation BEFORE INSERT ON ec2_records BEGIN SELECT RAISE(FAIL,'synthetic creation failure'); END;").await;
    for form in [
        "Action=CreateVpc&CidrBlock=10.90.0.0%2F16",
        "Action=CreateInternetGateway",
        "Action=AllocateAddress&Domain=vpc",
    ] {
        let (status, body) = call(&handler, OWNER, REGION, form).await;
        assert_eq!(status, 500, "{form}: {body}");
        assert!(body.contains("<Code>InternalError</Code>"));
        assert!(
            handler.scopes.lock().unwrap().is_empty(),
            "Failed {form} created a scope"
        );
        assert_eq!(fixture.rows().await, 0);
    }
    fixture
        .execute("DROP TRIGGER reject_account_creation;")
        .await;
    topology(&handler, OWNER).await;
    assert!(fixture.rows().await > 0);
    drop(handler);
    fixture.cleanup().await;
}

async fn zonal_nat(handler: &Ec2Handler, account: &str, subnet: &str) -> Ipv4Addr {
    let address = id(
        &ok(handler, account, "Action=AllocateAddress&Domain=vpc").await,
        "allocationId",
    );
    let nat = ok(
        handler,
        account,
        &format!("Action=CreateNatGateway&SubnetId={subnet}&AllocationId={address}"),
    )
    .await;
    id(&nat, "privateIp").parse().unwrap()
}

// Every native producer must reserve from the same scoped address space.
// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateNetworkInterface.html
#[tokio::test]
async fn nat_and_all_eni_producers_share_occupied_addresses_without_cross_account_conflicts() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    handler.runtime = Some(super::tests::mock_runtime(false).await);
    let mut tasks = Vec::new();
    let mut owned = Vec::new();
    for (account, nat_first) in [
        (OWNER, true),
        ("222222222222", true),
        ("333333333333", false),
    ] {
        let network = topology(&handler, account).await;
        let first_nat = if nat_first {
            let ip = zonal_nat(&handler, account, &network.subnet).await;
            assert_eq!(ip, "10.90.1.4".parse::<Ipv4Addr>().unwrap());
            let rows = fixture.rows().await;
            let before = {
                let state = handler.scopes.lock().unwrap();
                let scope = &state[&(account.into(), REGION.into())];
                (
                    scope.network_interfaces.len(),
                    scope.task_networks.len(),
                    scope.eni_tokens.len(),
                )
            };
            let (status, body) = call(&handler, account, REGION, &format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}&PrivateIpAddress={ip}&ClientToken=must-not-be-reserved", network.subnet, network.group)).await;
            assert_eq!(status, 400, "{body}");
            assert!(body.contains("<Code>InvalidIPAddress.InUse</Code>"));
            assert_eq!(fixture.rows().await, rows);
            let after = {
                let state = handler.scopes.lock().unwrap();
                let scope = &state[&(account.into(), REGION.into())];
                (
                    scope.network_interfaces.len(),
                    scope.task_networks.len(),
                    scope.eni_tokens.len(),
                )
            };
            assert_eq!(after, before);
            Some(ip)
        } else {
            None
        };
        let automatic = ok(
            &handler,
            account,
            &format!(
                "Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}",
                network.subnet, network.group
            ),
        )
        .await;
        let automatic_ip: Ipv4Addr = id(&automatic, "privateIpAddress").parse().unwrap();
        assert_eq!(
            automatic_ip,
            if nat_first { "10.90.1.5" } else { "10.90.1.4" }
                .parse::<Ipv4Addr>()
                .unwrap()
        );
        let task = handler
            .reserve_task_network(
                account,
                REGION,
                &network.subnet,
                std::slice::from_ref(&network.group),
                "address-test",
            )
            .unwrap();
        assert_eq!(
            task.private_ip,
            if nat_first { "10.90.1.6" } else { "10.90.1.5" }
                .parse::<Ipv4Addr>()
                .unwrap()
        );
        let instance = ok(&handler, account, &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}", network.subnet, network.group)).await;
        let instance_ip: Ipv4Addr = id(&instance, "privateIpAddress").parse().unwrap();
        assert_eq!(
            instance_ip,
            if nat_first { "10.90.1.7" } else { "10.90.1.6" }
                .parse::<Ipv4Addr>()
                .unwrap()
        );
        let nat_ip = match first_nat {
            Some(ip) => ip,
            None => zonal_nat(&handler, account, &network.subnet).await,
        };
        assert_ne!(nat_ip, automatic_ip);
        assert_ne!(nat_ip, task.private_ip);
        assert_ne!(nat_ip, instance_ip);
        if !nat_first {
            assert_eq!(nat_ip, "10.90.1.7".parse::<Ipv4Addr>().unwrap());
        }
        tasks.push(task);
        owned.push((account, network, nat_ip));
    }
    let (_, network, nat_ip) = &owned[0];
    let endpoint = ok(&handler, OWNER, &format!("Action=CreateVpcEndpoint&VpcId={}&VpcEndpointType=Interface&ServiceName=com.amazonaws.us-east-1.ssm&SubnetId.1={}&SecurityGroupId.1={}&PrivateDnsEnabled=false", network.vpc, network.subnet, network.group)).await;
    let endpoint_id = id(&endpoint, "vpcEndpointId");
    let second_subnet = id(
        &ok(
            &handler,
            OWNER,
            &format!(
                "Action=CreateSubnet&VpcId={}&CidrBlock=10.90.2.0%2F24&AvailabilityZone=us-east-1b",
                network.vpc
            ),
        )
        .await,
        "subnetId",
    );
    let second_nat = zonal_nat(&handler, OWNER, &second_subnet).await;
    let alb = handler
        .alb_network_lease(
            OWNER,
            REGION,
            &[network.subnet.clone(), second_subnet.clone()],
            std::slice::from_ref(&network.group),
        )
        .unwrap();
    for source in &alb.source_networks {
        assert_ne!(
            source.private_ip,
            if source.subnet_id == network.subnet {
                *nat_ip
            } else {
                second_nat
            }
        );
    }
    {
        let state = handler.scopes.lock().unwrap();
        let scope = &state[&(OWNER.into(), REGION.into())];
        let endpoint = &scope.vpc_endpoints[&endpoint_id];
        for eni_id in &endpoint.network_interface_ids {
            assert_ne!(scope.network_interfaces[eni_id].private_ip, *nat_ip);
        }
        for subnet in [&network.subnet, &second_subnet] {
            let addresses: Vec<_> = scope.occupied_private_ips(subnet).collect();
            let unique: std::collections::HashSet<_> = addresses.iter().collect();
            assert_eq!(addresses.len(), unique.len());
        }
    }
    drop(alb);
    drop(tasks);
    drop(handler);
    let restored = fixture.handler().await;
    for (account, network, nat_ip) in &owned {
        let state = restored.scopes.lock().unwrap();
        let scope = &state[&((*account).into(), REGION.into())];
        let addresses: Vec<_> = scope.occupied_private_ips(&network.subnet).collect();
        assert!(addresses.contains(nat_ip));
        assert_eq!(
            addresses.len(),
            addresses
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );
    }
    drop(restored);
    fixture.cleanup().await;
}

const PARTICIPANT: &str = "222222222222";
const OTHER: &str = "333333333333";

#[derive(Default)]
struct Grants(std::sync::RwLock<Vec<(String, String)>>);
impl locallycloud_core::integration::sharing::ResourceSharingApi for Grants {
    fn is_shared(
        &self,
        arn: &str,
        owner: &str,
        participant: &str,
    ) -> Result<bool, locallycloud_core::integration::sharing::SharingError> {
        Ok(arn.contains(&format!(":{owner}:"))
            && self
                .0
                .read()
                .unwrap()
                .contains(&(arn.into(), participant.into())))
    }
    fn shared_resources(
        &self,
        participant: &str,
        region: &str,
        resource_type: &str,
    ) -> Result<
        Vec<locallycloud_core::integration::sharing::SharedResource>,
        locallycloud_core::integration::sharing::SharingError,
    > {
        assert_eq!(resource_type, "ec2:Subnet");
        Ok(self
            .0
            .read()
            .unwrap()
            .iter()
            .filter(|(arn, account)| account == participant && arn.contains(&format!(":{region}:")))
            .map(
                |(arn, _)| locallycloud_core::integration::sharing::SharedResource {
                    arn: arn.clone(),
                    owner_account_id: arn.split(':').nth(4).unwrap().into(),
                },
            )
            .collect())
    }
}
fn install_sharing(handler: &mut Ec2Handler) -> (Arc<ServiceRegistry>, Arc<Grants>) {
    let registry = Arc::new(ServiceRegistry::new());
    let grants = Arc::new(Grants::default());
    registry.register_native_with_resource_sharing_api(
        ServiceName::new("ram"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(Ec2Handler::default()),
        grants.clone(),
    );
    handler.registry = Some(Arc::downgrade(&registry));
    (registry, grants)
}
fn grant(grants: &Grants, subnet: &str, participant: &str) {
    grants.0.write().unwrap().push((
        format!("arn:aws:ec2:{REGION}:{OWNER}:subnet/{subnet}"),
        participant.into(),
    ));
}
async fn tenant_group(handler: &Ec2Handler, account: &str, vpc: &str) -> String {
    id(&ok(handler, account, &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=shared-name&GroupDescription=participant&TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.1.Key=secret&TagSpecification.1.Tag.1.Value=tenant-value")).await, "groupId")
}

#[tokio::test]
async fn shared_topology_has_owner_metadata_isolated_resources_and_atomic_addresses() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut handler);
    let network = topology(&handler, OWNER).await;
    grant(&grants, &network.subnet, PARTICIPANT);
    grant(&grants, &network.subnet, OTHER);
    let b = tenant_group(&handler, PARTICIPANT, &network.vpc).await;
    let c = tenant_group(&handler, OTHER, &network.vpc).await;
    assert_ne!(b, c);
    let own_tags = ok(&handler, PARTICIPANT, "Action=DescribeSecurityGroups").await;
    assert!(own_tags.contains("tenant-value"));
    assert!(!own_tags.contains(&c));
    let owner_view = ok(
        &handler,
        OWNER,
        &format!("Action=DescribeSecurityGroups&GroupId.1={b}"),
    )
    .await;
    assert!(owner_view.contains(&format!("<ownerId>{PARTICIPANT}</ownerId>")));
    assert!(!owner_view.contains("tenant-value"));
    let shared = ok(&handler, PARTICIPANT, "Action=DescribeSubnets").await;
    assert!(shared.contains(&network.subnet));
    assert!(shared.contains(&format!("<ownerId>{OWNER}</ownerId>")));
    let form = |group: &str| {
        format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={group}&PrivateIpAddress=10.90.1.20", network.subnet)
    };
    let b_form = form(&b);
    let c_form = form(&c);
    let (left, right) = tokio::join!(
        call(&handler, PARTICIPANT, REGION, &b_form),
        call(&handler, OTHER, REGION, &c_form)
    );
    assert_eq!(
        [left.0, right.0]
            .into_iter()
            .filter(|status| *status == 200)
            .count(),
        1,
        "{left:?} {right:?}"
    );
    assert!(
        left.1.contains("InvalidIPAddress.InUse") || right.1.contains("InvalidIPAddress.InUse")
    );
    let winner = if left.0 == 200 { PARTICIPANT } else { OTHER };
    let eni = id(
        if left.0 == 200 { &left.1 } else { &right.1 },
        "networkInterfaceId",
    );
    assert!(ok(
        &handler,
        OWNER,
        &format!("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={eni}")
    )
    .await
    .contains(&format!("<ownerId>{winner}</ownerId>")));
    assert_ne!(
        call(
            &handler,
            OWNER,
            REGION,
            &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}")
        )
        .await
        .0,
        200
    );
    assert_ne!(
        call(
            &handler,
            OWNER,
            REGION,
            &format!("Action=DeleteSecurityGroup&GroupId={b}")
        )
        .await
        .0,
        200
    );
    assert_ne!(
        call(&handler, PARTICIPANT, REGION, &form(&network.group))
            .await
            .0,
        200
    );
    assert_ne!(
        call(
            &handler,
            OWNER,
            REGION,
            &format!("Action=DeleteSubnet&SubnetId={}", network.subnet)
        )
        .await
        .0,
        200
    );
    assert_eq!(handler.scopes.lock().unwrap().len(), 1);
    assert!(handler
        .resource_regions(PARTICIPANT)
        .await
        .unwrap()
        .contains(&REGION.into()));
    drop(handler);
    fixture.cleanup().await;
}

#[tokio::test]
async fn shared_revocation_keeps_existing_consumers_and_restart_routes() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut handler);
    let network = topology(&handler, OWNER).await;
    let subnet2 = id(
        &ok(
            &handler,
            OWNER,
            &format!(
                "Action=CreateSubnet&VpcId={}&CidrBlock=10.90.2.0%2F24&AvailabilityZone=us-east-1b",
                network.vpc
            ),
        )
        .await,
        "subnetId",
    );
    for subnet in [&network.subnet, &subnet2] {
        grant(&grants, subnet, PARTICIPANT);
    }
    let group = tenant_group(&handler, PARTICIPANT, &network.vpc).await;
    let groups = vec![group.clone()];
    let subnets = vec![network.subnet.clone(), subnet2];
    let request = format!(
        "Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={group}&ClientToken=retained",
        network.subnet
    );
    let eni = id(
        &ok(&handler, PARTICIPANT, &request).await,
        "networkInterfaceId",
    );
    let task = handler
        .reserve_task_network(PARTICIPANT, REGION, &network.subnet, &groups, "before")
        .unwrap();
    assert!(handler
        .network_selection(PARTICIPANT, REGION, &network.subnet, &[])
        .is_none());
    assert!(handler
        .reserve_task_network(PARTICIPANT, REGION, &network.subnet, &[], "missing-group")
        .is_none());
    let lambda = handler
        .network_selection_lease(PARTICIPANT, REGION, &subnets, &groups)
        .unwrap();
    let alb = handler
        .alb_network_lease(PARTICIPANT, REGION, &subnets, &groups)
        .unwrap();
    assert_eq!(task.network_owner_account_id(), OWNER);
    assert_eq!(lambda.network_owner_account_id(), OWNER);
    assert_eq!(alb.network_owner_account_id(), OWNER);
    grants.0.write().unwrap().clear();
    assert!(handler
        .reserve_task_network(PARTICIPANT, REGION, &network.subnet, &groups, "new")
        .is_none());
    assert!(handler
        .network_selection_lease(PARTICIPANT, REGION, &subnets, &groups)
        .is_none());
    assert!(handler
        .alb_network_lease(PARTICIPANT, REGION, &subnets, &groups)
        .is_none());
    assert!(handler
        .vpc_lease(PARTICIPANT, REGION, &network.vpc)
        .is_none());
    assert!(handler
        .reserve_existing_task_network(PARTICIPANT, REGION, &network.subnet, &groups, "retained")
        .is_some());
    assert!(handler
        .existing_network_selection_lease(PARTICIPANT, REGION, &subnets, &groups)
        .is_some());
    assert!(handler
        .existing_alb_network_lease(PARTICIPANT, REGION, &subnets, &groups)
        .is_some());
    assert!(handler
        .existing_vpc_lease(PARTICIPANT, REGION, &network.vpc)
        .is_some());
    assert!(ok(&handler, PARTICIPANT, &request).await.contains(&eni));
    assert!(!ok(&handler, PARTICIPANT, "Action=DescribeSubnets")
        .await
        .contains(&network.subnet));
    drop((task, lambda, alb));
    drop(handler);
    let mut restored = fixture.handler().await;
    let (_registry, _) = install_sharing(&mut restored);
    assert!(ok(&restored, PARTICIPANT, &request).await.contains(&eni));
    assert!(restored
        .existing_network_selection_lease(PARTICIPANT, REGION, &subnets, &groups)
        .is_some());
    ok(
        &restored,
        PARTICIPANT,
        &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}"),
    )
    .await;
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn shared_group_user_id_and_persistence_failure_leave_no_partial_state() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut handler);
    let network = topology(&handler, OWNER).await;
    for account in [PARTICIPANT, OTHER] {
        grant(&grants, &network.subnet, account);
    }
    let b = tenant_group(&handler, PARTICIPANT, &network.vpc).await;
    let c = tenant_group(&handler, OTHER, &network.vpc).await;
    let rule = |owner: &str| {
        format!("Action=AuthorizeSecurityGroupIngress&GroupId={b}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={c}&IpPermissions.1.Groups.1.UserId={owner}")
    };
    let before = fixture.rows().await;
    assert_ne!(
        call(&handler, PARTICIPANT, REGION, &rule(OWNER)).await.0,
        200
    );
    assert_eq!(fixture.rows().await, before);
    let response = ok(&handler, PARTICIPANT, &rule(OTHER)).await;
    assert!(response.contains(&format!("<userId>{OTHER}</userId>")));
    ok(&handler, PARTICIPANT, &format!("Action=AuthorizeSecurityGroupIngress&GroupId={b}&IpProtocol=tcp&FromPort=80&ToPort=80&CidrIp=0.0.0.0%2F0")).await;
    assert!(handler.security_groups_allow_ingress(
        PARTICIPANT,
        REGION,
        std::slice::from_ref(&b),
        "10.90.1.8".parse().unwrap(),
        80
    ));
    assert!(!handler.security_groups_allow_ingress(
        OWNER,
        REGION,
        std::slice::from_ref(&b),
        "10.90.1.8".parse().unwrap(),
        80
    ));
    fixture.execute("CREATE TRIGGER reject_shared_eni BEFORE INSERT ON ec2_records WHEN NEW.kind='eni' BEGIN SELECT RAISE(FAIL, 'injected'); END;").await;
    let before = fixture.rows().await;
    let request = format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={b}&PrivateIpAddress=10.90.1.30&ClientToken=fail-once", network.subnet);
    assert_ne!(call(&handler, PARTICIPANT, REGION, &request).await.0, 200);
    assert_eq!(fixture.rows().await, before);
    assert!(
        !ok(&handler, PARTICIPANT, "Action=DescribeNetworkInterfaces")
            .await
            .contains("10.90.1.30")
    );
    fixture.execute("DROP TRIGGER reject_shared_eni;").await;
    ok(&handler, PARTICIPANT, &request).await;
    drop(handler);
    let restored = fixture.handler().await;
    assert!(ok(
        &restored,
        PARTICIPANT,
        &format!("Action=DescribeSecurityGroups&GroupId.1={b}")
    )
    .await
    .contains(&format!("<userId>{OTHER}</userId>")));
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn shared_token_v2_namespace_never_overwrites_a_legacy_owner_token() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut handler);
    let network = topology(&handler, OWNER).await;
    grant(&grants, &network.subnet, PARTICIPANT);
    let group = tenant_group(&handler, PARTICIPANT, &network.vpc).await;
    let participant_token = "tenant-token";
    let legacy_token =
        Ec2Handler::token_record_id(&(PARTICIPANT.into(), participant_token.into())).unwrap();
    let encoded_token =
        form_urlencoded::byte_serialize(legacy_token.as_bytes()).collect::<String>();
    let owner_request = format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}&ClientToken={encoded_token}", network.subnet, network.group);
    let owner_eni = id(
        &ok(&handler, OWNER, &owner_request).await,
        "networkInterfaceId",
    );
    let key = (OWNER.into(), REGION.into());
    let owner_key = (OWNER.into(), legacy_token.clone());
    let legacy_value = handler
        .scopes
        .lock()
        .unwrap()
        .get(&key)
        .unwrap()
        .eni_tokens
        .get(&owner_key)
        .unwrap()
        .clone();
    // Simulate the pre-upgrade row without guessing a key prefix or encoding.
    handler
        .persist(
            &key,
            &[
                Change::delete(
                    "eni-token-v2",
                    &Ec2Handler::token_record_id(&owner_key).unwrap(),
                ),
                Change::put("eni-token", &legacy_token, &legacy_value).unwrap(),
            ],
        )
        .unwrap();
    let tenant_request = format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={group}&ClientToken={participant_token}", network.subnet);
    let tenant_eni = id(
        &ok(&handler, PARTICIPANT, &tenant_request).await,
        "networkInterfaceId",
    );
    assert_ne!(owner_eni, tenant_eni);
    assert!(ok(&handler, OWNER, &owner_request)
        .await
        .contains(&owner_eni));
    assert!(ok(&handler, PARTICIPANT, &tenant_request)
        .await
        .contains(&tenant_eni));
    drop(handler);
    let restored = fixture.handler().await;
    assert!(ok(&restored, OWNER, &owner_request)
        .await
        .contains(&owner_eni));
    assert!(ok(&restored, PARTICIPANT, &tenant_request)
        .await
        .contains(&tenant_eni));
    ok(
        &restored,
        OWNER,
        &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={owner_eni}"),
    )
    .await;
    assert!(ok(&restored, PARTICIPANT, &tenant_request)
        .await
        .contains(&tenant_eni));
    drop(restored);
    fixture.cleanup().await;
}

// ENI tokens are regional; explicit RunInstances subnet selection is zonal.
// https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
#[tokio::test]
async fn shared_tokens_route_across_network_owners_with_regional_and_zonal_scopes() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    handler.runtime = Some(super::tests::mock_runtime(false).await);
    let (_registry, grants) = install_sharing(&mut handler);
    let a = topology(&handler, OWNER).await;
    let c = topology(&handler, OTHER).await;
    let c_other_zone = id(
        &ok(
            &handler,
            OTHER,
            &format!(
                "Action=CreateSubnet&VpcId={}&CidrBlock=10.90.2.0%2F24&AvailabilityZone=us-east-1b",
                c.vpc
            ),
        )
        .await,
        "subnetId",
    );
    for (owner, subnet) in [
        (OWNER, &a.subnet),
        (OTHER, &c.subnet),
        (OTHER, &c_other_zone),
    ] {
        grants.0.write().unwrap().push((
            format!("arn:aws:ec2:{REGION}:{owner}:subnet/{subnet}"),
            PARTICIPANT.into(),
        ));
    }
    let a_group = tenant_group(&handler, PARTICIPANT, &a.vpc).await;
    let c_group = tenant_group(&handler, PARTICIPANT, &c.vpc).await;
    let eni_form = |subnet: &str, group: &str| {
        format!("Action=CreateNetworkInterface&SubnetId={subnet}&SecurityGroupId.1={group}&ClientToken=regional-cross-owner")
    };
    let original_eni_request = eni_form(&a.subnet, &a_group);
    let changed_eni_request = eni_form(&c.subnet, &c_group);
    let eni = id(
        &ok(&handler, PARTICIPANT, &original_eni_request).await,
        "networkInterfaceId",
    );
    let run_form = |subnet: &str, group: &str| {
        format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&SecurityGroupId.1={group}&ClientToken=zonal-cross-owner")
    };
    let original_run_request = run_form(&a.subnet, &a_group);
    let same_zone_run_request = run_form(&c.subnet, &c_group);
    let other_zone_run_request = run_form(&c_other_zone, &c_group);
    let instance_a = id(
        &ok(&handler, PARTICIPANT, &original_run_request).await,
        "instanceId",
    );
    let before = fixture.rows().await;
    for form in [&changed_eni_request, &same_zone_run_request] {
        let (status, body) = call(&handler, PARTICIPANT, REGION, form).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("IdempotentParameterMismatch"), "{body}");
        assert_eq!(fixture.rows().await, before);
    }
    let instance_c = id(
        &ok(&handler, PARTICIPANT, &other_zone_run_request).await,
        "instanceId",
    );
    assert_ne!(instance_a, instance_c);
    drop(handler);
    let mut restored = fixture.handler().await;
    restored.runtime = Some(super::tests::mock_runtime(false).await);
    assert!(ok(&restored, PARTICIPANT, &original_eni_request)
        .await
        .contains(&eni));
    assert!(ok(&restored, PARTICIPANT, &original_run_request)
        .await
        .contains(&instance_a));
    assert!(ok(&restored, PARTICIPANT, &other_zone_run_request)
        .await
        .contains(&instance_c));
    let before = fixture.rows().await;
    for form in [&changed_eni_request, &same_zone_run_request] {
        let (status, body) = call(&restored, PARTICIPANT, REGION, form).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("IdempotentParameterMismatch"), "{body}");
        assert_eq!(fixture.rows().await, before);
    }
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn terminated_instance_tokens_restore_after_subnet_deletion_in_every_namespace() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    handler.runtime = Some(super::tests::mock_runtime(false).await);
    let network = topology(&handler, OWNER).await;
    let key = (OWNER.into(), REGION.into());
    let mut instances = Vec::new();
    for (kind, raw) in [
        ("instance-token", "legacy"),
        ("instance-token-v2", "account"),
        ("instance-token-v3", "zonal"),
    ] {
        let form = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken={raw}", network.subnet, network.group);
        let instance = id(&ok(&handler, OWNER, &form).await, "instanceId");
        if kind != "instance-token-v3" {
            let token_key = (OWNER.into(), "us-east-1a".into(), raw.into());
            let record = handler
                .scopes
                .lock()
                .unwrap()
                .get(&key)
                .unwrap()
                .instance_tokens
                .get(&token_key)
                .unwrap()
                .clone();
            let old_id = if kind == "instance-token" {
                raw.into()
            } else {
                serde_json::to_string(&(OWNER, raw)).unwrap()
            };
            handler
                .persist(
                    &key,
                    &[
                        Change::delete(
                            "instance-token-v3",
                            &serde_json::to_string(&token_key).unwrap(),
                        ),
                        Change::put(kind, &old_id, &record).unwrap(),
                    ],
                )
                .unwrap();
        }
        instances.push((instance, form));
    }
    drop(handler);
    let mut restored = fixture.handler().await;
    restored.runtime = Some(super::tests::mock_runtime(false).await);
    for (instance, form) in &instances {
        assert!(ok(&restored, OWNER, form).await.contains(instance));
        ok(
            &restored,
            OWNER,
            &format!("Action=TerminateInstances&InstanceId.1={instance}"),
        )
        .await;
    }
    ok(
        &restored,
        OWNER,
        &format!(
            "Action=DeleteNetworkInterface&NetworkInterfaceId={}",
            network.eni
        ),
    )
    .await;
    ok(
        &restored,
        OWNER,
        &format!("Action=DeleteSubnet&SubnetId={}", network.subnet),
    )
    .await;
    let before = fixture.rows().await;
    drop(restored);
    let restored = fixture.handler().await;
    assert_eq!(fixture.rows().await, before - 2);
    {
        let state = restored.scopes.lock().unwrap();
        let scope = state.get(&key).unwrap();
        assert_eq!(scope.instance_tokens.len(), 1);
        assert!(scope.instance_tokens.contains_key(&(
            OWNER.into(),
            "us-east-1a".into(),
            "zonal".into()
        )));
        assert!(scope
            .instances
            .values()
            .all(|instance| instance.state == InstanceState::Terminated));
    }
    drop(restored);
    let restored = fixture.handler().await;
    assert_eq!(fixture.rows().await, before - 2);
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn participants_describe_only_current_shared_vpc_routes_and_attached_internet_gateways() {
    let fixture = Fixture::new().await;
    let mut handler = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut handler);
    let shared = topology(&handler, OWNER).await;
    let unshared_vpc = id(
        &ok(&handler, OWNER, "Action=CreateVpc&CidrBlock=10.91.0.0%2F16").await,
        "vpcId",
    );
    let participant = topology(&handler, PARTICIPANT).await;
    grant(&grants, &shared.subnet, PARTICIPANT);
    let mut gateways = Vec::new();
    for vpc in [Some(&shared.vpc), Some(&unshared_vpc), None] {
        let gateway = id(
            &ok(&handler, OWNER, "Action=CreateInternetGateway").await,
            "internetGatewayId",
        );
        if let Some(vpc) = vpc {
            ok(
                &handler,
                OWNER,
                &format!("Action=AttachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"),
            )
            .await;
        }
        gateways.push(gateway);
    }
    let own_unattached = id(
        &ok(&handler, PARTICIPANT, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    let shared_table = id(
        &ok(
            &handler,
            OWNER,
            &format!("Action=CreateRouteTable&VpcId={}", shared.vpc),
        )
        .await,
        "routeTableId",
    );
    let unshared_table = id(
        &ok(
            &handler,
            OWNER,
            &format!("Action=CreateRouteTable&VpcId={}", unshared_vpc),
        )
        .await,
        "routeTableId",
    );
    let own_table = id(
        &ok(
            &handler,
            PARTICIPANT,
            &format!("Action=CreateRouteTable&VpcId={}", participant.vpc),
        )
        .await,
        "routeTableId",
    );
    let routes = ok(&handler, PARTICIPANT, "Action=DescribeRouteTables").await;
    assert!(routes.contains(&shared_table));
    assert!(routes.contains(&own_table));
    assert!(!routes.contains(&unshared_table));
    assert!(!routes.contains(&unshared_vpc));
    let exact_route = ok(&handler, PARTICIPANT, &format!("Action=DescribeRouteTables&RouteTableId.1={shared_table}&Filter.1.Name=vpc-id&Filter.1.Value.1={}", shared.vpc)).await;
    assert!(exact_route.contains(&format!("<ownerId>{OWNER}</ownerId>")));
    assert!(!exact_route.contains(&own_table));
    assert!(!ok(
        &handler,
        PARTICIPANT,
        &format!(
            "Action=DescribeRouteTables&Filter.1.Name=vpc-id&Filter.1.Value.1={}",
            unshared_vpc
        )
    )
    .await
    .contains(&unshared_table));
    let igws = ok(&handler, PARTICIPANT, "Action=DescribeInternetGateways").await;
    assert!(igws.contains(&gateways[0]));
    assert!(igws.contains(&own_unattached));
    assert!(!igws.contains(&gateways[1]));
    assert!(!igws.contains(&gateways[2]));
    let exact_igw = ok(&handler, PARTICIPANT, &format!("Action=DescribeInternetGateways&InternetGatewayId.1={}&Filter.1.Name=attachment.vpc-id&Filter.1.Value.1={}&Filter.2.Name=attachment.state&Filter.2.Value.1=available", gateways[0], shared.vpc)).await;
    assert!(exact_igw.contains(&gateways[0]));
    assert!(!exact_igw.contains(&own_unattached));
    assert!(ok(&handler, OWNER, "Action=DescribeInternetGateways")
        .await
        .contains(&gateways[2]));
    let before = fixture.rows().await;
    for form in [
        format!("Action=DescribeRouteTables&RouteTableId.1={unshared_table}"),
        format!(
            "Action=DescribeInternetGateways&InternetGatewayId.1={}",
            gateways[1]
        ),
        format!(
            "Action=DescribeInternetGateways&InternetGatewayId.1={}",
            gateways[2]
        ),
        format!("Action=CreateRouteTable&VpcId={}", shared.vpc),
        format!("Action=DeleteRouteTable&RouteTableId={shared_table}"),
        format!(
            "Action=DeleteInternetGateway&InternetGatewayId={}",
            gateways[0]
        ),
        format!(
            "Action=DetachInternetGateway&InternetGatewayId={}&VpcId={}",
            gateways[0], shared.vpc
        ),
    ] {
        assert_ne!(
            call(&handler, PARTICIPANT, REGION, &form).await.0,
            200,
            "{form}"
        );
        assert_eq!(fixture.rows().await, before);
    }
    for (account, region) in [(OTHER, REGION), (PARTICIPANT, "us-west-2")] {
        for form in [
            format!("Action=DescribeRouteTables&RouteTableId.1={shared_table}"),
            format!(
                "Action=DescribeInternetGateways&InternetGatewayId.1={}",
                gateways[0]
            ),
        ] {
            assert_ne!(
                call(&handler, account, region, &form).await.0,
                200,
                "{form}"
            );
        }
    }
    grants.0.write().unwrap().clear();
    assert!(!ok(&handler, PARTICIPANT, "Action=DescribeRouteTables")
        .await
        .contains(&shared_table));
    assert!(
        !ok(&handler, PARTICIPANT, "Action=DescribeInternetGateways")
            .await
            .contains(&gateways[0])
    );
    drop(handler);
    let mut restored = fixture.handler().await;
    let (_registry, grants) = install_sharing(&mut restored);
    grant(&grants, &shared.subnet, PARTICIPANT);
    assert!(ok(
        &restored,
        PARTICIPANT,
        &format!("Action=DescribeRouteTables&RouteTableId.1={shared_table}")
    )
    .await
    .contains(&shared_table));
    assert!(ok(
        &restored,
        PARTICIPANT,
        &format!(
            "Action=DescribeInternetGateways&InternetGatewayId.1={}",
            gateways[0]
        )
    )
    .await
    .contains(&gateways[0]));
    assert_eq!(fixture.rows().await, before);
    drop(restored);
    fixture.cleanup().await;
}

#[tokio::test]
async fn shared_tasks_in_overlapping_vpcs_keep_endpoints_dns_and_cleanup_scoped() {
    let mut handler = Ec2Handler::default();
    let (_registry, grants) = install_sharing(&mut handler);
    let mut networks = Vec::new();
    for account in [PARTICIPANT, OTHER] {
        let vpc = id(
            &ok(&handler, OWNER, "Action=CreateVpc&CidrBlock=10.95.0.0%2F16").await,
            "vpcId",
        );
        let subnet = id(
            &ok(
                &handler,
                OWNER,
                &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.95.1.0%2F24"),
            )
            .await,
            "subnetId",
        );
        grant(&grants, &subnet, account);
        let group = tenant_group(&handler, account, &vpc).await;
        ok(&handler, account, &format!("Action=AuthorizeSecurityGroupIngress&GroupId={group}&IpProtocol=tcp&FromPort=8080&ToPort=8080&CidrIp=0.0.0.0%2F0")).await;
        networks.push((vpc, subnet, group));
    }
    let (vpc_a, subnet_a, group_a) = &networks[0];
    let (vpc_b, subnet_b, group_b) = &networks[1];
    let source_a = handler
        .reserve_task_network(
            PARTICIPANT,
            REGION,
            subnet_a,
            std::slice::from_ref(group_a),
            "same-source",
        )
        .unwrap();
    let source_b = handler
        .reserve_task_network(
            OTHER,
            REGION,
            subnet_b,
            std::slice::from_ref(group_b),
            "same-source",
        )
        .unwrap();
    let target_a = handler
        .reserve_task_network(
            PARTICIPANT,
            REGION,
            subnet_a,
            std::slice::from_ref(group_a),
            "same-target",
        )
        .unwrap();
    let target_b = handler
        .reserve_task_network(
            OTHER,
            REGION,
            subnet_b,
            std::slice::from_ref(group_b),
            "same-target",
        )
        .unwrap();
    assert_eq!(source_a.private_ip, source_b.private_ip);
    assert_eq!(target_a.private_ip, target_b.private_ip);
    let endpoint_a: SocketAddr = "127.0.0.1:15432".parse().unwrap();
    let endpoint_b: SocketAddr = "127.0.0.1:25432".parse().unwrap();
    assert!(target_a.set_isolated_endpoint(8080, endpoint_a));
    assert!(target_a.set_dns_name("one.internal"));
    assert!(target_b.set_isolated_endpoint(8080, endpoint_b));
    assert!(target_b.set_dns_name("two.internal"));
    for (account, source, target, vpc, endpoint, name) in [
        (
            PARTICIPANT,
            &source_a,
            &target_a,
            vpc_a,
            endpoint_a,
            "one.internal",
        ),
        (
            OTHER,
            &source_b,
            &target_b,
            vpc_b,
            endpoint_b,
            "two.internal",
        ),
    ] {
        assert_eq!(
            handler.private_tcp_access(account, REGION, &source.eni_id, target.private_ip, 8080),
            Some(endpoint)
        );
        assert_eq!(
            handler.private_tcp_destinations(account, REGION, &source.eni_id),
            vec![(target.private_ip, 8080)]
        );
        assert_eq!(
            handler.private_tcp_dns(account, REGION, &source.eni_id),
            vec![(name.into(), target.private_ip)]
        );
        assert_eq!(
            handler.private_connection_target(account, REGION, source, target.private_ip, 8080),
            Some(PrivateConnectionTarget {
                endpoint,
                owner: PrivateTargetOwner::Task("same-target".into())
            })
        );
        assert_eq!(
            handler.private_target_owner(OWNER, REGION, vpc, target.private_ip, 8080),
            Some(PrivateTargetOwner::Task("same-target".into()))
        );
    }
    assert_eq!(
        handler.private_connection_target(
            PARTICIPANT,
            REGION,
            &source_b,
            target_b.private_ip,
            8080
        ),
        None
    );
    assert_eq!(
        handler.private_target_owner(OWNER, REGION, "vpc-missing", target_a.private_ip, 8080),
        None
    );
    let target_ip = target_a.private_ip;
    drop(target_a);
    assert_eq!(
        handler.private_tcp_access(PARTICIPANT, REGION, &source_a.eni_id, target_ip, 8080),
        None
    );
    assert!(handler
        .private_tcp_destinations(PARTICIPANT, REGION, &source_a.eni_id)
        .is_empty());
    assert!(handler
        .private_tcp_dns(PARTICIPANT, REGION, &source_a.eni_id)
        .is_empty());
    assert_eq!(
        handler.private_target_owner(OWNER, REGION, vpc_a, target_ip, 8080),
        None
    );
    assert_eq!(
        handler.private_tcp_access(OTHER, REGION, &source_b.eni_id, target_b.private_ip, 8080),
        Some(endpoint_b)
    );
    assert_eq!(
        handler.private_tcp_destinations(OTHER, REGION, &source_b.eni_id),
        vec![(target_b.private_ip, 8080)]
    );
    assert_eq!(
        handler.private_tcp_dns(OTHER, REGION, &source_b.eni_id),
        vec![("two.internal".into(), target_b.private_ip)]
    );
    assert_eq!(
        handler.private_target_owner(OWNER, REGION, vpc_b, target_b.private_ip, 8080),
        Some(PrivateTargetOwner::Task("same-target".into()))
    );
}
