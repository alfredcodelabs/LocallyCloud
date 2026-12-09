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
        (format!("Action=DeleteVpcEndpoints&VpcEndpointId.1={endpoint}"), "InvalidVpcEndpointId.NotFound"),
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
    let instance = id(&ok(&handler, OWNER, &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType=t3.micro&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken=owner-instance",owned.subnet, owned.group)).await,"instanceId");
    mutations.extend([
        (format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType=t3.micro&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken=owner-instance", owned.subnet,owned.group), "InvalidSubnetID.NotFound"),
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
    assert_eq!(
        runtime.starts.load(std::sync::atomic::Ordering::SeqCst),
        initial_starts
    );
    assert!(runtime.running.load(std::sync::atomic::Ordering::SeqCst));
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
        let instance = ok(&handler, account, &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType=t3.micro&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}", network.subnet, network.group)).await;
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
