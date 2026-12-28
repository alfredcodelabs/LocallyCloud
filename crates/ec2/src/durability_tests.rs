use super::tests::{call, id};
use super::*;

pub(super) struct TestDb {
    root: std::path::PathBuf,
    database: Arc<StateDb>,
}
impl TestDb {
    pub(super) fn new() -> Self {
        let root = std::env::temp_dir().join(format!("ec2-state-{}", Uuid::new_v4()));
        StateDb::private_dir(&root).unwrap();
        let database = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        Self { root, database }
    }
    pub(super) fn handler(&self, key: u8) -> Result<Ec2Handler, Ec2StateError> {
        self.handler_with_runtime(key, None)
    }
    fn handler_with_runtime(
        &self,
        key: u8,
        runtime: Option<Arc<dyn InstanceRuntime>>,
    ) -> Result<Ec2Handler, Ec2StateError> {
        let persistence = Arc::new(Persistence::new(
            self.database.clone(),
            StateCipher::with_key(&[key; 32]),
        )?);
        let handler = Ec2Handler {
            persistence: Some(persistence.clone()),
            runtime,
            ..Ec2Handler::default()
        };
        persistence.restore(&handler)?;
        Ok(handler)
    }
    fn sql(&self, sql: &str) {
        self.database
            .connection()
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
    fn count(&self) -> i64 {
        self.database
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM ec2_records", [], |row| row.get(0))
            .unwrap()
    }
}
impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
async fn ok(handler: &Ec2Handler, form: &str) -> String {
    let (status, body) = call(handler, "111", "us-east-1", form).await;
    assert_eq!(status, 200, "{form}: {body}");
    body
}
async fn base(handler: &Ec2Handler) -> (String, Vec<String>, Vec<String>) {
    let vpc = id(
        &ok(handler, "Action=CreateVpc&CidrBlock=10.80.0.0%2F16").await,
        "vpcId",
    );
    let mut subnets = Vec::new();
    for (number, zone) in [(1, "a"), (2, "b")] {
        subnets.push(id(&ok(handler,&format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.80.{number}.0%2F24&AvailabilityZone=us-east-1{zone}")).await,"subnetId"));
    }
    let mut groups = Vec::new();
    for name in ["alb", "app"] {
        groups.push(id(&ok(handler,&format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName={name}&GroupDescription={name}")).await,"groupId"));
    }
    (vpc, subnets, groups)
}

#[tokio::test]
async fn security_group_rule_id_survives_restart_and_reports_absence_after_revoke() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (_, _, groups) = base(&handler).await;
    let group = &groups[0];
    let rule = id(
        &ok(
            &handler,
            &format!("Action=AuthorizeSecurityGroupIngress&GroupId={group}&IpProtocol=tcp&FromPort=80&ToPort=80&CidrIp=10.80.0.0%2F16"),
        )
        .await,
        "securityGroupRuleId",
    );
    let key = ("111".into(), "us-east-1".into());
    let mut legacy_group = handler.scopes.lock().unwrap()[&key].security_groups[group].clone();
    let previous_id = std::mem::take(&mut legacy_group.egress[0].id);
    handler
        .persist(&key, &[Change::put("sg", group, &legacy_group).unwrap()])
        .unwrap();
    drop(handler);
    let handler = db.handler(7).unwrap();
    let describe = format!("Action=DescribeSecurityGroupRules&SecurityGroupRuleId.1={rule}");
    let xml = ok(&handler, &describe).await;
    assert_eq!(id(&xml, "securityGroupRuleId"), rule);
    assert_eq!(id(&xml, "groupId"), *group);
    assert!(xml.contains("<isEgress>false</isEgress>"));
    let (status, xml) = call(&handler, "222", "us-east-1", &describe).await;
    assert_eq!(status, 400);
    assert!(xml.contains("<Code>InvalidSecurityGroupRuleId.NotFound</Code>"));

    let revoke =
        format!("Action=RevokeSecurityGroupIngress&GroupId={group}&SecurityGroupRuleId.1={rule}");
    let (status, _) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{revoke}&SecurityGroupRuleId.2=sgr-00000000000000000"),
    )
    .await;
    assert_eq!(status, 400);
    ok(&handler, &describe).await;
    assert_eq!(
        id(&ok(&handler, &revoke).await, "securityGroupRuleId"),
        rule
    );
    drop(handler);
    let handler = db.handler(7).unwrap();
    let (status, xml) = call(&handler, "111", "us-east-1", &describe).await;
    assert_eq!(status, 400);
    assert!(xml.contains("<Code>InvalidSecurityGroupRuleId.NotFound</Code>"));
    let group_rules = format!(
        "Action=DescribeSecurityGroupRules&Filter.1.Name=group-id&Filter.1.Value.1={group}"
    );
    let migrated = id(&ok(&handler, &group_rules).await, "securityGroupRuleId");
    assert!(ec2_id_suffix(&migrated, "sgr-").is_some());
    assert_ne!(migrated, previous_id);
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert_eq!(
        id(&ok(&handler, &group_rules).await, "securityGroupRuleId"),
        migrated
    );
    ok(
        &handler,
        &format!("Action=DeleteSecurityGroup&GroupId={group}"),
    )
    .await;
}

#[tokio::test]
async fn topology_restores_with_scoped_rules_routes_tokens_and_fresh_leases() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, groups) = base(&handler).await;
    ok(
        &handler,
        &format!("Action=ModifyVpcAttribute&VpcId={vpc}&EnableDnsHostnames.Value=true"),
    )
    .await;
    let rule=format!("GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={}",groups[1],groups[0]);
    ok(
        &handler,
        &format!("Action=AuthorizeSecurityGroupIngress&{rule}"),
    )
    .await;
    let eni_request=format!("Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}&PrivateIpAddress=10.80.2.10&ClientToken=eni-once",subnets[1],groups[1]);
    let eni = id(&ok(&handler, &eni_request).await, "networkInterfaceId");
    let table_request = format!("Action=CreateRouteTable&VpcId={vpc}&ClientToken=rt-once");
    let table = id(&ok(&handler, &table_request).await, "routeTableId");
    let association = id(
        &ok(
            &handler,
            &format!(
                "Action=AssociateRouteTable&RouteTableId={table}&SubnetId={}",
                subnets[1]
            ),
        )
        .await,
        "associationId",
    );
    let igw = id(
        &ok(&handler, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    ok(
        &handler,
        &format!("Action=AttachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}"),
    )
    .await;
    let eip = id(
        &ok(&handler, "Action=AllocateAddress&Domain=vpc").await,
        "allocationId",
    );
    let nat_request = format!(
        "Action=CreateNatGateway&SubnetId={}&AllocationId={eip}&ClientToken=nat-once",
        subnets[0]
    );
    let nat = id(&ok(&handler, &nat_request).await, "natGatewayId");
    ok(&handler,&format!("Action=CreateRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0&NatGatewayId={nat}")).await;
    let endpoint_request=format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.s3&VpcEndpointType=Gateway&RouteTableId.1={table}&ClientToken=endpoint-once");
    let endpoint = id(&ok(&handler, &endpoint_request).await, "vpcEndpointId");
    let interface=id(&ok(&handler,&format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.ssm&VpcEndpointType=Interface&SubnetId.1={}&SecurityGroupId.1={}&PrivateDnsEnabled=true",subnets[0],groups[1])).await,"vpcEndpointId");
    let alb = handler
        .alb_network_lease("111", "us-east-1", &subnets, &groups[..1])
        .unwrap();
    let task = handler
        .reserve_task_network("111", "us-east-1", &subnets[1], &groups[1..], "ecs-task")
        .unwrap();
    assert!(task.set_endpoint(8080, "127.0.0.1:12345".parse().unwrap()));
    assert!(handler
        .alb_target_access("111", "us-east-1", &alb, task.private_ip, 8080)
        .is_some());
    let ephemeral_ids = {
        let state = handler.scopes.lock().unwrap();
        state[&("111".into(), "us-east-1".into())]
            .task_networks
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    let count = db.count();
    drop(task);
    drop(alb);
    drop(handler);
    assert!(db.handler(8).is_err());
    let handler = db.handler(7).unwrap();
    assert_eq!(db.count(), count);
    assert_eq!(
        id(&ok(&handler, &eni_request).await, "networkInterfaceId"),
        eni
    );
    assert_eq!(
        id(&ok(&handler, &table_request).await, "routeTableId"),
        table
    );
    assert_eq!(id(&ok(&handler, &nat_request).await, "natGatewayId"), nat);
    assert_eq!(
        id(&ok(&handler, &endpoint_request).await, "vpcEndpointId"),
        endpoint
    );
    let body = ok(
        &handler,
        &format!("Action=DescribeRouteTables&RouteTableId.1={table}"),
    )
    .await;
    assert!(body.contains(&nat));
    assert!(body.contains(&endpoint));
    assert!(body.contains(&association));
    let body = ok(
        &handler,
        &format!("Action=DescribeSecurityGroups&GroupId.1={}", groups[1]),
    )
    .await;
    assert!(body.contains(&format!(
        "<groups><item><userId>111</userId><groupId>{}</groupId>",
        groups[0]
    )));
    assert!(ok(
        &handler,
        &format!("Action=DescribeVpcAttribute&VpcId={vpc}&Attribute=enableDnsHostnames")
    )
    .await
    .contains("<value>true</value>"));
    assert_eq!(
        call(
            &handler,
            "222",
            "us-east-1",
            &format!("Action=DescribeVpcs&VpcId.1={vpc}")
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            &handler,
            "111",
            "us-west-2",
            &format!("Action=DescribeVpcs&VpcId.1={vpc}")
        )
        .await
        .0,
        400
    );
    {
        let state = handler.scopes.lock().unwrap();
        let scope = &state[&("111".into(), "us-east-1".into())];
        assert!(scope.task_networks.is_empty());
        assert!(scope.task_endpoints.is_empty());
        assert!(ephemeral_ids
            .iter()
            .all(|id| !scope.network_interfaces.contains_key(id)));
    }
    let lease = handler
        .alb_network_lease("111", "us-east-1", &subnets, &groups[..1])
        .unwrap();
    assert_eq!(
        call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=DeleteSubnet&SubnetId={}", subnets[0])
        )
        .await
        .0,
        400
    );
    drop(lease);
    ok(
        &handler,
        &format!(
            "Action=DeleteVpcEndpoints&VpcEndpointId.1={endpoint}&VpcEndpointId.2={interface}"
        ),
    )
    .await;
    ok(
        &handler,
        &format!("Action=DeleteNatGateway&NatGatewayId={nat}"),
    )
    .await;
    drop(handler);
    let handler = db.handler(7).unwrap();
    let body = ok(
        &handler,
        &format!("Action=DescribeRouteTables&RouteTableId.1={table}"),
    )
    .await;
    assert!(body.contains("<state>blackhole</state>"));
    assert!(!body.contains(&endpoint));
    ok(
        &handler,
        &format!("Action=DeleteRoute&RouteTableId={table}&DestinationCidrBlock=0.0.0.0%2F0"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=ReleaseAddress&AllocationId={eip}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=DisassociateRouteTable&AssociationId={association}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=DeleteRouteTable&RouteTableId={table}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={eni}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=RevokeSecurityGroupIngress&{rule}"),
    )
    .await;
    for group in &groups {
        ok(
            &handler,
            &format!("Action=DeleteSecurityGroup&GroupId={group}"),
        )
        .await;
    }
    for subnet in &subnets {
        ok(&handler, &format!("Action=DeleteSubnet&SubnetId={subnet}")).await;
    }
    ok(
        &handler,
        &format!("Action=DetachInternetGateway&InternetGatewayId={igw}&VpcId={vpc}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=DeleteInternetGateway&InternetGatewayId={igw}"),
    )
    .await;
    ok(&handler, &format!("Action=DeleteVpc&VpcId={vpc}")).await;
    assert_eq!(db.count(), 0);
    drop(handler);
    assert!(db
        .handler(7)
        .unwrap()
        .scopes
        .lock()
        .unwrap()
        .values()
        .all(|scope| scope.vpcs.is_empty()));
}

#[tokio::test]
async fn replacing_main_route_table_commits_both_tables_or_neither() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, _) = base(&handler).await;
    let describe = "Action=DescribeRouteTables";
    let before = ok(&handler, describe).await;
    let original = id(&before, "routeTableId");
    let association = id(&before, "routeTableAssociationId");
    let target = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let replace = format!(
        "Action=ReplaceRouteTableAssociation&AssociationId={association}&RouteTableId={target}"
    );
    let call_replace = async |form: &str| call(&handler, "111", "us-east-1", form).await;
    let (_, dry_run) = call_replace(&format!("{replace}&DryRun=true")).await;
    assert!(dry_run.contains("DryRunOperation"));
    db.sql(&format!(
        "CREATE TRIGGER fail_new_main BEFORE UPDATE ON ec2_records
         WHEN NEW.kind='route-table' AND NEW.id='{target}'
         BEGIN SELECT RAISE(ABORT,'injected replacement failure'); END;"
    ));
    assert_eq!(call_replace(&replace).await.0, 500);
    for owner in [&handler, &db.handler(7).unwrap()] {
        let response = ok(owner, describe).await;
        let state = owner.scopes.lock().unwrap();
        let scope = state.get(&("111".into(), "us-east-1".into())).unwrap();
        for (id, expected) in [(&original, true), (&target, false)] {
            assert_eq!(scope.route_tables.get(id).unwrap().main, expected);
        }
        assert!(response.contains(&association));
    }
    db.sql("DROP TRIGGER fail_new_main");
    let (status, changed) = call_replace(&replace).await;
    assert_eq!(status, 200, "{changed}");
    let new_association = id(&changed, "newAssociationId");
    let (_, replay) = call_replace(&replace).await;
    assert!(replay.contains("InvalidAssociationID.NotFound"));

    let restored = db.handler(7).unwrap();
    let state = restored.scopes.lock().unwrap();
    let scope = state.get(&("111".into(), "us-east-1".into())).unwrap();
    assert!(!scope.route_tables.get(&original).unwrap().main);
    assert_eq!(
        scope
            .route_table_association(&new_association)
            .unwrap()
            .0
            .id,
        target
    );
    assert!(scope.route_table_association(&association).is_none());
    for subnet in subnets {
        assert_eq!(
            scope.route_table_for_subnet(&vpc, &subnet).unwrap().id,
            target
        );
    }
}

#[tokio::test]
async fn replacing_route_preserves_target_on_failed_commit_and_restores_new_target() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, _) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let mut interfaces = Vec::new();
    for subnet in subnets {
        let xml = ok(
            &handler,
            &format!("Action=CreateNetworkInterface&SubnetId={subnet}"),
        )
        .await;
        interfaces.push(id(&xml, "networkInterfaceId"));
    }
    let route = format!("RouteTableId={table}&DestinationCidrBlock=192.0.2.0%2F24");
    let replace = format!(
        "Action=ReplaceRoute&{route}&NetworkInterfaceId={}",
        interfaces[1]
    );
    let (_, missing) = call(&handler, "111", "us-east-1", &replace).await;
    assert!(missing.contains("Use CreateRoute instead."));
    ok(
        &handler,
        &format!(
            "Action=CreateRoute&{route}&NetworkInterfaceId={}",
            interfaces[0]
        ),
    )
    .await;
    db.sql("CREATE TRIGGER fail_replace_route BEFORE UPDATE ON ec2_records WHEN NEW.kind='route-table' BEGIN SELECT RAISE(ABORT,'injected replacement failure'); END;");
    assert_eq!(call(&handler, "111", "us-east-1", &replace).await.0, 500);
    let describe = format!("Action=DescribeRouteTables&RouteTableId.1={table}");
    let original_target = format!("<networkInterfaceId>{}</networkInterfaceId>", interfaces[0]);
    let new_target = format!("<networkInterfaceId>{}</networkInterfaceId>", interfaces[1]);
    for owner in [&handler, &db.handler(7).unwrap()] {
        let xml = ok(owner, &describe).await;
        assert!(xml.contains(&original_target));
        assert!(!xml.contains(&new_target));
    }
    db.sql("DROP TRIGGER fail_replace_route");
    assert!(ok(&handler, &replace)
        .await
        .contains("<return>true</return>"));
    let restored = db.handler(7).unwrap();
    let xml = ok(&restored, &describe).await;
    assert!(!xml.contains(&original_target));
    assert!(xml.contains(&format!(
        "{new_target}<state>active</state><origin>CreateRoute</origin>"
    )));
}

#[tokio::test]
async fn unavailable_route_target_blocks_fallback_after_task_exit_and_restart() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, groups) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let source = &subnets[0];
    ok(
        &handler,
        &format!("Action=AssociateRouteTable&RouteTableId={table}&SubnetId={source}"),
    )
    .await;
    let lease = handler
        .reserve_task_network("111", "us-east-1", &subnets[1], &groups, "appliance")
        .unwrap();
    let eni = lease.eni_id.clone();
    let destination = "10.80.2.42".parse().unwrap();
    let route = format!("RouteTableId={table}&DestinationCidrBlock={destination}%2F32");
    ok(
        &handler,
        &format!("Action=CreateRoute&{route}&NetworkInterfaceId={eni}"),
    )
    .await;
    let describe = format!("Action=DescribeRouteTables&RouteTableId.1={table}");
    let target = format!("<networkInterfaceId>{eni}</networkInterfaceId>");
    assert!(ok(&handler, &describe)
        .await
        .contains(&format!("{target}<state>active</state>")));
    let selected = |handler: &Ec2Handler, ip| {
        handler.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())]
            .route_target(&vpc, source, ip)
            .cloned()
    };
    assert!(matches!(
        selected(&handler, destination),
        Some(RouteTarget::NetworkInterface(id)) if id == eni
    ));
    drop(lease);
    assert!(ok(&handler, &describe)
        .await
        .contains(&format!("{target}<state>blackhole</state>")));
    assert!(selected(&handler, destination).is_none());
    assert!(matches!(
        selected(&handler, "10.80.2.43".parse().unwrap()),
        Some(RouteTarget::Local)
    ));

    drop(handler);
    let restored = db.handler(7).unwrap();
    assert!(ok(&restored, &describe)
        .await
        .contains(&format!("{target}<state>blackhole</state>")));
    assert!(selected(&restored, destination).is_none());
    ok(&restored, &format!("Action=DeleteRoute&{route}")).await;
    assert!(matches!(
        selected(&restored, destination),
        Some(RouteTarget::Local)
    ));
}

#[tokio::test]
async fn legacy_blackhole_nat_routes_keep_their_target_and_filter_after_restore() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, _, _) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let key = ("111".into(), "us-east-1".into());
    let mut legacy =
        serde_json::to_value(&handler.scopes.lock().unwrap()[&key].route_tables[&table]).unwrap();
    let nat = "nat-00000000000000001";
    legacy["routes"]["0.0.0.0/0"] = serde_json::json!({ "BlackholeNatGateway": nat });
    handler
        .persist(
            &key,
            &[Change::put("route-table", &table, &legacy).unwrap()],
        )
        .unwrap();
    drop(handler);
    let restored = db.handler(7).unwrap();
    let xml = ok(
        &restored,
        &format!(
            "Action=DescribeRouteTables&Filter.1.Name=route.nat-gateway-id&Filter.1.Value.1={nat}"
        ),
    )
    .await;
    assert_eq!(id(&xml, "routeTableId"), table);
    assert!(xml.contains(&format!(
        "<natGatewayId>{nat}</natGatewayId><state>blackhole</state>"
    )));
}

#[tokio::test]
async fn local_route_target_can_be_replaced_and_restored_without_changing_origin() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, _) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    ok(
        &handler,
        &format!(
            "Action=AssociateRouteTable&RouteTableId={table}&SubnetId={}",
            subnets[0]
        ),
    )
    .await;
    let xml = ok(
        &handler,
        &format!("Action=CreateNetworkInterface&SubnetId={}", subnets[1]),
    )
    .await;
    let target = id(&xml, "networkInterfaceId");
    let route = format!("RouteTableId={table}&DestinationCidrBlock=10.80.0.0%2F16");
    let redirect = format!("Action=ReplaceRoute&{route}&NetworkInterfaceId={target}");
    let restore = format!("Action=ReplaceRoute&{route}&LocalTarget=true");
    let describe = format!("Action=DescribeRouteTables&RouteTableId.1={table}");
    assert_eq!(
        call(
            &handler,
            "111",
            "us-east-1",
            &format!("{redirect}&LocalTarget=true")
        )
        .await
        .0,
        400
    );
    ok(&handler, &redirect).await;
    let restored = db.handler(7).unwrap();
    let xml = ok(&restored, &describe).await;
    assert!(xml.contains(&format!(
        "<networkInterfaceId>{target}</networkInterfaceId><state>active</state><origin>CreateRouteTable</origin>"
    )));
    let local_filter = format!("{describe}&Filter.1.Name=route.gateway-id&Filter.1.Value.1=local");
    assert!(ok(&restored, &local_filter)
        .await
        .contains("<routeTableSet></routeTableSet>"));
    assert_eq!(
        call(
            &restored,
            "111",
            "us-east-1",
            &format!("Action=DeleteRoute&{route}")
        )
        .await
        .0,
        400
    );
    {
        let state = restored.scopes.lock().unwrap();
        let scope = state.get(&("111".into(), "us-east-1".into())).unwrap();
        let destination = "10.80.2.10".parse().unwrap();
        assert!(matches!(
            scope.route_target(&vpc, &subnets[0], destination),
            Some(RouteTarget::NetworkInterface(id)) if id == &target
        ));
        assert!(matches!(
            scope.route_target(&vpc, &subnets[1], destination),
            Some(RouteTarget::Local)
        ));
    }
    ok(&restored, &restore).await;
    let restored = db.handler(7).unwrap();
    let xml = ok(&restored, &local_filter).await;
    assert!(xml.contains(
        "<gatewayId>local</gatewayId><state>active</state><origin>CreateRouteTable</origin>"
    ));
    assert!(!xml.contains("<networkInterfaceId>"));
}

#[tokio::test]
async fn persistence_failure_keeps_topology_and_multi_entity_operations_unchanged() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    db.sql("CREATE TRIGGER fail_default BEFORE INSERT ON ec2_records WHEN NEW.kind='sg' BEGIN SELECT RAISE(ABORT,'injected default SG failure'); END;");
    assert_eq!(
        call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.80.0.0%2F16"
        )
        .await
        .0,
        500
    );
    assert_eq!(db.count(), 0);
    assert!(!ok(&handler, "Action=DescribeVpcs")
        .await
        .contains("<vpcId>"));
    db.sql("DROP TRIGGER fail_default;");
    let (vpc, subnets, groups) = base(&handler).await;
    let initial = db.count();
    db.sql("CREATE TRIGGER fail_sg BEFORE UPDATE ON ec2_records WHEN NEW.kind='sg' BEGIN SELECT RAISE(ABORT,'injected SG update failure'); END;");
    let rule=format!("Action=AuthorizeSecurityGroupIngress&GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={}",groups[1],groups[0]);
    assert_eq!(call(&handler, "111", "us-east-1", &rule).await.0, 500);
    assert_eq!(db.count(), initial);
    assert!(!ok(
        &handler,
        &format!("Action=DescribeSecurityGroups&GroupId.1={}", groups[1])
    )
    .await
    .contains("<fromPort>8080</fromPort>"));
    db.sql("DROP TRIGGER fail_sg;");
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let before = db.count();
    db.sql("CREATE TRIGGER fail_route BEFORE UPDATE ON ec2_records WHEN NEW.kind='route-table' BEGIN SELECT RAISE(ABORT,'injected endpoint route failure'); END;");
    assert_eq!(call(&handler,"111","us-east-1",&format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.s3&RouteTableId.1={table}")).await.0,500);
    assert_eq!(db.count(), before);
    assert!(!ok(&handler, "Action=DescribeVpcEndpoints")
        .await
        .contains("<vpcEndpointId>"));
    db.sql("DROP TRIGGER fail_route;");
    let igw = id(
        &ok(&handler, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    db.sql("CREATE TRIGGER fail_delete BEFORE DELETE ON ec2_records WHEN OLD.kind='igw' BEGIN SELECT RAISE(ABORT,'injected delete failure'); END;");
    assert_eq!(
        call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=DeleteInternetGateway&InternetGatewayId={igw}")
        )
        .await
        .0,
        500
    );
    assert!(ok(
        &handler,
        &format!("Action=DescribeInternetGateways&InternetGatewayId.1={igw}")
    )
    .await
    .contains(&igw));
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(handler.vpc_exists("111", "us-east-1", &vpc));
    assert!(!ok(
        &handler,
        &format!("Action=DescribeSecurityGroups&GroupId.1={}", groups[1])
    )
    .await
    .contains("<fromPort>8080</fromPort>"));
    assert!(ok(
        &handler,
        &format!("Action=DescribeSubnets&SubnetId.1={}", subnets[0])
    )
    .await
    .contains(&subnets[0]));
    db.sql("DROP TRIGGER fail_delete;");
    ok(
        &handler,
        &format!("Action=DeleteInternetGateway&InternetGatewayId={igw}"),
    )
    .await;
    db.sql("UPDATE ec2_records SET version=2 WHERE kind='vpc'");
    assert!(db.handler(7).is_err());
}

struct UnusedRuntime;
#[async_trait]
impl InstanceRuntime for UnusedRuntime {
    async fn start_instance(
        &self,
        _: &InstanceSpec,
        _: InstanceLaunchIdentity<'_>,
    ) -> Result<(), InstanceStartError> {
        Err(InstanceStartError::GuestLaunchFailed)
    }
    async fn connect_instance(&self, _: &str, _: u16) -> Result<TcpStream, String> {
        Err("not started by this test".into())
    }
    async fn stop_instance(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    async fn instance_running(&self, _: &str) -> bool {
        false
    }
}

#[tokio::test]
async fn interrupted_instance_restores_stopped_without_runtime_or_endpoint() {
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(Arc::new(UnusedRuntime));
    let (_, subnets, groups) = base(&handler).await;
    let form=format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}&ClientToken=interrupted",subnets[0],groups[1]);
    let request = super::tests::request("111", "us-east-1", &form);
    let input = Input::parse(&request).unwrap();
    let spec = match handler.prepare_instance(&request, &input, None).unwrap() {
        PreparedInstance::Launch(spec) => spec,
        PreparedInstance::Replay(_) => panic!("fresh request"),
    };
    drop(handler);
    let handler = db.handler(7).unwrap();
    let body = ok(
        &handler,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id),
    )
    .await;
    assert!(body.contains("<code>80</code><name>stopped</name>"));
    assert_eq!(
        handler.resolve_target("111", "us-east-1", &spec.vpc_id, spec.private_ip, 8080),
        None
    );
    let state = handler.scopes.lock().unwrap();
    let scope = &state[&("111".into(), "us-east-1".into())];
    let eni_id = &scope.instances[&spec.instance_id].eni_id;
    assert_eq!(scope.network_interfaces[eni_id].private_ip, spec.private_ip);
    assert!(scope.instances[&spec.instance_id].endpoint.is_none());
    drop(state);
    let task = handler
        .reserve_task_network(
            "111",
            "us-east-1",
            &spec.subnet_id,
            &spec.security_group_ids,
            "new-ecs-task",
        )
        .unwrap();
    assert_ne!(task.private_ip, spec.private_ip);
}

#[tokio::test]
async fn interface_endpoints_enforce_live_security_groups_after_restore() {
    for service in ["logs", "ssm", "secretsmanager", "sts", "sqs", "kms"] {
        let db = TestDb::new();
        let handler = db.handler(7).unwrap();
        let (vpc, subnets, groups) = base(&handler).await;
        ok(
            &handler,
            &format!("Action=ModifyVpcAttribute&VpcId={vpc}&EnableDnsHostnames.Value=true"),
        )
        .await;
        ok(&handler,&format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.{service}&VpcEndpointType=Interface&SubnetId.1={}&SecurityGroupId.1={}&PrivateDnsEnabled=true",subnets[0],groups[1])).await;
        let source_ip = "10.80.2.4".parse().unwrap();
        let access = |handler: &Ec2Handler| {
            handler.vpc_endpoint_access(
                "111",
                "us-east-1",
                &subnets[1],
                source_ip,
                &groups[..1],
                service,
            )
        };
        assert!(!access(&handler));
        let ingress=format!("GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=443&IpPermissions.1.ToPort=443&IpPermissions.1.Groups.1.GroupId={}",groups[1],groups[0]);
        ok(
            &handler,
            &format!("Action=AuthorizeSecurityGroupIngress&{ingress}"),
        )
        .await;
        assert!(access(&handler));
        ok(
            &handler,
            &format!("Action=RevokeSecurityGroupIngress&{ingress}"),
        )
        .await;
        assert!(!access(&handler));
        ok(
            &handler,
            &format!("Action=AuthorizeSecurityGroupIngress&{ingress}"),
        )
        .await;
        drop(handler);
        let handler = db.handler(7).unwrap();
        assert!(access(&handler));
        assert!(!handler.vpc_endpoint_access(
            "111",
            "us-west-2",
            &subnets[1],
            source_ip,
            &groups[..1],
            service
        ));
        ok(&handler,&format!("Action=RevokeSecurityGroupEgress&GroupId={}&IpPermissions.1.IpProtocol=-1&IpPermissions.1.IpRanges.1.CidrIp=0.0.0.0%2F0",groups[0])).await;
        assert!(!access(&handler));
        ok(&handler,&format!("Action=AuthorizeSecurityGroupEgress&GroupId={}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=443&IpPermissions.1.ToPort=443&IpPermissions.1.Groups.1.GroupId={}",groups[0],groups[1])).await;
        assert!(access(&handler));
    }
}

async fn stopped_fixture(runtime: Arc<dyn InstanceRuntime>) -> (TestDb, Ec2Handler, InstanceSpec) {
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime.clone());
    let (_, subnets, groups) = base(&handler).await;
    let form=format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}",subnets[0],groups[1]);
    let request = super::tests::request("111", "us-east-1", &form);
    let spec = match handler
        .prepare_instance(&request, &Input::parse(&request).unwrap(), None)
        .unwrap()
    {
        PreparedInstance::Launch(spec) => spec,
        _ => panic!("new instance"),
    };
    drop(handler);
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime);
    (db, handler, spec)
}

#[tokio::test]
async fn instance_capacity_reaches_runtime_after_restore_and_invalid_types_allocate_nothing() {
    let db = TestDb::new();
    let runtime = super::tests::mock_runtime(false).await;
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime.clone());
    let (_, subnets, _) = base(&handler).await;
    let launch = |kind| {
        format!(
        "Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={kind}&MinCount=1&MaxCount=1&SubnetId={}",
        subnets[0]
    )
    };
    let other_architecture = match Architecture::NATIVE {
        Architecture::X86_64 => "t4g.small",
        Architecture::Arm64 => "t3.small",
    };
    let query = "Action=DescribeNetworkInterfaces";
    let before = ok(&handler, query).await;
    for (kind, code) in [
        ("t5.micro", "InvalidInstanceType"),
        (other_architecture, "InvalidParameterValue"),
    ] {
        let (status, body) = call(&handler, "111", "us-east-1", &launch(kind)).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
    }
    assert!(runtime.started_capacities.lock().unwrap().is_empty());
    assert_eq!(
        before.matches("<networkInterfaceId>").count(),
        ok(&handler, query)
            .await
            .matches("<networkInterfaceId>")
            .count()
    );

    let small = TEST_INSTANCE_TYPE.replace(".micro", ".small");
    let mut ids = Vec::new();
    for kind in [TEST_INSTANCE_TYPE, &small] {
        let instance = ok(&handler, &launch(kind)).await;
        ids.push(id(&instance, "instanceId"));
    }
    let expected = [1024, 2048].map(|memory_mib| InstanceCapacity {
        architecture: Architecture::NATIVE,
        vcpus: 2,
        memory_mib,
    });
    assert_eq!(*runtime.started_capacities.lock().unwrap(), expected);

    drop(handler);
    let mut restored = db.handler(7).unwrap();
    restored.runtime = Some(runtime.clone());
    for id in &ids {
        ok(
            &restored,
            &format!("Action=StartInstances&InstanceId.1={id}"),
        )
        .await;
    }
    assert_eq!(
        *runtime.started_capacities.lock().unwrap(),
        [expected, expected].concat()
    );
    for id in ids {
        ok(
            &restored,
            &format!("Action=TerminateInstances&InstanceId.1={id}"),
        )
        .await;
    }
}

#[test]
fn legacy_instance_records_preserve_the_original_demo_capacity() {
    let legacy = serde_json::json!({
        "instance_id": "i-legacy",
        "image_id": LOCAL_IMAGE_HTTP_ID,
        "instance_type": "t3.micro",
        "vpc_id": "vpc-legacy",
        "subnet_id": "subnet-legacy",
        "private_ip": "10.0.0.5",
        "security_group_ids": [],
        "guest_port": LOCAL_IMAGE_HTTP_PORT
    });
    let spec: InstanceSpec = serde_json::from_value(legacy).unwrap();
    assert_eq!(spec.capacity.architecture, Architecture::NATIVE);
    assert_eq!(spec.capacity.vcpus, 2);
    assert_eq!(spec.capacity.memory_mib, 1024);
}

#[tokio::test]
async fn ecs_root_volume_overrides_are_scoped_idempotent_and_survive_restart() {
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(super::tests::mock_runtime(false).await);
    let (_, subnet, _) = super::tests::instance_network(&handler).await;
    let parameter = match Architecture::NATIVE {
        Architecture::X86_64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
        }
        Architecture::Arm64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
        }
    };
    let ami = public_image_parameter(parameter).unwrap();
    let launch_default = format!("Action=RunInstances&ImageId={ami}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}");
    let launch = format!("{launch_default}&ClientToken=volume-test&BlockDeviceMapping.1.DeviceName=%2Fdev%2Fxvda&BlockDeviceMapping.1.Ebs.VolumeType=gp2");
    let before = db.count();
    let invalid = format!("{launch}&BlockDeviceMapping.1.Ebs.VolumeSize=29");
    let (status, body) = call(&handler, "111", "us-east-1", &invalid).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("InvalidParameterValue"), "{body}");
    let performance_override = format!("{launch_default}&BlockDeviceMapping.1.DeviceName=%2Fdev%2Fxvda&BlockDeviceMapping.1.Ebs.Iops=4500");
    let (status, body) = call(&handler, "111", "us-east-1", &performance_override).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("UnsupportedOperation"), "{body}");
    assert!(body.contains("BlockDeviceMapping.1.Ebs.Iops"), "{body}");
    assert_eq!(db.count(), before);

    let launch_valid = format!("{launch}&BlockDeviceMapping.1.Ebs.VolumeSize=64");
    let body = ok(&handler, &launch_valid).await;
    let instance = id(&body, "instanceId");
    let volume = id(&body, "volumeId");
    assert!(body.contains("<rootDeviceName>/dev/xvda</rootDeviceName>"));
    let replay = ok(
        &handler,
        &format!("{launch_valid}&BlockDeviceMapping.1.Ebs.DeleteOnTermination=true"),
    )
    .await;
    assert_eq!(id(&replay, "volumeId"), volume);
    let (_, mismatch) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{launch}&BlockDeviceMapping.1.Ebs.VolumeSize=80"),
    )
    .await;
    assert!(mismatch.contains("IdempotentParameterMismatch"));
    let default_volume = id(&ok(&handler, &launch_default).await, "volumeId");
    ok(
        &handler,
        &format!("Action=StopInstances&InstanceId.1={instance}"),
    )
    .await;
    drop(handler);

    let mut restored = db.handler(7).unwrap();
    restored.runtime = Some(super::tests::mock_runtime(false).await);
    let describe = format!("Action=DescribeVolumes&VolumeId.1={volume}");
    let actual = ok(&restored, &describe).await;
    assert!(actual.contains("<size>64</size>"));
    assert!(actual.contains("<volumeType>gp2</volumeType>"));
    assert!(!actual.contains("<iops>"));
    assert!(!actual.contains("<throughput>"));
    assert!(actual.contains(&format!("<instanceId>{instance}</instanceId>")));
    let gp3 = ok(
        &restored,
        &format!("Action=DescribeVolumes&VolumeId.1={default_volume}"),
    )
    .await;
    assert!(gp3.contains("<volumeType>gp3</volumeType>"), "{gp3}");
    assert!(gp3.contains("<iops>3000</iops>"), "{gp3}");
    assert!(gp3.contains("<throughput>125</throughput>"), "{gp3}");
    let (_, foreign) = call(&restored, "222", "us-east-1", &describe).await;
    assert!(foreign.contains("InvalidVolume.NotFound"));
    ok(
        &restored,
        &format!("Action=TerminateInstances&InstanceId.1={instance}"),
    )
    .await;
    let (_, removed) = call(&restored, "111", "us-east-1", &describe).await;
    assert!(removed.contains("InvalidVolume.NotFound"));
}

#[tokio::test]
async fn metadata_updates_commit_before_runtime_activation_and_survive_restore() {
    let db = TestDb::new();
    let runtime = super::tests::mock_runtime(false).await;
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime.clone());
    let (_, subnet, _) = super::tests::instance_network(&handler).await;
    let body = ok(&handler, &format!("Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}")).await;
    let instance = id(&body, "instanceId");
    let modify = format!("Action=ModifyInstanceMetadataOptions&InstanceId={instance}");
    let describe = format!("Action=DescribeInstances&InstanceId.1={instance}");
    let change = format!("{modify}&HttpTokens=optional&HttpEndpoint=disabled");
    let (status, _) = call(&handler, "222", "us-east-1", &change).await;
    assert_eq!(status, 400);
    let (_, dry) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{change}&DryRun=true"),
    )
    .await;
    assert!(dry.contains("DryRunOperation"));

    db.sql("CREATE TRIGGER fail_metadata BEFORE UPDATE ON ec2_records WHEN NEW.kind='instance' BEGIN SELECT RAISE(FAIL,'test metadata write failure'); END;");
    let (status, _) = call(&handler, "111", "us-east-1", &change).await;
    assert_eq!(status, 500);
    assert!(runtime.applied_metadata.lock().unwrap().is_none());
    assert!(ok(&handler, &describe)
        .await
        .contains("<httpEndpoint>enabled</httpEndpoint>"));
    db.sql("DROP TRIGGER fail_metadata;");

    let response = ok(&handler, &change).await;
    assert!(response.contains("<instanceMetadataOptions><state>pending</state>"));
    let expected = InstanceMetadataOptions {
        http_tokens: MetadataHttpTokens::Optional,
        http_endpoint: MetadataHttpEndpoint::Disabled,
    };
    assert_eq!(*runtime.applied_metadata.lock().unwrap(), Some(expected));
    assert!(ok(&handler, &describe)
        .await
        .contains("<metadataOptions><state>applied</state><httpTokens>optional</httpTokens>"));

    drop(handler);
    let restored = db.handler(7).unwrap();
    assert!(ok(&restored, &describe)
        .await
        .contains("<httpEndpoint>disabled</httpEndpoint>"));
    let response = ok(&restored, &format!("{modify}&HttpTokens=required")).await;
    assert!(response.contains("<httpEndpoint>disabled</httpEndpoint>"));
    assert!(response.contains("<httpTokens>required</httpTokens>"));
}

#[tokio::test]
async fn elastic_ip_association_survives_restore_and_releases_with_the_interface() {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    let runtime = super::tests::mock_runtime(false).await;
    let (db, handler, spec) = stopped_fixture(runtime.clone()).await;
    let allocate = "Action=AllocateAddress&Domain=vpc";
    let first_address = ok(&handler, allocate).await;
    let first = id(&first_address, "allocationId");
    let first_ip = id(&first_address, "publicIp");
    let second_address = ok(&handler, allocate).await;
    let second = id(&second_address, "allocationId");
    let second_ip = id(&second_address, "publicIp");
    let launch_binding = |allocation: &str| {
        format!(
            "Action=AssociateAddress&AllocationId={allocation}&InstanceId={}",
            spec.instance_id
        )
    };
    let (status, body) = call(&handler, "111", "us-east-1", &launch_binding(&first)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("Gateway.NotAttached"));
    let igw = id(
        &ok(&handler, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    let _ = ok(
        &handler,
        &format!(
            "Action=AttachInternetGateway&InternetGatewayId={igw}&VpcId={}",
            spec.vpc_id
        ),
    )
    .await;
    let first_association = id(
        &ok(&handler, &launch_binding(&first)).await,
        "associationId",
    );
    assert_eq!(
        id(
            &ok(&handler, &launch_binding(&first)).await,
            "associationId"
        ),
        first_association
    );
    let nat_request = |allocation: &str| {
        format!(
            "Action=CreateNatGateway&SubnetId={}&AllocationId={allocation}",
            spec.subnet_id
        )
    };
    let (_, body) = call(&handler, "111", "us-east-1", &nat_request(&first)).await;
    assert!(body.contains("Resource.AlreadyAssociated"), "{body}");
    let nat_allocation = id(&ok(&handler, allocate).await, "allocationId");
    let nat = id(
        &ok(&handler, &nat_request(&nat_allocation)).await,
        "natGatewayId",
    );
    let (_, body) = call(
        &handler,
        "111",
        "us-east-1",
        &launch_binding(&nat_allocation),
    )
    .await;
    assert!(body.contains("Resource.AlreadyAssociated"), "{body}");
    let _ = ok(
        &handler,
        &format!("Action=DeleteNatGateway&NatGatewayId={nat}"),
    )
    .await;

    let describe =
        |allocation: &str| format!("Action=DescribeAddresses&AllocationId.1={allocation}");
    db.sql("CREATE TRIGGER deny_eip_replacement BEFORE UPDATE ON ec2_records WHEN NEW.kind='eip' BEGIN SELECT RAISE(FAIL,'test EIP write failure'); END;");
    assert_eq!(
        call(&handler, "111", "us-east-1", &launch_binding(&second))
            .await
            .0,
        500
    );
    assert!(ok(&handler, &describe(&first))
        .await
        .contains(&first_association));
    assert!(!ok(&handler, &describe(&second))
        .await
        .contains("<associationId>"));
    db.sql("DROP TRIGGER deny_eip_replacement;");

    let spare = id(
        &ok(
            &handler,
            &format!(
                "Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={}",
                spec.subnet_id, spec.security_group_ids[0]
            ),
        )
        .await,
        "networkInterfaceId",
    );
    let spare_binding =
        format!("Action=AssociateAddress&AllocationId={first}&NetworkInterfaceId={spare}");
    let (status, body) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{spare_binding}&AllowReassociation=false"),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("Resource.AlreadyAssociated"));
    let second_association = id(
        &ok(&handler, &launch_binding(&second)).await,
        "associationId",
    );
    assert!(ok(&handler, &describe(&first)).await.contains(&first_ip));
    assert!(!ok(&handler, &describe(&first))
        .await
        .contains("<associationId>"));

    let third_association = id(&ok(&handler, &spare_binding).await, "associationId");
    let interface = ok(
        &handler,
        &format!("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={spare}"),
    )
    .await;
    assert_eq!(id(&interface, "associationId"), third_association);
    let _ = ok(
        &handler,
        &format!("Action=DisassociateAddress&AssociationId={third_association}"),
    )
    .await;
    assert!(!ok(&handler, &describe(&first))
        .await
        .contains("<associationId>"));
    let _ = ok(&handler, &spare_binding).await;
    let _ = ok(
        &handler,
        &format!("Action=DeleteNetworkInterface&NetworkInterfaceId={spare}"),
    )
    .await;
    assert!(!ok(&handler, &describe(&first))
        .await
        .contains("<associationId>"));

    drop(handler);
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime);
    let filtered = ok(&handler, &format!("Action=DescribeAddresses&Filter.1.Name=association-id&Filter.1.Value.1={second_association}")).await;
    assert_eq!(id(&filtered, "allocationId"), second);
    assert_eq!(id(&filtered, "instanceId"), spec.instance_id);
    let list = ok(
        &handler,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id),
    )
    .await;
    assert_eq!(id(&list, "ipAddress"), second_ip);
    assert!(list.contains(&format!("<publicIp>{second_ip}</publicIp>")));
    let _ = ok(
        &handler,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
    assert!(!ok(&handler, &describe(&second))
        .await
        .contains("<associationId>"));
    let _ = ok(
        &handler,
        &format!("Action=ReleaseAddress&AllocationId={second}"),
    )
    .await;
}

#[tokio::test]
async fn instance_source_dest_check_persists_on_the_primary_interface() {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html
    let (db, handler, spec) = stopped_fixture(super::tests::mock_runtime(false).await).await;
    let instance = spec.instance_id;
    let list = format!("Action=DescribeInstances&InstanceId.1={instance}");
    let read =
        format!("Action=DescribeInstanceAttribute&InstanceId={instance}&Attribute=sourceDestCheck");
    let write =
        format!("Action=ModifyInstanceAttribute&InstanceId={instance}&SourceDestCheck.Value=");
    assert!(ok(&handler, &read)
        .await
        .contains("<sourceDestCheck><value>true</value></sourceDestCheck>"));
    let (status, body) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{write}false&DryRun=true"),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("DryRunOperation"));
    let (status, body) = call(&handler, "222", "us-east-1", &format!("{write}false")).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("InvalidInstanceID.NotFound"));
    let (status, body) = call(&handler, "111", "us-east-1", &format!("{write}invalid")).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("InvalidParameterValue"));

    db.sql("CREATE TRIGGER deny_eni_update BEFORE UPDATE ON ec2_records WHEN NEW.kind='eni' BEGIN SELECT RAISE(FAIL,'test ENI write failure'); END;");
    assert_eq!(
        call(&handler, "111", "us-east-1", &format!("{write}false"))
            .await
            .0,
        500
    );
    assert!(ok(&handler, &read)
        .await
        .contains("<sourceDestCheck><value>true</value></sourceDestCheck>"));
    db.sql("DROP TRIGGER deny_eni_update;");

    assert!(ok(&handler, &format!("{write}false"))
        .await
        .contains("<return>true</return>"));
    drop(handler);
    let handler = db.handler(7).unwrap();
    let instance = ok(&handler, &list).await;
    assert_eq!(
        instance
            .matches("<sourceDestCheck>false</sourceDestCheck>")
            .count(),
        2
    );
    let eni = id(&instance, "networkInterfaceId");
    let network = ok(
        &handler,
        &format!("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={eni}"),
    )
    .await;
    assert!(network.contains("<sourceDestCheck>false</sourceDestCheck>"));
    assert!(ok(&handler, &read)
        .await
        .contains("<sourceDestCheck><value>false</value></sourceDestCheck>"));
}

#[tokio::test]
async fn start_instances_restores_same_identity_network_and_is_idempotent_and_scoped() {
    use std::sync::atomic::Ordering;
    let runtime = super::tests::mock_runtime(false).await;
    let (_db, handler, spec) = stopped_fixture(runtime.clone()).await;
    let key = ("111".into(), "us-east-1".into());
    let eni_id = handler.scopes.lock().unwrap()[&key].instances[&spec.instance_id]
        .eni_id
        .clone();
    let request = format!("Action=StartInstances&InstanceId.1={}", spec.instance_id);
    for (account, region) in [("222", "us-east-1"), ("111", "us-west-2")] {
        let (status, body) = call(&handler, account, region, &request).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("InvalidInstanceID.NotFound"));
    }
    let body = ok(&handler, &request).await;
    assert!(body.contains("<previousState><code>80</code><name>stopped</name>"));
    assert!(body.contains("<currentState><code>16</code><name>running</name>"));
    assert!(ok(&handler, &request)
        .await
        .contains("<previousState><code>16</code><name>running</name>"));
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
    {
        let states = handler.scopes.lock().unwrap();
        let scope = &states[&key];
        let current = &scope.instances[&spec.instance_id];
        assert_eq!(current.eni_id, eni_id);
        assert_eq!(current.spec.private_ip, spec.private_ip);
        assert_eq!(current.spec.security_group_ids, spec.security_group_ids);
        assert!(current.endpoint.is_some());
    }
    ok(
        &handler,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
    let (status, body) = call(&handler, "111", "us-east-1", &request).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("IncorrectInstanceState"));
}

#[tokio::test]
async fn instance_control_validates_batches_and_preserves_network_across_stop_and_restart() {
    use std::sync::atomic::Ordering;
    let runtime = super::tests::mock_runtime(false).await;
    let (db, mut handler, first) = stopped_fixture(runtime.clone()).await;
    let second = id(
        &ok(
            &handler,
            &format!("Action=RunInstances&ImageId={LOCAL_IMAGE_HTTP_ID}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}", first.subnet_id),
        )
        .await,
        "instanceId",
    );
    let first = first.instance_id;
    let ids = format!("InstanceId.1={first}&InstanceId.2={second}");
    let start = format!("Action=StartInstances&{ids}");
    let stop = format!("Action=StopInstances&{ids}");
    let key = ("111".into(), "us-east-1".into());
    let eni = handler.scopes.lock().unwrap()[&key].instances[&second]
        .eni_id
        .clone();

    let (status, error) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{start}&InstanceId.3=i-missing"),
    )
    .await;
    assert_eq!(status, 400);
    assert!(error.contains("InvalidInstanceID.NotFound"));
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
    assert_eq!(
        ok(&handler, &start).await.matches("<instanceId>").count(),
        2
    );

    for (suffix, code) in [
        ("&InstanceId.3=i-missing", "InvalidInstanceID.NotFound"),
        ("&Hibernate=true", "UnsupportedOperation"),
        ("&DryRun=true", "DryRunOperation"),
    ] {
        let (_, error) = call(&handler, "111", "us-east-1", &format!("{stop}{suffix}")).await;
        assert!(error.contains(code), "{error}");
        assert!(runtime.has_running_instances());
    }
    runtime.fail_stop.store(true, Ordering::SeqCst);
    assert_eq!(call(&handler, "111", "us-east-1", &stop).await.0, 500);
    {
        let states = handler.scopes.lock().unwrap();
        let instances = &states[&key].instances;
        assert!(instances[&first].state == InstanceState::Stopping);
        assert!(instances[&first].endpoint.is_none());
        assert!(instances[&second].state == InstanceState::Running);
    }
    runtime.fail_stop.store(false, Ordering::SeqCst);
    let body = ok(&handler, &format!("{stop}&InstanceId.3={first}")).await;
    assert_eq!(
        body.matches("<currentState><code>80</code><name>stopped")
            .count(),
        2
    );
    assert_eq!(
        ok(&handler, &stop)
            .await
            .matches("<previousState><code>80</code><name>stopped")
            .count(),
        2
    );

    handler = db.handler(7).unwrap();
    {
        let states = handler.scopes.lock().unwrap();
        let scope = &states[&key];
        assert!(scope.instances[&first].state == InstanceState::Stopped);
        assert!(scope.instances[&second].state == InstanceState::Stopped);
        assert_eq!(scope.instances[&second].eni_id, eni);
        assert!(scope.network_interfaces.contains_key(&eni));
    }
    handler.runtime = Some(runtime.clone());
    assert_eq!(
        ok(&handler, &start)
            .await
            .matches("<currentState><code>16</code><name>running")
            .count(),
        2
    );
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 4);
    ok(&handler, &format!("Action=TerminateInstances&{ids}")).await;
}

#[tokio::test]
async fn start_failures_retain_stopped_configuration_without_endpoint_and_allow_retry() {
    use std::sync::atomic::Ordering;
    let runtime = super::tests::mock_runtime(true).await;
    let (db, handler, spec) = stopped_fixture(runtime.clone()).await;
    let request = format!("Action=StartInstances&InstanceId.1={}", spec.instance_id);
    let (status, error) = call(&handler, "111", "us-east-1", &request).await;
    assert_eq!(status, 500);
    assert!(error.contains("<Code>InternalError</Code>"));
    assert!(error.contains("LocallyCloud could not prepare the built-in EC2 image"));
    assert!(ok(
        &handler,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id)
    )
    .await
    .contains("<name>stopped</name>"));
    assert!(handler
        .resolve_target(
            "111",
            "us-east-1",
            &spec.vpc_id,
            spec.private_ip,
            spec.guest_port
        )
        .is_none());
    runtime.fail_start.store(false, Ordering::SeqCst);
    db.sql("CREATE TRIGGER deny_start_intent BEFORE UPDATE ON ec2_records WHEN NEW.kind='instance' BEGIN SELECT RAISE(FAIL,'test intent failure'); END;");
    assert_eq!(call(&handler, "111", "us-east-1", &request).await.0, 500);
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
    db.sql("DROP TRIGGER deny_start_intent;");
    *runtime.persistence_failure.lock().unwrap() = Some(db.database.clone());
    assert_eq!(call(&handler, "111", "us-east-1", &request).await.0, 500);
    assert!(!runtime.has_running_instances());
    {
        let states = handler.scopes.lock().unwrap();
        let current = &states[&("111".into(), "us-east-1".into())].instances[&spec.instance_id];
        assert!(current.state == InstanceState::Stopped);
        assert!(current.endpoint.is_none());
    }
    let restored = db.handler(7).unwrap();
    assert!(ok(
        &restored,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id)
    )
    .await
    .contains("<name>stopped</name>"));
    db.sql("DROP TRIGGER reject_instance_commit;");
    *runtime.persistence_failure.lock().unwrap() = None;
    ok(&handler, &request).await;
    ok(
        &handler,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
}

struct BarrierRuntime {
    inner: Arc<dyn InstanceRuntime>,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}
#[async_trait]
impl InstanceRuntime for BarrierRuntime {
    async fn start_instance(
        &self,
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<(), InstanceStartError> {
        self.entered.notify_one();
        self.release.notified().await;
        self.inner.start_instance(spec, identity).await
    }
    async fn connect_instance(&self, id: &str, port: u16) -> Result<TcpStream, String> {
        self.inner.connect_instance(id, port).await
    }
    async fn stop_instance(&self, id: &str) -> Result<(), String> {
        self.inner.stop_instance(id).await
    }
    async fn instance_running(&self, id: &str) -> bool {
        self.inner.instance_running(id).await
    }
}

#[tokio::test]
async fn cancelled_start_and_run_retain_operation_permit_until_lifecycle_finishes() {
    for action in ["StartInstances", "RunInstances"] {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let runtime = Arc::new(BarrierRuntime {
            inner: super::tests::mock_runtime(false).await,
            entered: entered.clone(),
            release: release.clone(),
        });
        let (_db, handler, spec) = stopped_fixture(runtime).await;
        let handler = Arc::new(handler);
        let form = if action == "StartInstances" {
            format!("Action=StartInstances&InstanceId.1={}", spec.instance_id)
        } else {
            format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}",spec.subnet_id,spec.security_group_ids[0])
        };
        let owner = handler.clone();
        let client = tokio::spawn(async move { call(&owner, "111", "us-east-1", &form).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        let id = handler.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())]
            .instances
            .values()
            .find(|instance| instance.state == InstanceState::Pending)
            .unwrap()
            .spec
            .instance_id
            .clone();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        let owner = handler.clone();
        let mut terminate = tokio::spawn(async move {
            call(
                &owner,
                "111",
                "us-east-1",
                &format!("Action=TerminateInstances&InstanceId.1={id}"),
            )
            .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), &mut terminate)
                .await
                .is_err()
        );
        release.notify_one();
        let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(3), terminate)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<previousState><code>16</code><name>running</name>"));
    }
}

#[tokio::test]
async fn start_rejects_missing_index_gaps_and_nonstartable_states_without_side_effects() {
    let runtime = super::tests::mock_runtime(false).await;
    let (_db, handler, spec) = stopped_fixture(runtime.clone()).await;
    for (form, code) in [
        ("Action=StartInstances".to_owned(), "MissingParameter"),
        (
            format!("Action=StartInstances&InstanceId.2={}", spec.instance_id),
            "InvalidParameterValue",
        ),
    ] {
        let (status, body) = call(&handler, "111", "us-east-1", &form).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(code));
    }
    for state in [
        InstanceState::Pending,
        InstanceState::ShuttingDown,
        InstanceState::Terminated,
    ] {
        handler
            .scopes
            .lock()
            .unwrap()
            .get_mut(&("111".into(), "us-east-1".into()))
            .unwrap()
            .instances
            .get_mut(&spec.instance_id)
            .unwrap()
            .state = state;
        let (status, body) = call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=StartInstances&InstanceId.1={}", spec.instance_id),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("IncorrectInstanceState"));
    }
    assert_eq!(runtime.starts.load(std::sync::atomic::Ordering::SeqCst), 0);
}

async fn live_fixture(runtime: Arc<dyn InstanceRuntime>) -> (TestDb, Ec2Handler, InstanceSpec) {
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime);
    let (_, subnets, groups) = base(&handler).await;
    let body=ok(&handler,&format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}",subnets[0],groups[1])).await;
    let id = id(&body, "instanceId");
    let spec = handler.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())].instances[&id]
        .spec
        .clone();
    (db, handler, spec)
}

struct RecoveringRuntime {
    guest: Arc<super::tests::MockInstanceRuntime>,
    attempts: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
    ecs_boot: Option<&'static str>,
}

#[async_trait]
impl InstanceRuntime for RecoveringRuntime {
    fn supports_orphan_recovery(&self) -> bool {
        true
    }

    async fn recover_instance(&self, id: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        self.attempts.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err("injected runtime failure".into());
        }
        self.guest.stop_instance(id).await
    }

    async fn start_instance(
        &self,
        spec: &InstanceSpec,
        identity: InstanceLaunchIdentity<'_>,
    ) -> Result<(), InstanceStartError> {
        self.guest.start_instance(spec, identity).await
    }

    async fn connect_instance(&self, id: &str, port: u16) -> Result<TcpStream, String> {
        self.guest.connect_instance(id, port).await
    }

    async fn stop_instance(&self, id: &str) -> Result<(), String> {
        if self.fail.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("injected runtime failure".into());
        }
        self.guest.stop_instance(id).await
    }

    async fn instance_running(&self, id: &str) -> bool {
        self.guest.instance_running(id).await
    }

    async fn connected_ecs_boot(&self, account: &str, region: &str, id: &str) -> Option<String> {
        if account != "111" || region != "us-east-1" || !self.instance_running(id).await {
            return None;
        }
        self.ecs_boot.map(str::to_owned)
    }
}

#[tokio::test]
async fn legacy_recovery_requires_an_instance_in_the_selected_encrypted_state() {
    let (db, handler, spec) = live_fixture(super::tests::mock_runtime(false).await).await;
    let cipher = StateCipher::with_key(&[7; 32]);
    let wrong_key = StateCipher::with_key(&[8; 32]);
    let id = &spec.instance_id;
    assert!(persistence::verify_legacy_instance(&db.database, &cipher, id).is_ok());
    assert!(persistence::verify_legacy_instance(&db.database, &wrong_key, id).is_err());
    assert!(
        persistence::verify_legacy_instance(&db.database, &cipher, "i-00000000000000000").is_err()
    );
    ok(
        &handler,
        &format!("Action=TerminateInstances&InstanceId.1={id}"),
    )
    .await;
    assert!(persistence::verify_legacy_instance(&db.database, &cipher, id).is_err());
}

#[tokio::test]
async fn run_instances_rolls_back_when_running_state_cannot_be_saved() {
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    let runtime = super::tests::mock_runtime(false).await;
    handler.runtime = Some(runtime.clone());
    let (_, subnets, groups) = base(&handler).await;
    *runtime.persistence_failure.lock().unwrap() = Some(db.database.clone());
    let request = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}&SecurityGroupId.1={}", subnets[0], groups[1]);
    assert_eq!(call(&handler, "111", "us-east-1", &request).await.0, 500);
    assert!(!runtime.has_running_instances());
    let restored = db.handler(7).unwrap();
    let state = restored.scopes.lock().unwrap();
    let scope = &state[&("111".into(), "us-east-1".into())];
    assert!(scope.instances.is_empty());
    assert!(scope.network_interfaces.is_empty());
}

#[tokio::test]
async fn orphan_recovery_is_scoped_retryable_and_empty_after_a_clean_restart() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let runtime = Arc::new(RecoveringRuntime {
        guest: super::tests::mock_runtime(false).await,
        attempts: AtomicUsize::new(0),
        fail: AtomicBool::new(true),
        ecs_boot: None,
    });
    let (db, prior, spec) = live_fixture(runtime.clone()).await;
    drop(prior);
    let restore = || Arc::new(db.handler_with_runtime(7, Some(runtime.clone())).unwrap());
    let first = restore();
    let id = spec.instance_id;
    let describe = format!("Action=DescribeInstances&InstanceId.1={id}");
    let start = format!("Action=StartInstances&InstanceId.1={id}");
    let stop = format!("Action=StopInstances&InstanceId.1={id}");
    assert!(ok(&first, &describe)
        .await
        .contains("<name>stopping</name>"));
    first.start_orphan_recovery().unwrap().await.unwrap();
    assert!(runtime.instance_running(&id).await);
    assert_eq!(call(&first, "111", "us-east-1", &start).await.0, 400);
    assert_eq!(call(&first, "222", "us-east-1", &stop).await.0, 400);
    ok(&first, "Action=DescribeVpcs").await;

    let second = restore();
    assert!(ok(&second, &describe)
        .await
        .contains("<name>stopping</name>"));
    runtime.fail.store(false, Ordering::Relaxed);
    second.start_orphan_recovery().unwrap().await.unwrap();
    assert!(ok(&second, &describe)
        .await
        .contains("<name>running</name>"));
    assert!(runtime.instance_running(&id).await);
    ok(&second, &stop).await;
    assert!(!runtime.instance_running(&id).await);
    let clean = restore();
    assert!(clean.start_orphan_recovery().is_none());
    assert_eq!(runtime.attempts.load(Ordering::Relaxed), 2);
    ok(&clean, &start).await;
    ok(
        &clean,
        &format!("Action=TerminateInstances&InstanceId.1={id}"),
    )
    .await;
}

#[tokio::test]
async fn interrupted_termination_retries_root_volume_cleanup_without_ecs_registration() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let runtime = Arc::new(RecoveringRuntime {
        guest: super::tests::mock_runtime(false).await,
        attempts: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        ecs_boot: None,
    });
    let db = TestDb::new();
    let mut handler = db.handler(7).unwrap();
    handler.runtime = Some(runtime.clone());
    let (_, subnet, _) = super::tests::instance_network(&handler).await;
    let parameter = match Architecture::NATIVE {
        Architecture::X86_64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
        }
        Architecture::Arm64 => {
            "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
        }
    };
    let ami = public_image_parameter(parameter).unwrap();
    let launched = ok(&handler, &format!("Action=RunInstances&ImageId={ami}&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}")).await;
    let instance = id(&launched, "instanceId");
    let volume = id(&launched, "volumeId");
    let describe = format!("Action=DescribeInstances&InstanceId.1={instance}");
    let describe_volume = format!("Action=DescribeVolumes&VolumeId.1={volume}");
    let terminate = format!("Action=TerminateInstances&InstanceId.1={instance}");

    runtime.fail.store(true, Ordering::Relaxed);
    assert_eq!(call(&handler, "111", "us-east-1", &terminate).await.0, 500);
    ok(&handler, &describe_volume).await;
    drop(handler);

    let restored = Arc::new(db.handler_with_runtime(7, Some(runtime.clone())).unwrap());
    restored.start_orphan_recovery().unwrap().await.unwrap();
    assert!(runtime.instance_running(&instance).await);
    ok(&restored, &describe_volume).await;
    drop(restored);

    runtime.fail.store(false, Ordering::Relaxed);
    let recovered = Arc::new(db.handler_with_runtime(7, Some(runtime.clone())).unwrap());
    recovered.start_orphan_recovery().unwrap().await.unwrap();
    let observed = ok(&recovered, &describe).await;
    assert!(observed.contains("<name>terminated</name>"), "{observed}");
    let (status, error) = call(&recovered, "111", "us-east-1", &describe_volume).await;
    assert_eq!(status, 400, "{error}");
    assert!(error.contains("InvalidVolume.NotFound"));
    assert!(!runtime.instance_running(&instance).await);
    ok(&recovered, &terminate).await;
    let clean = Arc::new(db.handler_with_runtime(7, Some(runtime.clone())).unwrap());
    assert!(clean.start_orphan_recovery().is_none());
    assert_eq!(runtime.attempts.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn connected_host_termination_intent_recovers_after_an_interrupted_stop() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let runtime = Arc::new(RecoveringRuntime {
        guest: super::tests::mock_runtime(false).await,
        attempts: AtomicUsize::new(0),
        fail: AtomicBool::new(true),
        ecs_boot: Some("boot-a"),
    });
    let (db, prior, spec) = live_fixture(runtime.clone()).await;
    let id = spec.instance_id;
    let terminate = format!("Action=TerminateInstances&InstanceId.1={id}");
    assert_eq!(call(&prior, "111", "us-east-1", &terminate).await.0, 500);
    assert!(prior
        .ecs_host_terminated_at("111", "us-east-1", &id, "boot-a")
        .is_none());
    drop(prior);

    runtime.fail.store(false, Ordering::Relaxed);
    let restored = Arc::new(db.handler_with_runtime(7, Some(runtime.clone())).unwrap());
    restored.start_orphan_recovery().unwrap().await.unwrap();
    let describe = format!("Action=DescribeInstances&InstanceId.1={id}");
    assert!(ok(&restored, &describe)
        .await
        .contains("<name>terminated</name>"));
    let completed = restored
        .ecs_host_terminated_at("111", "us-east-1", &id, "boot-a")
        .unwrap();
    assert!(restored
        .ecs_host_terminated_at("111", "us-east-1", &id, "boot-stale")
        .is_none());
    assert!(restored
        .ecs_host_terminated_at("222", "us-east-1", &id, "boot-a")
        .is_none());
    ok(&restored, &terminate).await;
    let clean = db.handler_with_runtime(7, Some(runtime)).unwrap();
    assert_eq!(
        clean.ecs_host_terminated_at("111", "us-east-1", &id, "boot-a"),
        Some(completed)
    );
}

#[tokio::test]
async fn clean_restart_resumes_the_running_instance_and_respects_explicit_stop() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let runtime = super::tests::mock_runtime(false).await;
    let (db, handler, spec) = live_fixture(runtime.clone()).await;
    let stopped = ok(&handler, &format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={}", spec.subnet_id)).await;
    let stopped = id(&stopped, "instanceId");
    let stop = format!("Action=StopInstances&InstanceId.1={stopped}");
    ok(&handler, &stop).await;
    handler.shutdown().await;
    assert!(!runtime.has_running_instances());
    {
        let states = handler.scopes.lock().unwrap();
        let scope = &states[&("111".into(), "us-east-1".into())];
        let instance = &scope.instances[&spec.instance_id];
        assert!(instance.state == InstanceState::Stopped);
        assert!(instance.resume_on_restart);
        assert!(!scope.instances[&stopped].resume_on_restart);
        assert!(instance.endpoint.is_none());
        assert_eq!(
            scope.network_interfaces[&instance.eni_id].private_ip,
            spec.private_ip
        );
    }
    drop(handler);
    let fresh = super::tests::mock_runtime(false).await;
    let runtime = Arc::new(RecoveringRuntime {
        guest: fresh.clone(),
        attempts: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        ecs_boot: None,
    });
    let restored = Arc::new(db.handler_with_runtime(7, Some(runtime)).unwrap());
    let before = ok(
        &restored,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id),
    )
    .await;
    assert!(before.contains("<name>stopped</name>"));
    assert!(restored
        .resolve_target(
            "111",
            "us-east-1",
            &spec.vpc_id,
            spec.private_ip,
            spec.guest_port
        )
        .is_none());
    restored.start_orphan_recovery().unwrap().await.unwrap();
    assert!(fresh.has_running_instances());
    assert_eq!(fresh.starts.load(Ordering::SeqCst), 1);
    let after = ok(
        &restored,
        &format!("Action=DescribeInstances&InstanceId.1={}", spec.instance_id),
    )
    .await;
    assert!(after.contains(&format!(
        "<privateIpAddress>{}</privateIpAddress>",
        spec.private_ip
    )));
    assert!(after.contains("<name>running</name>"));
    let before = ok(
        &restored,
        &format!("Action=DescribeInstances&InstanceId.1={stopped}"),
    )
    .await;
    assert!(before.contains("<name>stopped</name>"));
    assert!(!fresh.instance_running(&stopped).await);
    ok(
        &restored,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
}

#[tokio::test]
async fn explicit_stop_cancels_a_failed_automatic_resume() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let (db, handler, spec) = live_fixture(super::tests::mock_runtime(false).await).await;
    handler.shutdown().await;
    let failing = Arc::new(RecoveringRuntime {
        guest: super::tests::mock_runtime(true).await,
        attempts: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
        ecs_boot: None,
    });
    let restored = Arc::new(db.handler_with_runtime(7, Some(failing.clone())).unwrap());
    restored.start_orphan_recovery().unwrap().await.unwrap();
    let id = &spec.instance_id;
    assert!(!failing.instance_running(id).await);
    assert_eq!(failing.guest.starts.load(Ordering::SeqCst), 1);
    let stop = format!("Action=StopInstances&InstanceId.1={id}");
    assert!(ok(&restored, &stop).await.contains("<name>stopped</name>"));
    let next = Arc::new(db.handler_with_runtime(7, Some(failing)).unwrap());
    assert!(next.start_orphan_recovery().is_none());
}

#[tokio::test]
async fn shutdown_failures_keep_ownership_without_endpoint_and_never_revive_terminated_instances() {
    use std::sync::atomic::Ordering;
    let runtime = super::tests::mock_runtime(false).await;
    let (db, handler, spec) = live_fixture(runtime.clone()).await;
    runtime.fail_stop.store(true, Ordering::SeqCst);
    handler.shutdown().await;
    {
        let states = handler.scopes.lock().unwrap();
        let scope = &states[&("111".into(), "us-east-1".into())];
        let instance = &scope.instances[&spec.instance_id];
        assert!(instance.state == InstanceState::ShuttingDown);
        assert!(instance.endpoint.is_none());
        assert!(scope.network_interfaces.contains_key(&instance.eni_id));
    }
    assert!(runtime.has_running_instances());
    assert!(handler
        .resolve_target(
            "111",
            "us-east-1",
            &spec.vpc_id,
            spec.private_ip,
            spec.guest_port
        )
        .is_none());
    runtime.fail_stop.store(false, Ordering::SeqCst);
    db.sql("CREATE TRIGGER deny_shutdown BEFORE UPDATE ON ec2_records WHEN NEW.kind='instance' BEGIN SELECT RAISE(FAIL,'test shutdown failure'); END;");
    handler.shutdown().await;
    assert!(!runtime.has_running_instances());
    assert!(
        handler.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())].instances
            [&spec.instance_id]
            .endpoint
            .is_none()
    );
    let restored = db.handler(7).unwrap();
    assert!(
        restored.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())].instances
            [&spec.instance_id]
            .state
            == InstanceState::Stopped
    );
    db.sql("DROP TRIGGER deny_shutdown;");
    handler.shutdown().await;
    ok(
        &handler,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
    handler.shutdown().await;
    let restored = db.handler(7).unwrap();
    let states = restored.scopes.lock().unwrap();
    let scope = &states[&("111".into(), "us-east-1".into())];
    let instance = &scope.instances[&spec.instance_id];
    assert!(instance.state == InstanceState::Terminated);
    assert!(!scope.network_interfaces.contains_key(&instance.eni_id));
}

#[tokio::test]
async fn old_proxy_exit_callback_and_listener_cannot_claim_resumed_generation() {
    let runtime = super::tests::mock_runtime(false).await;
    let (_db, handler, spec) = live_fixture(runtime).await;
    let key = ("111".into(), "us-east-1".into());
    let old = handler.scopes.lock().unwrap()[&key].instances[&spec.instance_id]
        .endpoint
        .unwrap();
    handler.shutdown().await;
    ok(
        &handler,
        &format!("Action=StartInstances&InstanceId.1={}", spec.instance_id),
    )
    .await;
    let fresh = handler.scopes.lock().unwrap()[&key].instances[&spec.instance_id]
        .endpoint
        .unwrap();
    assert_ne!(fresh, old);
    handler
        .mark_terminated(&key, &spec.instance_id, Some(old))
        .await
        .unwrap();
    assert!(
        handler.scopes.lock().unwrap()[&key].instances[&spec.instance_id].state
            == InstanceState::Running
    );
    if let Ok(mut socket) = TcpStream::connect(old).await {
        let _ = socket
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut data = [0u8; 128];
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), socket.read(&mut data)).await;
        assert!(!matches!(result,Ok(Ok(size)) if size>0));
    }
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while TcpStream::connect(old).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("old proxy listener must close instead of serving a fresh generation");
    ok(
        &handler,
        &format!(
            "Action=TerminateInstances&InstanceId.1={}",
            spec.instance_id
        ),
    )
    .await;
}

#[tokio::test]
async fn security_group_tags_and_rule_descriptions_restore_atomically() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let vpc = id(
        &ok(&handler, "Action=CreateVpc&CidrBlock=10.81.0.0%2F16").await,
        "vpcId",
    );
    let create = format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=tagged&GroupDescription=tagged&TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.1.Key=Owner&TagSpecification.1.Tag.1.Value=Accounting%26Ops");
    let group = id(&ok(&handler, &create).await, "groupId");
    let cidr_rule = format!("GroupId={group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=443&IpPermissions.1.ToPort=443&IpPermissions.1.IpRanges.1.CidrIp=10.81.1.0%2F24");
    let description = "IpPermissions.1.IpRanges.1.Description=delivery%26worker";
    let authorized = ok(
        &handler,
        &format!("Action=AuthorizeSecurityGroupIngress&{cidr_rule}&{description}"),
    )
    .await;
    assert!(authorized.contains("<description>delivery&amp;worker</description>"));
    let (_, duplicate) = call(&handler,"111","us-east-1",&format!("Action=AuthorizeSecurityGroupIngress&{cidr_rule}&IpPermissions.1.IpRanges.1.Description=different")).await;
    assert!(duplicate.contains("<Code>InvalidPermission.Duplicate</Code>"));
    let sg_rule = format!("GroupId={group}&IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=8080&IpPermissions.1.ToPort=8080&IpPermissions.1.Groups.1.GroupId={group}");
    ok(&handler,&format!("Action=AuthorizeSecurityGroupEgress&{sg_rule}&IpPermissions.1.Groups.1.Description=service-to-service")).await;
    drop(handler);
    let handler = db.handler(7).unwrap();
    let xml = ok(
        &handler,
        &format!("Action=DescribeSecurityGroups&GroupId.1={group}"),
    )
    .await;
    assert!(xml.contains(
        "<tagSet><item><key>Owner</key><value>Accounting&amp;Ops</value></item></tagSet>"
    ));
    assert!(
        xml.contains("<cidrIp>10.81.1.0/24</cidrIp><description>delivery&amp;worker</description>")
    );
    assert!(xml.contains("<description>service-to-service</description>"));
    let stored = handler
        .scopes
        .lock()
        .unwrap()
        .get(&("111".into(), "us-east-1".into()))
        .unwrap()
        .security_groups
        .get(&group)
        .unwrap()
        .clone();
    let mut legacy = serde_json::to_value(&stored).unwrap();
    legacy.as_object_mut().unwrap().remove("tags");
    for direction in ["ingress", "egress"] {
        for rule in legacy[direction].as_array_mut().unwrap() {
            rule.as_object_mut().unwrap().remove("description");
        }
    }
    let legacy: SecurityGroup = serde_json::from_value(legacy).unwrap();
    assert!(legacy.tags.is_empty());
    assert!(legacy.ingress.iter().all(|rule| rule.description.is_none()));
    // Description is metadata, never part of revoke identity.
    ok(
        &handler,
        &format!("Action=RevokeSecurityGroupIngress&{cidr_rule}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=RevokeSecurityGroupEgress&{sg_rule}"),
    )
    .await;
    let before = db.count();
    for invalid in [
        "TagSpecification.1.ResourceType=instance&TagSpecification.1.Tag.1.Key=x",
        "TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.1.Key=aws%3Aowner",
        "TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.2.Key=x",
        "TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.1.Key=x&TagSpecification.1.Tag.2.Key=x",
    ] {
        let (status, _) = call(&handler,"111","us-east-1",&format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=invalid&GroupDescription=invalid&{invalid}")).await;
        assert_eq!(status,400);
        assert_eq!(db.count(),before);
    }
    db.sql("CREATE TRIGGER reject_sg_insert BEFORE INSERT ON ec2_records WHEN NEW.kind = 'sg' BEGIN SELECT RAISE(ABORT, 'forced SG failure'); END;");
    let (status, _) = call(
        &handler,
        "111",
        "us-east-1",
        &create.replace("GroupName=tagged", "GroupName=failed"),
    )
    .await;
    assert_eq!(status, 500);
    assert!(!ok(&handler, "Action=DescribeSecurityGroups")
        .await
        .contains("<groupName>failed</groupName>"));
    assert_eq!(db.count(), before);
}

#[tokio::test]
async fn default_group_self_permission_is_revocable_and_legacy_migration_is_one_way() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let vpc = id(
        &ok(&handler, "Action=CreateVpc&CidrBlock=10.92.0.0%2F16").await,
        "vpcId",
    );
    let subnet = id(
        &ok(
            &handler,
            &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.92.1.0%2F24"),
        )
        .await,
        "subnetId",
    );
    let sg = id(
        &ok(
            &handler,
            &format!("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}"),
        )
        .await,
        "groupId",
    );
    let source = handler
        .reserve_task_network(
            "111",
            "us-east-1",
            &subnet,
            std::slice::from_ref(&sg),
            "source",
        )
        .unwrap();
    let target = handler
        .reserve_task_network(
            "111",
            "us-east-1",
            &subnet,
            std::slice::from_ref(&sg),
            "target",
        )
        .unwrap();
    let endpoint = "127.0.0.1:15432".parse().unwrap();
    assert!(target.set_endpoint(5432, endpoint));
    assert!(handler
        .private_tcp_access("111", "us-east-1", &source.eni_id, target.private_ip, 5432)
        .is_some());
    let rule =
        format!("GroupId={sg}&IpPermissions.1.IpProtocol=-1&IpPermissions.1.Groups.1.GroupId={sg}");
    let (status, body) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("Action=AuthorizeSecurityGroupIngress&{rule}"),
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("InvalidPermission.Duplicate"));
    ok(
        &handler,
        &format!("Action=RevokeSecurityGroupIngress&{rule}"),
    )
    .await;
    assert!(handler
        .private_tcp_access("111", "us-east-1", &source.eni_id, target.private_ip, 5432)
        .is_none());
    drop(source);
    drop(target);
    drop(handler);
    let handler = db.handler(7).unwrap();
    let describe = format!("Action=DescribeSecurityGroups&GroupId.1={sg}");
    assert!(ok(&handler, &describe)
        .await
        .contains("<ipPermissions></ipPermissions>"));
    drop(handler);
    db.sql("UPDATE ec2_records SET version=1 WHERE kind='sg'");
    let handler = db.handler(7).unwrap();
    assert!(ok(&handler, &describe)
        .await
        .contains(&format!("<groupId>{sg}</groupId></item></groups>")));
    ok(
        &handler,
        &format!("Action=RevokeSecurityGroupIngress&{rule}"),
    )
    .await;
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(ok(&handler, &describe)
        .await
        .contains("<ipPermissions></ipPermissions>"));
}

#[tokio::test]
async fn security_group_permission_batches_are_atomic_and_support_multiple_peers() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, _, groups) = base(&handler).await;
    let sg = &groups[0];
    let first = "IpPermissions.1.IpProtocol=tcp&IpPermissions.1.FromPort=80&IpPermissions.1.ToPort=80&IpPermissions.1.IpRanges.1.CidrIp=10.80.1.0%2F24&IpPermissions.1.IpRanges.2.CidrIp=10.80.2.0%2F24";
    let second = "IpPermissions.2.IpProtocol=tcp&IpPermissions.2.FromPort=443&IpPermissions.2.ToPort=443&IpPermissions.2.Groups.1.GroupId=".to_string() + &groups[1];
    let batch = format!("GroupId={sg}&{first}&{second}");
    for direction in ["Ingress", "Egress"] {
        ok(
            &handler,
            &format!("Action=AuthorizeSecurityGroup{direction}&{batch}"),
        )
        .await;
        let before = ok(
            &handler,
            &format!("Action=DescribeSecurityGroups&GroupId.1={sg}"),
        )
        .await;
        let invalid = batch.replace(
            "IpPermissions.2.FromPort=443",
            "IpPermissions.2.FromPort=444",
        );
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroup{direction}&{invalid}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            ok(
                &handler,
                &format!("Action=DescribeSecurityGroups&GroupId.1={sg}")
            )
            .await,
            before
        );
        let missing = batch.replace(
            &format!("Groups.1.GroupId={}", groups[1]),
            "Groups.1.GroupId=sg-missing",
        );
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroup{direction}&{missing}")
            )
            .await
            .0,
            400
        );
        assert_eq!(
            ok(
                &handler,
                &format!("Action=DescribeSecurityGroups&GroupId.1={sg}")
            )
            .await,
            before
        );
        db.sql("CREATE TRIGGER fail_batch BEFORE UPDATE ON ec2_records WHEN OLD.kind='sg' BEGIN SELECT RAISE(ABORT,'fixture'); END;");
        assert_eq!(
            call(
                &handler,
                "111",
                "us-east-1",
                &format!("Action=RevokeSecurityGroup{direction}&{batch}")
            )
            .await
            .0,
            500
        );
        assert_eq!(
            ok(
                &handler,
                &format!("Action=DescribeSecurityGroups&GroupId.1={sg}")
            )
            .await,
            before
        );
        db.sql("DROP TRIGGER fail_batch;");
        ok(
            &handler,
            &format!("Action=RevokeSecurityGroup{direction}&{batch}"),
        )
        .await;
    }
    drop(handler);
    let restored = db.handler(7).unwrap();
    assert!(ok(
        &restored,
        &format!("Action=DescribeSecurityGroups&GroupId.1={sg}")
    )
    .await
    .contains("<ipPermissions></ipPermissions>"));
    assert!(ok(&restored, &format!("Action=DescribeVpcs&VpcId.1={vpc}"))
        .await
        .contains(&vpc));
}

#[tokio::test]
async fn vpc_subnet_tags_restore_and_filter_without_retagging_default_resources() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let vpc = id(&ok(&handler, "Action=CreateVpc&CidrBlock=10.93.0.0%2F16&TagSpecification.1.ResourceType=vpc&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=tagged-vpc").await, "vpcId");
    let subnet = id(&ok(&handler, &format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.93.1.0%2F24&TagSpecification.1.ResourceType=subnet&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=tagged-subnet")).await, "subnetId");
    drop(handler);
    let handler = db.handler(7).unwrap();
    for (operation, resource, name) in [
        ("DescribeVpcs", &vpc, "tagged-vpc"),
        ("DescribeSubnets", &subnet, "tagged-subnet"),
    ] {
        let result = ok(
            &handler,
            &format!("Action={operation}&Filter.1.Name=tag:Name&Filter.1.Value.1={name}"),
        )
        .await;
        assert!(result.contains(resource));
        assert!(result.contains(&format!("<key>Name</key><value>{name}</value>")));
        assert!(!ok(
            &handler,
            &format!("Action={operation}&Filter.1.Name=tag:Name&Filter.1.Value.1=other")
        )
        .await
        .contains(resource));
    }
    assert!(!ok(
        &handler,
        &format!("Action=DescribeSecurityGroups&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}")
    )
    .await
    .contains("<key>Name</key>"));
}

#[tokio::test]
async fn endpoint_tags_restore_filter_update_and_disappear_on_delete() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, _, _) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    let create = format!(
        "Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.s3&RouteTableId.1={table}&ClientToken=tagged&TagSpecification.1.ResourceType=vpc-endpoint&TagSpecification.1.Tag.1.Key=Owner&TagSpecification.1.Tag.1.Value=A%26B"
    );
    let created = ok(&handler, &create).await;
    let endpoint = id(&created, "vpcEndpointId");
    assert!(created.contains("<key>Owner</key><value>A&amp;B</value>"));
    assert_eq!(id(&ok(&handler, &create).await, "vpcEndpointId"), endpoint);
    drop(handler);
    let handler = db.handler(7).unwrap();
    let filter = format!("Action=DescribeVpcEndpoints&Filter.1.Name=tag%3AOwner&Filter.1.Value.1=A%26B&Filter.2.Name=vpc-id&Filter.2.Value.1={vpc}");
    assert_eq!(id(&ok(&handler, &filter).await, "vpcEndpointId"), endpoint);
    let (status, foreign) = call(&handler, "222", "us-east-1", &filter).await;
    assert_eq!(status, 200);
    assert!(!foreign.contains(&endpoint));

    let (status, _) = call(&handler, "111", "us-east-1", &format!(
        "Action=CreateTags&ResourceId.1={endpoint}&ResourceId.2=vpce-12345678&Tag.1.Key=Owner&Tag.1.Value=Changed"
    )).await;
    assert_eq!(status, 400);
    assert!(ok(&handler, &filter).await.contains(&endpoint));
    ok(
        &handler,
        &format!("Action=CreateTags&ResourceId.1={endpoint}&Tag.1.Key=Owner&Tag.1.Value=Changed"),
    )
    .await;
    assert!(!ok(&handler, &filter).await.contains(&endpoint));
    let by_key = "Action=DescribeVpcEndpoints&Filter.1.Name=tag-key&Filter.1.Value.1=Owner";
    assert!(ok(&handler, by_key)
        .await
        .contains("<value>Changed</value>"));
    ok(
        &handler,
        &format!("Action=DeleteTags&ResourceId.1={endpoint}&Tag.1.Key=Owner&Tag.1.Value=A%26B"),
    )
    .await;
    assert!(ok(&handler, by_key).await.contains(&endpoint));
    ok(
        &handler,
        &format!("Action=DeleteTags&ResourceId.1={endpoint}&Tag.1.Key=Owner"),
    )
    .await;
    assert!(!ok(&handler, by_key).await.contains(&endpoint));

    let deletion = ok(
        &handler,
        &format!("Action=DeleteVpcEndpoints&VpcEndpointId.1={endpoint}&VpcEndpointId.2=vpce-12345678&VpcEndpointId.3={endpoint}"),
    )
    .await;
    assert_eq!(deletion.matches("<resourceId>").count(), 1);
    assert!(deletion.contains("<resourceId>vpce-12345678</resourceId>"));
    assert!(deletion.contains("<code>InvalidVpcEndpoint.NotFound</code>"));
    ok(
        &handler,
        &format!("Action=DeleteRouteTable&RouteTableId={table}"),
    )
    .await;
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert!(!ok(&handler, "Action=DescribeVpcEndpoints")
        .await
        .contains(&endpoint));
}

#[tokio::test]
async fn endpoints_persisted_by_0_1_2_restore_with_default_policy_and_stable_enis() {
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (vpc, subnets, groups) = base(&handler).await;
    let table = id(
        &ok(&handler, &format!("Action=CreateRouteTable&VpcId={vpc}")).await,
        "routeTableId",
    );
    ok(&handler,&format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.s3&VpcEndpointType=Gateway&RouteTableId.1={table}")).await;
    ok(&handler,&format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.sqs&VpcEndpointType=Interface&SubnetId.1={}&SecurityGroupId.1={}",subnets[0],groups[1])).await;
    // 0.1.2 did not enforce one subnet per zone.
    let same_zone = id(&ok(&handler,&format!("Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.80.3.0%2F24&AvailabilityZone=us-east-1a")).await,"subnetId");
    let key = ("111".to_string(), "us-east-1".to_string());
    let mut legacy = Vec::new();
    for endpoint in handler.scopes.lock().unwrap()[&key].vpc_endpoints.values() {
        for eni in &endpoint.network_interface_ids {
            legacy.push(persistence::Change::delete("eni", eni));
        }
        let mut record = serde_json::to_value(endpoint).unwrap();
        let fields = record.as_object_mut().unwrap();
        fields.remove("network_interface_ids");
        fields.remove("policy_document");
        if !endpoint.subnet_ids.is_empty() {
            fields.insert(
                "subnet_ids".into(),
                serde_json::json!([&subnets[0], &same_zone]),
            );
        }
        legacy.push(persistence::Change::put("endpoint", &endpoint.id, &record).unwrap());
    }
    handler.persist(&key, &legacy).unwrap();
    drop(handler);
    let describe = "Action=DescribeVpcEndpoints";
    let handler = db.handler(7).unwrap();
    let restored = ok(&handler, describe).await;
    assert_eq!(restored.matches("<policyDocument>{").count(), 2);
    let filters = format!("{describe}&Filter.1.Name=vpc-id&Filter.1.Value.1={vpc}&Filter.2.Name=vpc-endpoint-state&Filter.2.Value.1=available&Filter.3.Name=service-region&Filter.3.Value.1=us-east-1&Filter.4.Name=ip-address-type&Filter.4.Value.1=ipv4");
    let first = ok(&handler, &format!("{filters}&MaxResults=1")).await;
    let cursor = id(&first, "nextToken");
    let first_id = id(&first, "vpcEndpointId");
    let second = ok(
        &handler,
        &format!("{filters}&MaxResults=1&NextToken={cursor}"),
    )
    .await;
    assert_eq!(first.matches("<vpcEndpointId>").count(), 1);
    assert_eq!(second.matches("<vpcEndpointId>").count(), 1);
    assert_ne!(id(&second, "vpcEndpointId"), first_id);
    assert!(!second.contains("<nextToken>"));
    assert_eq!(
        ok(&handler, &format!("{filters}&MaxResults=1001")).await,
        restored
    );
    let wrong_region = filters.replace("Value.1=us-east-1", "Value.1=us-west-2");
    assert!(!ok(&handler, &wrong_region)
        .await
        .contains("<vpcEndpointId>"));
    assert_eq!(
        restored
            .matches("<networkInterfaceIdSet><item>eni-")
            .count(),
        1
    );
    assert!(restored.contains(&format!(
        "<subnetIdSet><item>{}</item></subnetIdSet>",
        subnets[0]
    )));
    assert!(!restored.contains(&same_zone));
    drop(handler);
    let handler = db.handler(7).unwrap();
    assert_eq!(ok(&handler, describe).await, restored);
}

#[tokio::test]
async fn dhcp_options_association_and_tags_are_scoped_and_durable() {
    let db = TestDb::new();
    let handler = db.handler(9).unwrap();
    let vpc = id(
        &ok(&handler, "Action=CreateVpc&CidrBlock=10.81.0.0%2F16").await,
        "vpcId",
    );
    let created = ok(&handler, "Action=CreateDhcpOptions&DhcpConfiguration.1.Key=domain-name-servers&DhcpConfiguration.1.Value.1=10.0.0.2%2C10.0.0.3&TagSpecification.1.ResourceType=dhcp-options&TagSpecification.1.Tag.1.Key=Name&TagSpecification.1.Tag.1.Value=before").await;
    let dhcp = id(&created, "dhcpOptionsId");
    assert!(created.contains("<value>10.0.0.2</value>"));
    assert!(created.contains("<value>10.0.0.3</value>"));
    let association = format!("Action=AssociateDhcpOptions&VpcId={vpc}&DhcpOptionsId={dhcp}");
    for (account, region) in [("222", "us-east-1"), ("111", "us-west-2")] {
        let (status, body) = call(&handler, account, region, &association).await;
        assert_eq!(status, 400);
        assert!(body.contains("InvalidVpcID.NotFound"));
        let (status, body) = call(
            &handler,
            account,
            region,
            &format!("Action=DescribeDhcpOptions&DhcpOptionsId.1={dhcp}"),
        )
        .await;
        assert_eq!(status, 400);
        assert!(body.contains("InvalidDhcpOptionID.NotFound"));
    }
    db.sql("CREATE TRIGGER block_dhcp_association BEFORE INSERT ON ec2_records WHEN new.kind='dhcp-association' BEGIN SELECT RAISE(ABORT, 'blocked'); END;");
    let (status, _) = call(&handler, "111", "us-east-1", &association).await;
    assert_eq!(status, 500);
    let describe_vpc = format!("Action=DescribeVpcs&VpcId.1={vpc}");
    assert!(!ok(&handler, &describe_vpc).await.contains("dhcpOptionsId"));
    db.sql("DROP TRIGGER block_dhcp_association;");
    ok(&handler, &association).await;
    ok(
        &handler,
        &format!("Action=CreateTags&ResourceId.1={dhcp}&Tag.1.Key=Name&Tag.1.Value=after"),
    )
    .await;
    drop(handler);

    let handler = db.handler(9).unwrap();
    let described = ok(
        &handler,
        &format!("Action=DescribeDhcpOptions&DhcpOptionsId.1={dhcp}"),
    )
    .await;
    assert!(described.contains("<value>after</value>"));
    assert_eq!(
        id(&ok(&handler, &describe_vpc).await, "dhcpOptionsId"),
        dhcp
    );
    let delete = format!("Action=DeleteDhcpOptions&DhcpOptionsId={dhcp}");
    let (status, body) = call(&handler, "111", "us-east-1", &delete).await;
    assert_eq!(status, 400);
    assert!(body.contains("DependencyViolation"));
    ok(
        &handler,
        &format!("Action=DeleteTags&ResourceId.1={dhcp}&Tag.1.Key=Name&Tag.1.Value=before"),
    )
    .await;
    assert!(ok(&handler, "Action=DescribeDhcpOptions")
        .await
        .contains("<value>after</value>"));
    ok(
        &handler,
        &format!("Action=DeleteTags&ResourceId.1={dhcp}&Tag.1.Key=Name"),
    )
    .await;
    assert!(!ok(&handler, "Action=DescribeDhcpOptions")
        .await
        .contains("<value>after</value>"));
    ok(&handler, &format!("Action=DeleteVpc&VpcId={vpc}")).await;
    ok(&handler, &delete).await;
    assert_eq!(db.count(), 0);
}

#[tokio::test]
async fn subnet_public_ip_setting_survives_restart_and_rejects_failed_writes() {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySubnetAttribute.html
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (_, subnets, _) = base(&handler).await;
    let subnet = &subnets[0];
    let read = format!("Action=DescribeSubnets&SubnetId.1={subnet}");
    let update =
        format!("Action=ModifySubnetAttribute&SubnetId={subnet}&MapPublicIpOnLaunch.Value=");
    let field = |value| format!("<mapPublicIpOnLaunch>{value}</mapPublicIpOnLaunch>");
    assert!(ok(&handler, &read).await.contains(&field(false)));
    for (suffix, error) in [
        ("true&DryRun=true", "DryRunOperation"),
        ("invalid", "InvalidParameterValue"),
        (
            "true&AssignIpv6AddressOnCreation.Value=true",
            "UnsupportedOperation",
        ),
    ] {
        let (status, body) = call(&handler, "111", "us-east-1", &format!("{update}{suffix}")).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(error), "{body}");
        assert!(ok(&handler, &read).await.contains(&field(false)));
    }
    let (_, wrong_owner) = call(&handler, "222", "us-east-1", &format!("{update}true")).await;
    assert!(
        wrong_owner.contains("InvalidSubnetID.NotFound"),
        "{wrong_owner}"
    );
    ok(&handler, &format!("{update}true")).await;
    drop(handler);
    let restored = db.handler(7).unwrap();
    assert!(ok(&restored, &read).await.contains(&field(true)));
    db.sql("CREATE TRIGGER reject_subnet_before_update BEFORE UPDATE ON ec2_records BEGIN SELECT RAISE(ABORT, 'injected failure'); END;");
    assert_ne!(
        call(&restored, "111", "us-east-1", &format!("{update}false"))
            .await
            .0,
        200
    );
    assert!(ok(&restored, &read).await.contains(&field(true)));
    db.sql("DROP TRIGGER reject_subnet_before_update;");
    ok(&restored, &format!("{update}false")).await;
    assert!(ok(&db.handler(7).unwrap(), &read)
        .await
        .contains(&field(false)));
}

#[tokio::test]
async fn automatic_public_ipv4_follows_launch_override_and_instance_lifecycle() {
    // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html
    let (db, handler, first) = live_fixture(super::tests::mock_runtime(false).await).await;
    let subnet = &first.subnet_id;
    let set_public =
        format!("Action=ModifySubnetAttribute&SubnetId={subnet}&MapPublicIpOnLaunch.Value=");
    ok(&handler, &format!("{set_public}true")).await;
    let run = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1");
    let launch = format!("{run}&SubnetId={subnet}&ClientToken=auto");
    let launched = ok(&handler, &launch).await;
    let instance = id(&launched, "instanceId");
    let eni = id(&launched, "networkInterfaceId");
    let public_ip = id(&launched, "ipAddress");
    assert_eq!(id(&launched, "publicIp"), public_ip);
    let iface = format!("Action=DescribeNetworkInterfaces&NetworkInterfaceId.1={eni}");
    let describe = format!("Action=DescribeInstances&InstanceId.1={instance}");
    assert_eq!(id(&ok(&handler, &iface).await, "publicIp"), public_ip);
    assert_eq!(id(&ok(&handler, &describe).await, "ipAddress"), public_ip);
    assert!(!ok(&handler, "Action=DescribeAddresses")
        .await
        .contains(&public_ip));
    let override_run = format!("{run}&NetworkInterface.1.SubnetId={subnet}&NetworkInterface.1.DeviceIndex=0&NetworkInterface.1.AssociatePublicIpAddress=");
    let opted_out = ok(&handler, &format!("{override_run}false")).await;
    assert!(!opted_out.contains("<ipAddress>"), "{opted_out}");
    let (_, mismatch) = call(
        &handler,
        "111",
        "us-east-1",
        &format!("{override_run}false&ClientToken=auto"),
    )
    .await;
    assert!(
        mismatch.contains("IdempotentParameterMismatch"),
        "{mismatch}"
    );
    ok(&handler, &format!("{set_public}false")).await;
    assert_eq!(id(&ok(&handler, &launch).await, "instanceId"), instance);
    let opted_in = ok(&handler, &format!("{override_run}true")).await;
    assert_ne!(id(&opted_in, "ipAddress"), public_ip);

    ok(
        &handler,
        &format!("Action=StopInstances&InstanceId.1={instance}"),
    )
    .await;
    assert!(!ok(&handler, &iface).await.contains("<publicIp>"));
    let restored = db.handler(7).unwrap();
    assert!(!ok(&restored, &describe).await.contains("<ipAddress>"));
    ok(
        &handler,
        &format!("Action=StartInstances&InstanceId.1={instance}"),
    )
    .await;
    let restarted = ok(&handler, &describe).await;
    assert_eq!(id(&restarted, "networkInterfaceId"), eni);
    assert_ne!(id(&restarted, "ipAddress"), public_ip);
    ok(
        &handler,
        &format!("Action=TerminateInstances&InstanceId.1={instance}"),
    )
    .await;
    assert!(!ok(&handler, &describe).await.contains("<ipAddress>"));
    assert_ne!(call(&handler, "111", "us-east-1", &iface).await.0, 200);
}

#[tokio::test]
async fn elastic_ip_replacement_and_automatic_ipv4_reassignment_are_atomic() {
    let (db, handler, first) = live_fixture(super::tests::mock_runtime(false).await).await;
    let (vpc, subnet) = (first.vpc_id, first.subnet_id);
    let gateway = id(
        &ok(&handler, "Action=CreateInternetGateway").await,
        "internetGatewayId",
    );
    ok(
        &handler,
        &format!("Action=AttachInternetGateway&InternetGatewayId={gateway}&VpcId={vpc}"),
    )
    .await;
    ok(
        &handler,
        &format!("Action=ModifySubnetAttribute&SubnetId={subnet}&MapPublicIpOnLaunch.Value=true"),
    )
    .await;
    let run = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}");
    let source = ok(&handler, &run).await;
    let target = ok(&handler, &run).await;
    let source_id = id(&source, "instanceId");
    let target_id = id(&target, "instanceId");
    let describe_source = format!("Action=DescribeInstances&InstanceId.1={source_id}");
    let describe_target = format!("Action=DescribeInstances&InstanceId.1={target_id}");
    let source_ip = id(&source, "ipAddress");
    let target_ip = id(&target, "ipAddress");
    let elastic = ok(&handler, "Action=AllocateAddress&Domain=vpc").await;
    let allocation = id(&elastic, "allocationId");
    let elastic_ip = id(&elastic, "publicIp");
    let attach_source =
        format!("Action=AssociateAddress&InstanceId={source_id}&AllocationId={allocation}");
    db.sql("CREATE TRIGGER fail_auto_ipv4 BEFORE UPDATE ON ec2_records WHEN NEW.kind='eni' BEGIN SELECT RAISE(ABORT, 'fixture'); END;");
    assert_eq!(
        call(&handler, "111", "us-east-1", &attach_source).await.0,
        500
    );
    assert_eq!(
        id(&ok(&handler, &describe_source).await, "ipAddress"),
        source_ip
    );
    assert!(!ok(&handler, "Action=DescribeAddresses")
        .await
        .contains("<associationId>"));
    db.sql("DROP TRIGGER fail_auto_ipv4;");
    ok(&handler, &attach_source).await;
    assert_eq!(
        id(&ok(&handler, &describe_source).await, "ipAddress"),
        elastic_ip
    );
    let moved = ok(
        &handler,
        &format!("Action=AssociateAddress&InstanceId={target_id}&AllocationId={allocation}"),
    )
    .await;
    assert_eq!(
        id(&ok(&handler, &describe_target).await, "ipAddress"),
        elastic_ip
    );
    assert_ne!(
        id(&ok(&handler, &describe_source).await, "ipAddress"),
        source_ip
    );
    let binding = id(&moved, "associationId");
    ok(
        &handler,
        &format!("Action=DisassociateAddress&AssociationId={binding}"),
    )
    .await;
    let target_reassigned = id(&ok(&handler, &describe_target).await, "ipAddress");
    assert_ne!(target_reassigned, elastic_ip);
    assert_ne!(target_reassigned, target_ip);
    handler.shutdown().await;
}

#[tokio::test]
async fn network_interface_cleanup_filters_page_over_matching_interfaces() {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html
    let db = TestDb::new();
    let handler = db.handler(7).unwrap();
    let (_, subnets, groups) = base(&handler).await;
    let mut match_ids = Vec::new();
    for index in 0..7 {
        let (description, group) = if index == 6 {
            ("Unrelated", &groups[1])
        } else {
            ("AWS%20Lambda%20VPC%20ENI", &groups[0])
        };
        let body = ok(&handler, &format!(
            "Action=CreateNetworkInterface&SubnetId={}&SecurityGroupId.1={group}&Description={description}",
            subnets[0]
        )).await;
        if index < 6 {
            match_ids.push(id(&body, "networkInterfaceId"));
        }
    }
    match_ids.sort();
    let request = format!(
        "Action=DescribeNetworkInterfaces&Filter.1.Name=description&Filter.1.Value.1=AWS%20Lambda%20VPC%20ENI*&Filter.2.Name=group-id&Filter.2.Value.1={}&Filter.3.Name=subnet-id&Filter.3.Value.1={}&Filter.4.Name=requester-managed&Filter.4.Value.1=false&Filter.5.Name=interface-type&Filter.5.Value.1=interface&MaxResults=5",
        groups[0], subnets[0]
    );
    let first = ok(&handler, &request).await;
    let cursor = id(&first, "nextToken");
    let second = ok(&handler, &format!("{request}&NextToken={cursor}")).await;
    for eni in &match_ids[..5] {
        assert!(first.contains(eni));
        assert!(!second.contains(eni));
    }
    assert!(!first.contains(&match_ids[5]));
    assert!(second.contains(&match_ids[5]));
    assert!(!second.contains("nextToken"));
    let (status, body) = call(
        &handler,
        "222",
        "us-east-1",
        &format!("{request}&NextToken={cursor}"),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("InvalidNextToken"));
}
