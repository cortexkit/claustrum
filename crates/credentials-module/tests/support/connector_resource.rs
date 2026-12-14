#[tokio::test]
async fn connectors_resource_matches_list_scoped_for_generic_and_hosted_mcp() {
    const GENERIC: &str = "oauth:mcp:exact";
    const EXACT: &str = "https://MCP.example.test:443/team%2fmcp?view=1";
    const HOSTED: &str = "oauth:notion";
    const COPY: &str = "oauth:notion:copy";
    const CATALOG_RESOURCE: &str = "https://mcp.notion.com/mcp";
    const ORDINARY: &str = "oauth:anthropic";

    let (surface, admin, store, _db, _root) = rig(219);
    let mut generic = oauth_record_with_adapter("mcp");
    generic.resource = Some(EXACT.into());
    store.create(GENERIC, &generic).unwrap();
    for (id, adapter) in [(HOSTED, "hosted-mcp"), (ORDINARY, "anthropic")] {
        store
            .create(id, &oauth_record_with_adapter(adapter))
            .unwrap();
    }
    store
        .remote_add_audited(&NewRemoteRecord {
            credential_id: COPY.into(),
            home_member: "fed-computer:22222222222222222222222222222222".into(),
            refresh_adapter: Some("hosted-mcp".into()),
            provider_ids: Vec::new(),
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();

    let reader = "mcp-resource-reader";
    admin.record_bind_at(78, 1, reserved(reader), "");
    for id in [GENERIC, HOSTED, COPY, ORDINARY] {
        grant_for(&store, reader, id, GrantOperation::List);
    }
    let scoped = routed_json(&surface, &admin, 78, OP_LIST_SCOPED, json!({})).await;
    let connectors = reply(&surface, &admin).await;
    for (id, expected) in [
        (GENERIC, Some(EXACT)),
        (HOSTED, Some(CATALOG_RESOURCE)),
        (COPY, Some(CATALOG_RESOURCE)),
        (ORDINARY, None),
    ] {
        let scoped_row = scoped["result"]["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("missing scoped row for {id}"));
        let connector_row = connectors["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("missing connector row for {id}"));
        let expected = expected.map(|url| json!(url));
        assert_eq!(scoped_row.get("resource"), expected.as_ref(), "{id}");
        assert_eq!(
            connector_row.get("resource"),
            scoped_row.get("resource"),
            "connector and scoped resource differ for {id}"
        );
    }
}

#[tokio::test]
async fn connectors_version_tracks_resource_without_changing_resource_free_versions() {
    const ORDINARY: &str = "oauth:anthropic";
    const GENERIC: &str = "oauth:mcp:exact";
    let (surface, admin, store, db, _root) = rig(219);
    store
        .create(ORDINARY, &oauth_record_with_adapter("anthropic"))
        .unwrap();
    store.force_credential_incarnation_for_test(ORDINARY, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE credentials SET created_at_ms = 1755000000000 WHERE credential_id = ?1",
            [ORDINARY],
        )
        .unwrap();

    let no_resource = reply(&surface, &admin).await;
    assert!(no_resource["rows"][0].get("resource").is_none());
    assert_eq!(
        no_resource["version"],
        "5707b020e4a3aebe820b36cf966e6ab4b8bc56b7649cf2dab5a260bab1245039",
        "the original canonical hash for an ordinary login must not change"
    );

    let mut generic = oauth_record_with_adapter("mcp");
    generic.resource = Some("https://mcp.example.test/first".into());
    store.create(GENERIC, &generic).unwrap();
    let before = reply(&surface, &admin).await;
    generic.resource = Some("https://mcp.example.test/second".into());
    store.replace_envelope_for_test(GENERIC, generic);
    let mut after = reply(&surface, &admin).await;
    assert_ne!(before["version"], after["version"]);
    assert_eq!(after["rows"][1]["id"], GENERIC);
    assert_eq!(
        after["rows"][1]["resource"],
        "https://mcp.example.test/second"
    );
    after["rows"][1]["resource"] = json!("https://mcp.example.test/first");
    assert_eq!(before["rows"], after["rows"], "only the resource changed");
}
