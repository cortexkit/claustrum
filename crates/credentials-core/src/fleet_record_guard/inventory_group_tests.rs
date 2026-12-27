use super::*;
use crate::fleet_record_guard::inventory::render_permission_rows;

const DELETE_ID: &str = "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo#github.group.delete_comments";

/// A checked-action projection fixture, not a grant. This tests the display independently
/// of which actions the carried vocabulary admits.
fn projected_action(
    template: &FleetInventoryPair,
    accepted_at_ms: u64,
    id: &str,
    label: &str,
) -> FleetInventoryPair {
    let mut row = template.row.clone();
    row.groups.clear();
    row.actions = vec![StoredAction {
        id: id.into(),
        definition_digest: "synthetic".into(),
        label: label.into(),
        effect: "send".into(),
        checked: true,
    }];
    FleetInventoryPair {
        key: template.key.clone(),
        row,
        accepted_at_ms,
        expires_at_ms: None,
        computers: template.computers.clone(),
    }
}

#[tokio::test]
async fn permissions_delete_comments_row_lists_only_its_surviving_labels() {
    let (f, _, _) = with_two_grants().await;
    f.store
        .with_fleet_record_read(|tx| {
            let mut pairs = fleet_inventory(tx, 31)?;
            let unchanged = render_permission_rows(tx, None, &pairs)?;
            let comment = projected_action(&pairs[0], 24, "comment_delete", "Delete a comment");
            let review = projected_action(
                &pairs[1],
                27,
                "review_comment_delete",
                "Delete a review comment",
            );
            pairs.push(comment);
            let partial = render_permission_rows(tx, None, &pairs)?;
            assert_eq!(partial.len(), 3);
            assert_eq!(partial[..2], unchanged);
            assert_eq!(partial[2]["id"], DELETE_ID);
            assert_eq!(partial[2]["granted_at_ms"], 24);
            assert_eq!(partial[2]["scope_label"], "Delete a comment");
            assert_eq!(partial[2]["subject_label"], unchanged[0]["subject_label"]);
            assert!(partial[2].get("fleet").is_none());

            pairs.push(review);
            let both = render_permission_rows(tx, None, &pairs)?;
            assert_eq!(both.len(), 3);
            assert_eq!(both[..2], unchanged);
            assert_eq!(both[2]["id"], DELETE_ID);
            assert_eq!(both[2]["granted_at_ms"], 27);
            assert_eq!(
                both[2]["scope_label"],
                "Delete a comment, Delete a review comment"
            );
            assert!(both[2].get("fleet").is_none());
            Ok(())
        })
        .unwrap();
}
