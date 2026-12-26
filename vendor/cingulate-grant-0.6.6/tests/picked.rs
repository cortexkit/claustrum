use cingulate_grant::{picked, GrantPayload, PickedGrant, RecordFacts};
use cortexkit_fleet_records::{Computers, Record};
use serde_json::{json, Value};

const STUDIO: &str = "10000000000000000000000000000000";
const LAPTOP: &str = "20000000000000000000000000000000";

fn action(id: &str) -> Value {
    json!({"id":id,"definition_digest":"ab".repeat(32),"label":"List notes","effect":"read"})
}

fn holder(agent: &str) -> Value {
    json!({"holder":{"kind":"agent","agent_id":agent}})
}

fn offer() -> Value {
    let mut marble = holder("agent-marble");
    marble["replaces"] = json!(["ff".repeat(16), "0a".repeat(16)]);
    let mut birch = holder("agent-birch");
    birch["replaces"] = json!(["0a".repeat(16)]);
    json!({
        "issuer":"plexus","fleet_id":"12".repeat(16),"computers":[LAPTOP, STUDIO],
        "issued_at_ms":1_000,"deliver_until_ms":2_000,"expires_at_ms":null,
        "access":[
            {"subject":{"kind":"package","id":"notes"},"actions":[action("list")]},
            {"subject":{"kind":"connection","id":"connection:mail"},"actions":[action("list")]},
        ],
        "records":[
            {"grant_id":"01".repeat(16),"holders":{"marble":marble,"cedar":holder("agent-cedar"),"birch":birch}},
            {"grant_id":"02".repeat(16),"holders":{"oak":{"holder":{"kind":"computer"}}}},
        ],
    })
}

fn refusal(offer: &Value) -> (&'static str, String) {
    let refusal = PickedGrant::decode(offer).unwrap_err();
    (refusal.code, refusal.field)
}

#[test]
fn the_same_ticks_give_the_same_bytes_in_any_order() {
    let first = picked(&offer(), &["marble", "birch"]).unwrap();
    assert_eq!(first.len(), 1, "nobody ticked the second record's option");
    assert_eq!(
        first,
        picked(&offer(), &["birch", "marble", "birch", "not in a record"]).unwrap()
    );
    let mut reordered = offer();
    reordered["computers"] = json!([STUDIO, LAPTOP]);
    reordered["access"].as_array_mut().unwrap().reverse();
    assert_eq!(first, picked(&reordered, &["marble", "birch"]).unwrap());

    let Record::Grant(record) = Record::decode(&first[0].record).unwrap() else {
        panic!("a grant record")
    };
    let Computers::Listed(computers) = &record.computers else {
        panic!("listed computers")
    };
    let payload = GrantPayload::decode(
        &first[0].payload,
        RecordFacts {
            id: &record.id,
            computers,
            payload_digest: &record.payload_digest,
            issued_at_ms: 1_000,
        },
    )
    .unwrap();
    assert_eq!(payload.computers(), [STUDIO, LAPTOP]);
    assert_eq!(payload.replaces(), ["0a".repeat(16), "ff".repeat(16)]);
    let keys: Vec<_> = payload.rows().iter().map(|row| row.row_key()).collect();
    assert_eq!(
        keys,
        [
            "agent:agent-birch|connection:connection:mail|*",
            "agent:agent-birch|package:notes|*",
            "agent:agent-marble|connection:connection:mail|*",
            "agent:agent-marble|package:notes|*",
        ]
    );
}

#[test]
fn records_come_in_the_order_of_the_offer_and_none_for_no_ticks() {
    let ids = |ticked: &[&str]| -> Vec<_> {
        let records = picked(&offer(), ticked).unwrap();
        records.into_iter().map(|record| record.grant_id).collect()
    };
    assert_eq!(ids(&["oak", "cedar"]), ["01".repeat(16), "02".repeat(16)]);
    assert_eq!(ids(&["oak"]), ["02".repeat(16)]);
    assert!(ids(&[]).is_empty());
}

#[test]
fn names_for_display_change_nothing() {
    let mut named = offer();
    named["subject_names"] = json!({"notes":"Notes"});
    assert_eq!(
        picked(&named, &["cedar"]).unwrap(),
        picked(&offer(), &["cedar"]).unwrap()
    );
}

#[test]
fn the_whole_offer_is_checked_also_what_nobody_ticked() {
    for (pointer, value, expected) in [
        ("/extra", json!(1), ("invalid_field", "extra")),
        ("/issuer", json!("Plexus"), ("invalid_field", "issuer")),
        ("/fleet_id", json!(7), ("invalid_field", "fleet_id")),
        ("/computers", json!([]), ("invalid_field", "computers")),
        (
            "/computers",
            json!([STUDIO, STUDIO]),
            ("invalid_field", "computers[1]"),
        ),
        (
            "/issued_at_ms",
            json!(-1),
            ("invalid_field", "issued_at_ms"),
        ),
        (
            "/deliver_until_ms",
            json!(999),
            ("invalid_field", "deliver_until_ms"),
        ),
        (
            "/expires_at_ms",
            json!(1_000),
            ("invalid_field", "expires_at_ms"),
        ),
        (
            "/access/0/holder",
            json!({"kind":"computer"}),
            ("invalid_field", "access[0].holder"),
        ),
        (
            "/access/0/subject",
            json!({"kind":"bot","id":"github_app:1"}),
            ("invalid_field", "access[0].subject.kind"),
        ),
        (
            "/access/0/subject",
            json!({"kind":"secret","id":"token"}),
            ("invalid_field", "access[0].subject.kind"),
        ),
        (
            "/access/0/subject",
            json!({"kind":"credential","id":"credential:token"}),
            ("invalid_field", "access[0].subject.kind"),
        ),
        (
            "/access/1/subject",
            json!({"kind":"package","id":"notes"}),
            ("repeated", "access[1]"),
        ),
        (
            "/records/1/grant_id",
            json!("01".repeat(16)),
            ("repeated", "records[1].grant_id"),
        ),
        (
            "/records/1/holders",
            json!({}),
            ("invalid_field", "records[1].holders"),
        ),
        (
            "/records/1/holders",
            json!({"cedar":holder("agent-other")}),
            ("repeated", "records[1].holders.cedar"),
        ),
        (
            "/records/0/holders/marble",
            holder("agent-cedar"),
            ("repeated", "records[0].holders.marble.holder"),
        ),
        (
            "/records/1/holders/oak/holder",
            json!({"kind":"package","name":"notes"}),
            ("invalid_field", "records[1].holders.oak.holder.kind"),
        ),
        (
            "/records/1/holders/oak/holder",
            json!({"kind":"flow"}),
            ("invalid_field", "records[1].holders.oak.holder.kind"),
        ),
        (
            "/records/1/holders/oak/replaces",
            json!(["x"]),
            ("invalid_field", "records[1].holders.oak.replaces[0]"),
        ),
    ] {
        let mut broken = offer();
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        let parent = broken.pointer_mut(parent).unwrap();
        match parent {
            Value::Array(items) => items[member.parse::<usize>().unwrap()] = value,
            parent => parent[member] = value,
        }
        let (code, field) = refusal(&broken);
        assert_eq!((code, field.as_str()), expected);
    }
}

/// One record for each agent, so that a removal never touches another one.
#[test]
fn an_offer_has_at_most_64_records() {
    let with_records = |count: usize| {
        let mut offer = offer();
        offer["records"] = (0..count)
            .map(|index| {
                json!({"grant_id": format!("{index:032x}"),
                    "holders": {format!("o{index}"): holder(&format!("agent-{index}"))}})
            })
            .collect();
        offer
    };
    let options: Vec<_> = (0..64).map(|index| format!("o{index}")).collect();
    let ticked: Vec<_> = options.iter().map(String::as_str).collect();
    assert_eq!(picked(&with_records(64), &ticked).unwrap().len(), 64);
    assert_eq!(refusal(&with_records(65)).1, "records");
}

#[test]
fn an_offer_whose_largest_choice_breaks_a_limit_is_refused() {
    let limit = ("limit_exceeded", "records[0].holders".to_owned());
    let with_holders = |count: usize, replaces: usize| {
        let mut offer = offer();
        offer["records"][0]["holders"] = (0..count)
            .map(|index| {
                let mut entry = holder(&format!("agent-{index:02}"));
                if replaces > 0 {
                    let ids: Vec<_> = (0..replaces)
                        .map(|at| format!("{:032x}", index * replaces + at))
                        .collect();
                    entry["replaces"] = json!(ids);
                }
                (format!("o{index:02}"), entry)
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        offer
    };
    PickedGrant::decode(&with_holders(32, 0)).unwrap();
    assert_eq!(refusal(&with_holders(33, 0)), limit, "66 rows");
    PickedGrant::decode(&with_holders(2, 8)).unwrap();
    assert_eq!(refusal(&with_holders(2, 9)), limit, "18 replaced");

    let mut large = with_holders(32, 0);
    let actions: Vec<_> = (0..10)
        .map(|index| {
            let mut action = action(&format!("{index:0128}"));
            action["label"] = json!("a".repeat(120));
            action
        })
        .collect();
    large["access"][0]["actions"] = json!(actions);
    assert_eq!(refusal(&large), limit, "more than 65,536 bytes");
}
