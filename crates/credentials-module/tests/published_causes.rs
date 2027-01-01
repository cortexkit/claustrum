//! The apps translate a cause by the published list `causes-claustrum.json`, and take one that
//! lacks a required value for a broken one. So every recorded cause has to fit the list.

use cortexkit_causes::{Cause, CauseList};
use serde_json::Value;
use std::path::Path;

fn causes(value: &Value, found: &mut Vec<Cause>) {
    match value {
        Value::Object(members) => {
            if members.contains_key("code") && members.contains_key("group") {
                found.push(serde_json::from_value(value.clone()).unwrap());
            }
            members.values().for_each(|member| causes(member, found));
        }
        Value::Array(items) => items.iter().for_each(|item| causes(item, found)),
        // Some recordings hold a whole reply as text.
        Value::String(text) if text.contains("\"group\"") => {
            if let Ok(reply) = serde_json::from_str(text) {
                causes(&reply, found);
            }
        }
        _ => {}
    }
}

fn each_json(folder: &Path, visit: &mut impl FnMut(&Path)) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            each_json(&path, visit);
        } else if path.extension().is_some_and(|kind| kind == "json") {
            visit(&path);
        }
    }
}

#[test]
fn every_recorded_cause_fits_the_published_list() {
    let list = CauseList::parse(include_bytes!("../../../causes-claustrum.json")).unwrap();
    let mut codes = std::collections::BTreeSet::new();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    each_json(&fixtures, &mut |path| {
        let Ok(recorded) = serde_json::from_slice(&std::fs::read(path).unwrap()) else {
            return;
        };
        let mut found = Vec::new();
        causes(&recorded, &mut found);
        for cause in found {
            if let Err(error) = list.allows(&cause) {
                panic!("{}: {error:?}", path.display());
            }
            codes.insert(cause.code);
        }
    });
    assert!(codes.contains("recovery_key_earlier"), "{codes:?}");
}
