use super::*;
use RestoreItemType::*;
use RestoreOutcome::*;
use RestoreReason::*;

const LENGTH_OFFSET: usize = 1 + RestoreItemType::ALL.len() * DECISIONS.len() * 8 + 8;
const FIRST_ENTRY_OFFSET: usize = LENGTH_OFFSET + 2;

fn restore_fixture(listable_extra: bool) -> RestoreSummary {
    let mut builder = RestoreSummaryBuilder::default();
    let mut add = |item, position, outcome, reason, detail| {
        builder
            .record(item, position, outcome, reason, detail)
            .unwrap()
    };
    for position in (1..=256).rev() {
        add(
            StaticKey,
            position,
            Restored,
            None,
            RestoreEntryDetail::None,
        );
    }
    add(
        OtherCredential,
        257,
        Skipped,
        Some(NotPortable),
        RestoreEntryDetail::None,
    );
    add(
        ModuleItem,
        2,
        Skipped,
        Some(ModuleNameNotAllowed),
        RestoreEntryDetail::None,
    );
    let owner = ModuleSecretOwner::new("calendar").unwrap();
    if listable_extra {
        add(
            ModuleItem,
            1,
            Damaged,
            Some(Unreadable),
            RestoreEntryDetail::ModuleId(&owner),
        );
    } else {
        add(
            ModuleItem,
            1,
            Skipped,
            Some(NotPortable),
            RestoreEntryDetail::None,
        );
    }
    builder.finish().unwrap()
}

#[test]
fn totals_include_unlisted_sign_ins_and_survive_receipt_replay() {
    assert_eq!(
        RestoreSummaryBuilder::default().finish().unwrap().totals(),
        RestoreTotals::default()
    );
    let mut builder = RestoreSummaryBuilder::default();
    for pos in 1..=257 {
        builder
            .record(
                SignIn,
                pos,
                Skipped,
                Some(SignInAgain),
                RestoreEntryDetail::None,
            )
            .unwrap();
    }
    let owner = ModuleSecretOwner::new("calendar").unwrap();
    for (kind, pos, outcome, reason, detail) in [
        (SignIn, 258, AlreadyHere, None, RestoreEntryDetail::None),
        (
            OtherCredential,
            259,
            Skipped,
            Some(NotActive),
            RestoreEntryDetail::None,
        ),
        (
            ChatKey,
            260,
            ChatKeyConflict,
            None,
            RestoreEntryDetail::ChatNumber(2),
        ),
        (SignIn, 261, Restored, None, RestoreEntryDetail::None),
        (StaticKey, 262, Restored, None, RestoreEntryDetail::None),
        (
            OtherCredential,
            263,
            Damaged,
            Some(Unreadable),
            RestoreEntryDetail::None,
        ),
        (
            SavedSecret,
            1,
            Skipped,
            Some(SecretsHomeElsewhere),
            RestoreEntryDetail::None,
        ),
        (
            SavedSecret,
            2,
            Skipped,
            Some(NotPortable),
            RestoreEntryDetail::None,
        ),
        (SavedSecret, 3, Restored, None, RestoreEntryDetail::None),
        (
            SavedSecret,
            4,
            Damaged,
            Some(Unreadable),
            RestoreEntryDetail::None,
        ),
        (
            ModuleItem,
            1,
            Skipped,
            Some(ModuleFull),
            RestoreEntryDetail::ModuleId(&owner),
        ),
        (
            ModuleItem,
            2,
            Skipped,
            Some(NotAcceptedHere),
            RestoreEntryDetail::ModuleId(&owner),
        ),
        (
            ModuleItem,
            3,
            Restored,
            None,
            RestoreEntryDetail::ModuleId(&owner),
        ),
    ] {
        builder.record(kind, pos, outcome, reason, detail).unwrap();
    }
    let summary = builder.finish().unwrap();
    assert!(summary.omitted() > 0);
    let replay = RestoreSummary::decode_receipt_summary(&summary.encode_receipt_summary()).unwrap();
    for result in [summary, replay] {
        assert_eq!(
            result.totals(),
            RestoreTotals {
                restored: 4,
                sign_in_again: 257,
                chat_key_conflict: 1,
                unreadable: 2,
                not_accepted: 3,
            }
        );
    }
}

#[test]
fn restore_summary_lists_256_and_omits_the_257th_listable_identifier() {
    for extra in [false, true] {
        let summary = restore_fixture(extra);
        assert_eq!(summary.entries().len(), 256);
        assert_eq!(summary.omitted(), u64::from(extra));
        assert_eq!(summary.count(StaticKey, Restored, None), 256);
        assert_eq!(
            summary.count(OtherCredential, Skipped, Some(NotPortable)),
            1
        );
        assert_eq!(
            summary.count(ModuleItem, Skipped, Some(ModuleNameNotAllowed)),
            1
        );
        assert_eq!(
            summary.count(ModuleItem, Damaged, Some(Unreadable)),
            u64::from(extra)
        );
        assert_eq!(
            summary.count(ModuleItem, Skipped, Some(NotPortable)),
            u64::from(!extra)
        );

        let items = summary.entries();
        let keys = if extra {
            assert_eq!(items[0].item_type(), ModuleItem);
            assert_eq!(items[0].position(), 1);
            assert_eq!(items[0].outcome(), Damaged);
            assert_eq!(items[0].reason(), Some(Unreadable));
            assert_eq!(items[0].module_id(), Some("calendar"));
            &items[1..]
        } else {
            items
        };
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(key.item_type(), StaticKey);
            assert_eq!(key.outcome(), Restored);
            assert_eq!(key.position(), index as u64 + 1);
        }
        let encoded = summary.encode_receipt_summary();
        assert_eq!(
            RestoreSummary::decode_receipt_summary(&encoded),
            Ok(summary)
        );
    }
    let mut encoded = restore_fixture(true).encode_receipt_summary();
    encoded[LENGTH_OFFSET..FIRST_ENTRY_OFFSET].copy_from_slice(&257u16.to_be_bytes());
    assert_eq!(
        RestoreSummary::decode_receipt_summary(&encoded),
        Err(RestoreSummaryError)
    );
}

fn mixed() -> RestoreSummary {
    let mut builder = RestoreSummaryBuilder::default();
    let mut add = |kind, position, outcome, reason, detail| {
        builder
            .record(kind, position, outcome, reason, detail)
            .unwrap()
    };
    let owner = ModuleSecretOwner::new("calendar").unwrap();
    let other = ModuleSecretOwner::new("calendarbot").unwrap();
    add(StaticKey, 1, AlreadyHere, None, RestoreEntryDetail::None);
    add(
        ChatKey,
        2,
        ChatKeyConflict,
        None,
        RestoreEntryDetail::ChatNumber(0),
    );
    add(
        SavedSecret,
        1,
        Skipped,
        Some(SecretsHomeElsewhere),
        RestoreEntryDetail::None,
    );
    add(
        ModuleItem,
        2,
        Damaged,
        Some(Unreadable),
        RestoreEntryDetail::ModuleId(&owner),
    );
    add(
        OtherCredential,
        3,
        Damaged,
        Some(Unreadable),
        RestoreEntryDetail::None,
    );
    add(
        ModuleItem,
        1,
        Restored,
        None,
        RestoreEntryDetail::ModuleId(&other),
    );
    builder.finish().unwrap()
}

#[test]
fn restore_summary_orders_outcome_then_type_then_position_and_preserves_safe_details() {
    let summary = mixed();
    let entries = summary.entries();
    assert_eq!(
        entries
            .iter()
            .map(|item| (item.outcome(), item.item_type(), item.position()))
            .collect::<Vec<_>>(),
        [
            (Damaged, ModuleItem, 2),
            (Damaged, OtherCredential, 3),
            (ChatKeyConflict, ChatKey, 2),
            (Skipped, SavedSecret, 1),
            (AlreadyHere, StaticKey, 1),
            (Restored, ModuleItem, 1),
        ]
    );
    assert_eq!(entries[0].module_id(), Some("calendar"));
    assert_eq!(entries[5].module_id(), Some("calendarbot"));
    assert_eq!(entries[2].chat_number(), Some(0));
    let encoded = summary.encode_receipt_summary();
    assert_eq!(
        RestoreSummary::decode_receipt_summary(&encoded),
        Ok(summary)
    );
}

#[test]
fn restore_summary_codec_refuses_unknown_truncated_and_trailing_data() {
    let bytes = mixed().encode_receipt_summary();
    for n in 0..bytes.len() {
        assert_eq!(
            RestoreSummary::decode_receipt_summary(&bytes[..n]),
            Err(RestoreSummaryError)
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        RestoreSummary::decode_receipt_summary(&trailing),
        Err(RestoreSummaryError)
    );
    for offset in [
        0,
        FIRST_ENTRY_OFFSET,
        FIRST_ENTRY_OFFSET + 1,
        FIRST_ENTRY_OFFSET + 10,
        FIRST_ENTRY_OFFSET + 12,
    ] {
        // Version, first entry's type, decision, extra-field tag and module id.
        let mut unknown = bytes.clone();
        unknown[offset] = 255;
        assert_eq!(
            RestoreSummary::decode_receipt_summary(&unknown),
            Err(RestoreSummaryError)
        );
    }
}

#[test]
fn restore_summary_codec_lists_sign_in_again_by_position_and_refuses_version_one() {
    let mut builder = RestoreSummaryBuilder::default();
    for kind in RestoreItemType::ALL {
        assert_eq!(
            builder.record(
                kind,
                1,
                Skipped,
                Some(SignInAgain),
                RestoreEntryDetail::None
            ),
            if kind == SignIn {
                Ok(())
            } else {
                Err(RestoreSummaryError)
            }
        );
    }
    let summary = builder.finish().unwrap();
    let [entry] = summary.entries() else {
        panic!("expected one sign-in position");
    };
    assert_eq!(entry.item_type(), SignIn);
    assert_eq!(entry.position(), 1);
    assert_eq!(entry.reason(), Some(SignInAgain));
    assert!(entry.chat_number().is_none() && entry.module_id().is_none());
    let mut bytes = summary.encode_receipt_summary();
    assert_eq!(RestoreSummary::decode_receipt_summary(&bytes), Ok(summary));
    assert_eq!(bytes[0], 2);
    bytes[0] = 1;
    assert_eq!(
        RestoreSummary::decode_receipt_summary(&bytes),
        Err(RestoreSummaryError)
    );
}

#[test]
fn restore_summary_codec_refuses_illegal_combinations_and_inconsistent_totals() {
    let mutate = |change: fn(&mut RestoreSummary)| {
        let mut summary = mixed();
        change(&mut summary);
        assert_eq!(
            RestoreSummary::decode_receipt_summary(&summary.encode_receipt_summary()),
            Err(RestoreSummaryError)
        );
    };
    mutate(|s| s.entries.swap(0, 1));
    mutate(|s| s.entries[1].position = 2); // Same row as the chat key, despite the different type.
    mutate(|s| s.entries[1].position = 0);
    mutate(|s| s.entries[1].position = 4);
    mutate(|s| s.entries[1].chat_number = Some(0));
    mutate(|s| s.entries[0].module_id = Some(ModuleSecretOwner::new("engram").unwrap()));
    mutate(|s| s.entries[4].decision = 0); // An unreadable credential cannot be typed as StaticKey.
    mutate(|s| s.entries[0].decision = 4); // A disallowed module name cannot appear in the list.
    mutate(|s| s.counts[StaticKey as usize][0] = 1); // The count itself is illegal too.
    mutate(|s| s.counts[SavedSecret as usize][6] = 0);
    mutate(|s| s.counts[SavedSecret as usize][6] = u64::MAX);
    mutate(|s| s.omitted = 1);

    let mut wrong_priority = restore_fixture(true);
    wrong_priority.entries.remove(0);
    wrong_priority.entries.push(RestoreSummaryEntry {
        kind: StaticKey,
        position: 256,
        decision: 9,
        chat_number: None,
        module_id: None,
    });
    assert_eq!(
        RestoreSummary::decode_receipt_summary(&wrong_priority.encode_receipt_summary()),
        Err(RestoreSummaryError)
    );
}
#[test]
fn restore_skip_has_a_distinct_tag_that_the_v2_reader_refuses() {
    // The old reader accepted exactly tag 2 before it read any counts. Pin both
    // forms so a future encoder cannot turn a skip into an empty v2 placement.
    let mut empty_v2 = [0; 539];
    empty_v2[0] = 2;
    let placed = RestoreSummary::decode_receipt_summary(&empty_v2).unwrap();
    assert!(placed.skipped().is_none());
    assert_eq!(placed.encode_receipt_summary(), empty_v2);

    for (id, fixed_bytes) in [
        (None, b"\x03".as_slice()),
        (
            Some("0123456789abcdef0123456789abcdef"),
            b"\x030123456789abcdef0123456789abcdef".as_slice(),
        ),
    ] {
        let summary = RestoreSummary::skip_earlier_key(id).unwrap();
        let encoded = summary.encode_receipt_summary();
        assert_eq!(encoded, fixed_bytes);
        assert_ne!(
            encoded.first(),
            Some(&2),
            "the v2 reader rejects any other first byte"
        );
        let replay = RestoreSummary::decode_receipt_summary(fixed_bytes).unwrap();
        assert_eq!(replay.skipped().unwrap().needs_key_id(), id);
    }
    for invalid in [
        b"\x030123456789abcdef0123456789abcde".as_slice(),
        b"\x030123456789ABCDEF0123456789abcdef".as_slice(),
    ] {
        assert!(RestoreSummary::decode_receipt_summary(invalid).is_err());
    }
}
