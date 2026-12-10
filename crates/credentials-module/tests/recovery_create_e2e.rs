#![cfg(unix)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/recovery_create.rs"]
mod recovery_create;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use std::{fs, path::Path, process::ExitStatus};

use cortexkit_store::open_sqlite;
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    recovery::{encode_words, recovery_key_id, RecoveryKey},
    resolver::{self, KeySource},
    secret::Secret,
    store::EncryptedStore,
};
use recovery_create::{check_reply, decode_words, request, Daemon, Vault, PREPARE};
use serde_json::{json, Value};
use subc_protocol::FrameType;

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn wrong_last_word(words: &Secret<String>) -> Secret<String> {
    let mut wrong = decode_words(words.expose()).into_inner();
    // The last entropy bit and the checksum are both in word 24. Re-encode so
    // the wrong words pass the mnemonic checksum but cannot open the wrap.
    wrong[31] ^= 1;
    let wrong = encode_words(&RecoveryKey::new(*wrong));
    let (prefix, last) = words.expose().rsplit_once(' ').unwrap();
    let (wrong_prefix, wrong_last) = wrong.expose().rsplit_once(' ').unwrap();
    assert!(prefix == wrong_prefix && last != wrong_last);
    wrong
}

fn recover(vault: &Vault, words: &Secret<String>) -> (ExitStatus, Secret<String>) {
    let KeySource::OperatorPath { path } = &vault.config.source else {
        unreachable!("test vault uses file custody");
    };
    let mut cmd = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate(&mut cmd);
    isolated_cli::assert_isolated(&cmd);
    isolated_cli::isolate_in(&mut cmd, &vault.root.join("home"));
    cmd.arg("recover")
        .arg("--data-dir")
        .arg(&vault.config.data_dir)
        .arg("--key-path")
        .arg(path);
    let answer = Secret::new(format!("{}\n", words.expose()));
    let (status, screen) = terminal_cli::run(
        cmd,
        &[(
            "Recovery words (hidden): ",
            answer.expose().as_bytes(),
            true,
        )],
    );
    let screen = Secret::new(screen);
    assert!(
        !screen.expose().contains(words.expose()),
        "recover echoed its input"
    );
    (status, screen)
}

#[tokio::test]
async fn desktop_words_recover_the_master_key_and_one_wrong_word_does_not() {
    let source = Vault::bootstrapped("recovery-create-e2e");
    let master = resolver::resolve(&source.config, None).unwrap();
    let mut daemon = Daemon::start(&source).await;
    let route = daemon.bind(7, true).await;
    let prepare = request(PREPARE, json!({"replace": false}));
    let prepared = daemon.prepare(route, false, &prepare).await;
    let confirmed = daemon.call(route, &prepared.confirm_request()).await;
    check_reply(
        &confirmed,
        FrameType::Response,
        &json!({"result":{"recovery_key_id":prepared.key_id()}}),
        "confirm success",
    );
    daemon.finish().await;

    let restored = Vault::new("recovery-create-e2e-restored");
    // Copy vault data, not the original operator's key file outside that tree.
    copy_tree(&source.config.data_dir, &restored.config.data_dir);
    let key_slot = |vault: &Vault| {
        vault
            .config
            .source
            .backend()
            .load_slot(&vault.config.data_dir, resolver::KeySlot::Current)
            .unwrap()
    };
    assert!(key_slot(&restored).is_none());
    let (status, screen) = recover(&restored, &wrong_last_word(&prepared.words));
    assert_eq!(status.code(), Some(13));
    assert!(screen.expose().contains("refused: recovery_input_invalid"));
    assert!(
        key_slot(&restored).is_none(),
        "a wrong word must not install a key"
    );

    let (status, screen) = recover(&restored, &prepared.words);
    assert!(status.success(), "recover failed: {status}");
    assert!(screen
        .expose()
        .contains(&format!("recovered {}", master.key_id().to_hex())));
    let recovered = key_slot(&restored).expect("recover installed the master key");
    assert!(
        recovered.as_bytes() == master.as_bytes(),
        "recovered master key differs"
    );
    EncryptedStore::open_for_recovery(open_sqlite(&restored.descriptor()).unwrap(), recovered)
        .expect("the recovered master key opens the restored store");
}

#[tokio::test]
async fn desktop_imported_words_recover_the_master_key_on_a_copy() {
    let source = Vault::bootstrapped("recovery-import-e2e");
    let master = resolver::resolve(&source.config, None).unwrap();
    let key = RecoveryKey::new([0x45; 32]);
    let words = encode_words(&key);
    let id = recovery_key_id(&key);
    let mut daemon = Daemon::start(&source).await;
    let route = daemon.bind(7, true).await;
    let import = request(
        "recovery.key_import",
        json!({"expect_id": id, "words": words.expose()}),
    );
    let corr = daemon.send(route, &import).await;
    let prompt = daemon
        .read_prompt_with_summary(
            route,
            "Use your other computers' recovery key on this vault",
        )
        .await;
    daemon.approve(prompt).await;
    let reply = daemon.reply(route, corr).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["result"]["recovery_key_id"], id);
    assert_eq!(body["result"]["recovery_change_pending"], false);
    daemon.finish().await;

    let restored = Vault::new("recovery-import-e2e-restored");
    // Copy the vault and its wrap, but leave the original master key behind.
    copy_tree(&source.config.data_dir, &restored.config.data_dir);
    let key_slot = || {
        restored
            .config
            .source
            .backend()
            .load_slot(&restored.config.data_dir, resolver::KeySlot::Current)
            .unwrap()
    };
    assert!(key_slot().is_none());
    let (status, screen) = recover(&restored, &words);
    assert!(status.success(), "recover failed: {status}");
    assert!(screen
        .expose()
        .contains(&format!("recovered {}", master.key_id().to_hex())));
    let recovered = key_slot().expect("recover installed the master key");
    assert!(
        recovered.as_bytes() == master.as_bytes(),
        "wrong master key"
    );
    EncryptedStore::open_for_recovery(open_sqlite(&restored.descriptor()).unwrap(), recovered)
        .expect("the recovered master key opens the restored store");
}
