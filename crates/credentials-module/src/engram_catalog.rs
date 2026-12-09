/// The backup descriptor for this module, written to `<data_dir>/engram-catalog.json`.
/// Engram, the fleet's backup module, reads that file in every module's data dir to
/// learn which paths to capture and how. The daemon writes it at every start, so this
/// constant is the only copy anyone edits. It used to be placed by hand, and that copy
/// fell behind: `signed-envelopes/` was kept for weeks and never backed up.
///
/// `signed-payloads/` and `signed-envelopes/` are written by hand during manifest
/// signing ceremonies (see `docs/gh-manifest-signing.md`), not by the daemon,
/// so nothing else would notice them missing from a backup. Any new directory the vault
/// retains in its data dir belongs here, and the daemon's catalog tests name them.
///
/// The non-captured entries say what else lives in the data dir and why Engram leaves it
/// alone: `key-source` records where the local machine keeps the master key, `logs` are
/// this daemon's diagnostics, and `restore-evidence` holds store copies made while testing
/// a restore, which must never be captured again as if they were the live store.
pub(crate) const ENGRAM_CATALOG_JSON: &str = r#"{
  "schema_version": 1,
  "module_id": "claustrum",
  "entries": [
    {
      "entry_id": "claustrum/store",
      "class": "portable",
      "mechanism": "whole-db",
      "path": "store.db",
      "writer_interaction": "backup-api-live"
    },
    {
      "entry_id": "claustrum/signed-payloads",
      "class": "portable",
      "mechanism": "filetree",
      "path": "signed-payloads",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/signed-envelopes",
      "class": "portable",
      "mechanism": "filetree",
      "path": "signed-envelopes",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/recovery",
      "class": "portable",
      "mechanism": "filetree",
      "path": "recovery",
      "writer_interaction": "none"
    },
    {
      "entry_id": "claustrum/key-source",
      "class": "device-local",
      "mechanism": "filetree",
      "path": "key-source",
      "reason": "records where this machine keeps the vault master key; meaningless on another machine"
    },
    {
      "entry_id": "claustrum/logs",
      "class": "device-local",
      "mechanism": "filetree",
      "path": "logs",
      "reason": "this machine's daemon diagnostics, kept 14 days"
    },
    {
      "entry_id": "claustrum/restore-evidence",
      "class": "excluded",
      "mechanism": "filetree",
      "path": "restore-evidence",
      "reason": "store copies made while testing a restore; capturing them would back up an old vault as if it were live"
    }
  ]
}
"#;
