-- The rows of a new vault on a Linux computer, 25 December 2026, while Setup waited for the
-- person to keep a recovery key. Keys, times and hashes are replaced.

INSERT OR IGNORE INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, incarnation) VALUES
  ('kem:bus-seal:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('kem:fleet-epoch-wrap:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('kem:secret-deposit:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('opaque:cortexkit-github', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:bus-federation-account:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:bus-hub-account:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:bus-hub-operator:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:bus-hub-tls:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:bus-leaf:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff'),
  ('signing:fleet-record:1', 1, '0000000000000000', 'active', x'00', 1, '00112233445566778899aabbccddeeff');

INSERT OR IGNORE INTO audit_log (op, credential_id, actor, ts_ms, prev_mac, entry_mac) VALUES
  ('secret_deposit_key_create', 'kem:secret-deposit:1', 'vault', 1, '', ''),
  ('federation_gate_set', NULL, 'vault', 1, '', ''),
  ('secret_phone_gate_set', NULL, 'vault', 1, '', ''),
  ('secret_desktop_confirm_set', NULL, 'vault', 1, '', ''),
  ('secret_multi_host_set', NULL, 'vault', 1, '', ''),
  ('secret_local_programs_set', NULL, 'vault', 1, '', ''),
  ('secret_basic_auth_set', NULL, 'vault', 1, '', ''),
  ('put', 'opaque:cortexkit-github', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:fleet-record:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'kem:fleet-epoch-wrap:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'kem:bus-seal:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:bus-leaf:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:bus-hub-operator:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:bus-hub-account:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:bus-hub-tls:1', 'vault', 1, '', ''),
  ('fleet_key_create', 'signing:bus-federation-account:1', 'vault', 1, '', ''),
  ('login_sharing_set', NULL, 'config:/home/person/.config/cortexkit/claustrum.jsonc', 1, '', ''),
  ('agent_policy_switch', 'authorization-mode|grants|new-vault', 'vault', 1, '', ''),
  ('declaration_seen', 'declaration|ff9144199b16588593170fe7b494464dd294758066083cf2034890d8bc5a8929', 'reserved:insula', 1, '', '');

INSERT OR IGNORE INTO auth_events (credential_id, kind, detail, principal_kind, principal_id, applied, ts_ms) VALUES
  ('credential.list_scoped', 'scoped_first_use', 'read', 'reserved', 'insula', 1, 1);

INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES
  ('access.answers_cursor', '0', 1),
  ('federation.member_mapping', 'true', 1),
  ('secret.phone_mapping', 'true', 1),
  ('secret.desktop_confirm', 'true', 1),
  ('secret.multi_host', 'true', 1),
  ('secret.local_programs', 'true', 1),
  ('secret.basic_auth', 'true', 1),
  ('federation.login_sharing', 'true', 1),
  ('authorization.mode', 'grants', 1);

INSERT OR IGNORE INTO declared_grant_sets (module_id, origin, grants_json, skipped_count, first_seen_ms) VALUES
  ('insula', 'release', '[]', 0, 1);

INSERT OR IGNORE INTO sync_name_backing (domain, name, item_id) VALUES
  ('credential', 'opaque:cortexkit-github', '00112233445566778899aabbccddeeff');
