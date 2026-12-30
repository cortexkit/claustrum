# Replacing a key without interrupting its automations

These recordings use synthetic IDs and key material. No replacement asks for
confirmation just to keep the automation working.

- `admin-replacement.json` shows the result of an authenticated terminal
  replacement on `admin.op`. The signed request is not included.
- `login-replacement.json` shows the key-mode sign-in calls and the
  `login.watch` done event. The submitted key is replaced by a placeholder.

Both results report `automations_kept: 1`.
