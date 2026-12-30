# Connected Devices identity set-aside: terminal recordings

`cases.json` records the real `ck auth module-secret set-aside` command against
the signed daemon admin surface. A test service supplies answers to the terminal
question. The vault and identity are synthetic. Each case records both the human
form and the `--json` form (the recorded arguments plus `--json`), with stdout,
stderr and the exit status. These strings include the trailing newline when there
is one. The checksum pins the recording bytes.

To regenerate these files on the Linux build server:

```sh
CK_EMIT_SECRET_VECTORS=1 cargo test --locked -p credentials-module \
  --test cli_module_secret module_secret_set_aside_cli_recordings_match
```
