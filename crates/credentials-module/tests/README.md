# Tests and recorded samples of the vault

The files directly in this folder are integration tests. They start the two programs or
link the daemon's library with its feature `test-support`:

```sh
cargo test --locked -p credentials-module --test cli_admin
```

`fixtures/` and `vectors/` hold recorded samples, and `support/` holds code that several
tests share. Much of both is used by the libraries' unit tests, which run with:

```sh
cargo test --locked -p claustrum-daemon --lib <filter>
cargo test --locked -p claustrum-cli --lib <filter>
cargo test --locked -p claustrum-outbound --lib <filter>
```

Some sample sets have a README whose own bytes are pinned by the set's `SHA256SUMS`, so it
still names an older command: `-p credentials-module --bin ck-claustrum <filter>`. That
command now runs no test. Use `-p claustrum-daemon --lib <filter>` with the same filter
instead.
