# Connected Devices fleet record status for guards — version 1

`cases.json` is an unmodified copy of `test-vectors/fleet-status-for-guards-v1/cases.json`
from `cortexkit/callosum` at tag `fleet-status-for-guards-vectors-v1.0`, commit
`f247ac1f5054204c99af768dd06275e143b8d687`. Connected Devices recorded these
bodies from the production management handler, status reader
and SQLite store, with an in-memory hub bucket and a test signer. All identities,
records and keys are synthetic. `request`, `reply` and `error` contain the JSON
bodies without the transport framing. Labels such as `name` and `caller` are not
on the wire.

The upstream `SHA256SUMS` was verified before vendoring
(`691da91b85522adaa7d2d02abd1ac221b3cd2cf5cb6bd275c64f6bba67f7e953`). It
pins `cases.json` to `395d75ba20037224235bc40b8565cca3443194bd4fd37c2808185897c95d0afd`.
The upstream README and its Connected Devices repository links are not vendored.

The vault replay seeds inert copies using the recorded lookup keys and passes the
exact unary guard replies through the Secrets page refresh and Desktop list
handler. The replay does not run Connected Devices or exercise its watch.
