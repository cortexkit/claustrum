# Connected Devices: replacement notices

Source: `cortexkit/callosum`, `test-vectors/replacement-v1` at `replacement-vectors-v1.0`
(`c3dc90cc19eb109301bf540ddee4cd4dc145e0be`, MIT). `cases.json` and `SHA256SUMS` are
unchanged. All names, keys and identifiers are synthetic.

The producer drove its management handler with a temporary store. `watch.notices`
contains the bare bodies, in delivery order. `read_replaced_without_name` also
shows a valid body. The vault reads the watch only. It cannot decide to keep a
replaced computer as a new one, and it does not need the other computer's name.
