# Port rules in new API-key automation approvals

`flow.json` records `secret.request_flow_approval`. The statement shows only the
requested host, prefix and methods. Port 443 is implicit; another port is refused.
An address can be requested directly even when the key also has other rules.

The rest of the recordings are as in [v1](../secret-rule-port-v1/README.md).
The same `secret_rule_port_samples_are_recorded_from_the_real_handlers` test
records this update with `CK_EMIT_SECRET_VECTORS=1` and checks both versions.
