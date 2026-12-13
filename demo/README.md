# Offline demo

Runs [local mode](../docs/local-mode.md) in one container: the broker, stand-ins
for every provider it supports, and an Amazon Cognito user pool emulator.

```bash
make demo       # build and start
make demo-logs  # follow logs
make demo-down  # stop and delete the state volume
```

| Page                 | URL                                                                         |
| -------------------- | --------------------------------------------------------------------------- |
| Start page           | <https://localhost:9443>                                                    |
| Broker debug page    | <https://localhost:9443/debug/login>                                        |
| Broker discovery     | <https://localhost:9443/providers/github/.well-known/openid-configuration>  |
| Cognito discovery    | <https://localhost:9443/us-east-1_LocalPool/.well-known/openid-configuration> |
| People and their IDs | <https://localhost:9443/admin/people>                                       |

The certificate is self-signed: accept it once, or mount a trusted one (see
[docs/local-mode.md](../docs/local-mode.md#settings)). State is kept in the
`state` volume, so users and sessions survive a restart.

## People

| Key     | Name          | Email               | Notes                     |
| ------- | ------------- | ------------------- | ------------------------- |
| `alice` | Alice Example | alice@example.com   |                           |
| `bob`   | Bob Example   | bob@example.com     |                           |
| `carol` | Carol Example | carol@example.com   | No email at Facebook      |

X shares no email address, as with the real API. The sign-in page can also
create someone new, withhold the email, or cancel.
