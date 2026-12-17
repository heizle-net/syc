# Configuration

> [!IMPORTANT]
> The configuration format is subject to change at any time,
> possibly in a breaking manner. It is recommended you check
> back here before updating syc.

syc uses a [TOML](https://toml.io/en/) configuration file located at `/etc/syc.toml`.
Environment variables are not supported.

Any file permissions where syc can read the file are permitted, as syc does not write to it.
However, it is recommended to make it only readable to the syc service user, as it contains secrets.

All file changes require a restart.

## Top-level

| Key | Required | Type | Description | Example | Default |
|:-|:-|:-|:-|:-|:-|
| `base_url` | Yes | `str` | The base URL. Currently only used by [OIDC](#oidc-oidc). Must not have a trailing slash. | `https://auth.example.com` | N/A |
| `password_pepper` | No | `str` | The password pepper used by Synapse in `password_config.pepper`. | N/A | N/A |

## DBs (`dbs`)

This is a key-value mapping of server name to Synapse PostgreSQL database URI.

Assuming your server names contain dots, as they almost certainly are, you will need to
quote the key, as TOML would parse them as nested tables otherwise.

This is required, because otherwise you are authenticating against nothing,
and nobody can log in.

Sample:
```toml
[dbs]
"example.com" = "postgresql://synapse1:supersecret@127.0.0.1:5432/synapse_com"
"example.net" = "postgresql://synapse2:alsosupersecret@127.0.0.2:5432/synapse_net"
```

> [!TIP]
> Ensure that users cannot exist on multiple of the configured databases.
> This prevents account takeover.

## OIDC (`oidc`)

An OIDC provider. HTTP paths are under `/oidc` and `/.well-known/openid-configuration`.

| Key | Required | Type | Description | Example | Default |
|:-|:-|:-|:-|:-|:-|
| `enabled` | No | `bool` | Whether or not to enable OIDC. | `true` | `false` |
| `jwt_secret_key` | If enabled | `str` | The JWT secret key. This can be made with `openssl rand -hex 72`. Must be kept stable. | `mysupersecretjwtkeythatshouldnevereverbeexposed` | N/A |
| `authorisation_url` | If enabled | `str` | The URL of your login screen. Note that syc does not ship with one. | `https://example.com/login` | N/A |

## Prosody HTTP authentication (`prosody_http_auth`)

This serves for the [Prosody](https://prosody.im/) [mod_auth_http](https://modules.prosody.im/mod_auth_http)
community module. HTTP paths are under `/prosody_http_auth`.

| Key | Required | Type | Description | Example | Default |
|:-|:-|:-|:-|:-|:-|
| `enabled` | No | `bool` | Whether or not to enable Prosody HTTP authentication. | `true` | `false` |
| `match_server_name` | No | `bool` | Whether or not to match the Matrix server name or to only use the localpart. | `true` | `false` |

## LDAP (`ldap`)

An LDAP server for local authentication (no TLS is available). Do not expose to the public internet.

| Key | Required | Type | Description | Example | Default |
|:-|:-|:-|:-|:-|:-|
| `enabled` | No | `bool` | Whether or not to enable LDAP. | `true` | `false` |
| `port` | No | `int` | The port to listen on for LDAP. | `9001` | `389` |
| `base_dn` | If enabled | `str` | The base DN to use. | `dc=example,dc=net` | N/A |
