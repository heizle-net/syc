#
# Copyright 2026-2027 vel
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import tomllib

from pydantic import BaseModel


class LDAPConfig(BaseModel):
	enabled: bool = False
	port: int = 389
	base_dn: str = ""


class OIDCConfig(BaseModel):
	enabled: bool = False
	jwt_secret_key: str = ""
	authorisation_url: str = ""


class ProsodyHTTPAuthConfig(BaseModel):
	enabled: bool = False
	match_server_name: bool = False


class Config(BaseModel):
	base_url: str
	password_pepper: str | None = None

	oidc: OIDCConfig = OIDCConfig()
	ldap: LDAPConfig = LDAPConfig()
	prosody_http_auth: ProsodyHTTPAuthConfig = ProsodyHTTPAuthConfig()

	# Matrix server name => Synapse PostgreSQL database URI
	dbs: dict[str, str]


def _validate(cfg: Config) -> None:
	if cfg.oidc.enabled and not (
		cfg.oidc.authorisation_url and cfg.oidc.jwt_secret_key
	):
		print("One of [jwt_secret_key,authorisation_url] is missing from oidc dict.")
		raise SystemExit(1)

	if cfg.ldap.enabled and not cfg.ldap.base_dn:
		print("ldap.base_dn is required")
		raise SystemExit(1)


with open("/etc/syc.toml", "rb") as f:
	cfg = Config(**tomllib.load(f))
	_validate(cfg)
del f
