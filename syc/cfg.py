import tomllib

from pydantic import BaseModel


class Config(BaseModel):
	base_url: str
	jwt_secret_key: str
	authorisation_url: str
	dbs: dict[str, str]


with open("/etc/syc.toml", "rb") as f:
	cfg = Config(**tomllib.load(f))
del f
