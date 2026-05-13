import tomllib

from pydantic import BaseModel


class Config(BaseModel):
	dbs: list[str]
	base_url: str
	server_names: list[str]


with open("/etc/syc.toml", "rb") as f:
	cfg = Config(**tomllib.load(f))
del f
