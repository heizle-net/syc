import bcrypt
import psycopg
from fastapi import APIRouter

from syc.cfg import cfg

auth = APIRouter()
dbs: list[psycopg.AsyncConnection] = []


async def connect_dbs() -> None:
	for uri in cfg.dbs:
		dbs.append(await psycopg.AsyncConnection.connect(uri))


async def authenapse(user: str, passwd: str) -> bool:
	"""Returns True if the authentication is valid, False otherwise"""
	for db in dbs:
		cur: psycopg.AsyncCursor = await db.execute(
			"SELECT password_hash FROM users WHERE name = $1", [user]
		)
		hash_row = await cur.fetchone()
		if hash_row is None:
			continue
		if bcrypt.checkpw(passwd.encode("utf-8"), hash_row[0].encode("utf-8")):
			return True
	return False
