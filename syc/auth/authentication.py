import bcrypt
import psycopg

from syc.cfg import cfg

dbs: dict[str, psycopg.AsyncConnection] = {}


async def kickoff() -> None:
	for server_name, uri in cfg.dbs.items():
		dbs[server_name] = await psycopg.AsyncConnection.connect(uri)


async def authenticate(
	localpart: str, passwd: str | None = None, existence_check: bool = False
) -> bool:
	for server_name, connection in dbs.items():
		user = f"@{localpart}:{server_name}"
		cur: psycopg.AsyncCursor = await connection.execute(
			"""
			SELECT password_hash
			FROM users
			WHERE name = %s
			AND deactivated = 0
			AND shadow_banned = 'f'
			AND locked = 'f'
			AND suspended = 'f'
			AND approved = 't'
			AND is_guest = 0
			""",
			[user],
		)
		hash_row = await cur.fetchone()
		if hash_row is None:
			continue
		if existence_check:
			return True
		if passwd is not None:
			if bcrypt.checkpw(passwd.encode("utf-8"), hash_row[0].encode("utf-8")):
				return True
		else:
			raise TypeError(
				"password must not be None if this is not an existence check"
			)
	return False
