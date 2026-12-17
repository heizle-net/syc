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
import asyncio
import unicodedata

import bcrypt
from psycopg_pool import AsyncConnectionPool

from syc.cfg import cfg

pools: dict[str, AsyncConnectionPool] = {}


async def startup() -> None:
	for server_name, uri in cfg.dbs.items():
		pool = AsyncConnectionPool(
			conninfo=uri,
			min_size=1,
			max_size=10,
			open=False,
			kwargs={"autocommit": True},
		)
		await pool.open(wait=True)
		pools[server_name] = pool


async def shutdown() -> None:
	for pool in pools.values():
		await pool.close()
	pools.clear()


async def authenticate(
	localpart: str,
	passwd: str | None = None,
	existence_check: bool = False,
	server_name: str | None = None,
) -> bool:
	async def _do_validate_hash(password: str, pw_hash: str) -> bool:
		pw = unicodedata.normalize("NFKC", password)

		bytes_to_hash = pw.encode("utf8")
		if cfg.password_pepper:
			bytes_to_hash += cfg.password_pepper.encode("utf8")
		if len(bytes_to_hash) > 72:
			bytes_to_hash = bytes_to_hash[:72]

		return await asyncio.to_thread(
			bcrypt.checkpw,
			bytes_to_hash,
			pw_hash.encode("ascii"),
		)

	if server_name is None:
		targets = list(pools.items())
	else:
		pool = pools.get(server_name)
		if pool is None:
			return False
		targets = [(server_name, pool)]

	for name, pool in targets:
		user = f"@{localpart}:{name}"
		async with pool.connection() as connection:
			cur = await connection.execute(
				"""
				SELECT password_hash
				FROM users
				WHERE name = %s
				AND deactivated = 0
				AND shadow_banned IS FALSE
				AND locked IS FALSE
				AND suspended IS FALSE
				AND approved IS DISTINCT FROM FALSE
				AND is_guest = 0
				AND password_hash IS NOT NULL
				""",
				[user],
			)
			hash_row = await cur.fetchone()
		if hash_row is None:
			continue
		if existence_check:
			return True
		if passwd is not None:
			if await _do_validate_hash(passwd, hash_row[0]):
				return True
		else:
			raise TypeError(
				"password must not be None if this is not an existence check"
			)
	return False


async def get_email(localpart: str) -> str | None:
	for server_name, pool in pools.items():
		user = f"@{localpart}:{server_name}"
		async with pool.connection() as connection:
			cur = await connection.execute(
				"""
				SELECT address
				FROM user_threepids
				WHERE user_id = %s
				AND medium = 'email'
				""",
				[user],
			)
			email_row = await cur.fetchone()
		if email_row:
			return email_row[0]
