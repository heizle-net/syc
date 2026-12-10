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
	localpart: str, passwd: str | None = None, existence_check: bool = False
) -> bool:
	if cfg.password_pepper is not None and passwd is not None:
		passwd = passwd + cfg.password_pepper
	for server_name, pool in pools.items():
		user = f"@{localpart}:{server_name}"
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
			try:
				if await asyncio.to_thread(
					bcrypt.checkpw, passwd.encode("utf-8"), hash_row[0].encode("utf-8")
				):
					return True
			except ValueError:  # password too long
				continue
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
