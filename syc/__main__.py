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
import logging
from urllib.parse import urlsplit

from uvicorn import run

from syc.srv import app


class StripQueryParamsFilter(logging.Filter):
	def filter(self, record: logging.LogRecord) -> bool:
		if isinstance(record.args, tuple) and len(record.args) >= 3:
			args = list(record.args)
			args[2] = urlsplit(str(args[2])).path
			record.args = tuple(args)
		return True


logging.getLogger("uvicorn.access").addFilter(StripQueryParamsFilter())
run(app, port=32959)
