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
