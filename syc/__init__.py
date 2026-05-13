import sys

if (3, 14) > sys.version_info:
	raise SystemExit("syc requires Python 3.14 or newer.")
