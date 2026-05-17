from uvicorn import run

from syc.srv import app

run(app, port=32959)
