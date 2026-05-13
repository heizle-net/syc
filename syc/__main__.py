from uvicorn import run

from .srv import app

run(app, port=32959)
