
import sys
import socket
import threading
import time
from pathlib import Path

import uvicorn
import webview

from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles

from backend.api.main import app


# ---------------------------------------------
# DESKTOP APPLICATION CONFIGURATION
# ---------------------------------------------

HOST = "127.0.0.1"
PORT = 8080

APP_TITLE = "Autonomous SOC Analyst"


# ---------------------------------------------
# PROJECT AND FRONTEND PATHS
# ---------------------------------------------

BASE_DIR = Path(
    getattr(
        sys,
        "_MEIPASS",
        Path(__file__).resolve().parent
    )
)

FRONTEND_DIR = BASE_DIR / "frontend" / "dist"


# ---------------------------------------------
# REMOVE EXISTING ROOT API ROUTE
# ---------------------------------------------

def configure_frontend():

    if not FRONTEND_DIR.is_dir():
        raise FileNotFoundError(
            f"React build not found: {FRONTEND_DIR}"
        )

    # The original FastAPI "/" route returns JSON.
    # Remove it only in desktop launcher mode.

    app.router.routes = [
        route
        for route in app.router.routes
        if not (
            isinstance(route, APIRoute)
            and route.path == "/"
            and "GET" in route.methods
        )
    ]

    # Keep existing /api/... endpoints available.
    # Serve the compiled React frontend at "/".

    app.mount(
        "/",
        StaticFiles(
            directory=str(FRONTEND_DIR),
            html=True
        ),
        name="react-frontend"
    )

    print("[SOC ANALYST] React frontend configured")


# ---------------------------------------------
# CHECK LOCAL SERVER PORT
# ---------------------------------------------

def check_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as sock:

        if sock.connect_ex((HOST, PORT)) == 0:
            raise RuntimeError(
                "Port 8080 is already in use. "
                "Stop the existing backend first."
            )


# ---------------------------------------------
# START FASTAPI BACKEND
# ---------------------------------------------

def start_backend():

    config = uvicorn.Config(
        app,
        host=HOST,
        port=PORT,
        log_level="info",
        access_log=False
    )

    server = uvicorn.Server(config)

    backend_thread = threading.Thread(
        target=server.run,
        daemon=True,
        name="SOCBackend"
    )

    backend_thread.start()

    # Wait for backend startup completion.
    for _ in range(150):

        if server.started:
            print("[SOC ANALYST] Backend started")
            return server, backend_thread

        if not backend_thread.is_alive():
            raise RuntimeError(
                "FastAPI backend failed to start."
            )

        time.sleep(0.1)

    server.should_exit = True

    raise RuntimeError(
        "FastAPI startup timed out."
    )


# ---------------------------------------------
# MAIN DESKTOP APPLICATION
# ---------------------------------------------

def main():

    print("---------------------------------------")
    print("AUTONOMOUS SOC ANALYST")
    print("Starting Desktop Application...")
    print("---------------------------------------")

    check_port()

    configure_frontend()

    server, backend_thread = start_backend()

    try:

        # Open the React dashboard in a
        # native Windows desktop window.

        webview.create_window(
            title=APP_TITLE,
            url=f"http://{HOST}:{PORT}/",
            width=1400,
            height=850,
            min_size=(1000, 650),
            resizable=True
        )

        print("[SOC ANALYST] Opening desktop window")

        webview.start()

    finally:

        print("[SOC ANALYST] Shutting down")

        server.should_exit = True

        backend_thread.join(timeout=10)


# ---------------------------------------------
# APPLICATION ENTRY POINT
# ---------------------------------------------

if __name__ == "__main__":
    main()
