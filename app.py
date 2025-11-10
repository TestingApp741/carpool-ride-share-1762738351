import os
import sys
import argparse
import logging
import random
import socket
from pathlib import Path
from flask import Flask, jsonify, send_from_directory, request

# Load environment variables from .env if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

def find_free_port():
    """Find a free port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]

def create_app() -> Flask:
    """Application factory to create and configure the Flask app."""
    app = Flask(__name__)

    # Security: Set secret key from environment if needed for sessions or extensions
    secret_key = os.getenv("FLASK_SECRET_KEY")
    if secret_key:
        app.config['SECRET_KEY'] = secret_key
    else:
        # Generate a random secret key if none provided (not for production)
        app.config['SECRET_KEY'] = os.urandom(32)
        logger.warning("No FLASK_SECRET_KEY set in environment; using a random secret key.")

    # Configure JSON responses to ensure consistent content type and charset
    app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False
    app.config['JSON_SORT_KEYS'] = True

    # Base directory for serving static files like test_index.html
    base_dir = Path(__file__).resolve().parent

    @app.route("/", methods=["GET"])
    def serve_smoke_test():
        """Serve the smoke-test HTML page to verify UI rendering."""
        filename = "test_index.html"
        file_path = base_dir / filename
        if not file_path.is_file():
            logger.error(f"Smoke test file '{filename}' not found in {base_dir}")
            return "Smoke test page not found.", 404
        return send_from_directory(base_dir, filename)

    @app.route("/api/health", methods=["GET"])
    def health_check():
        """Health check endpoint for automated monitoring."""
        return jsonify({"status": "ok"})

    # Example of middleware registration (can be extended)
    @app.before_request
    def log_request_info():
        # Log basic request info without sensitive data
        logger.debug(f"Incoming request: {request.method} {request.path}")

    # Blueprint registration placeholder:
    # from app.auth.routes import auth_bp
    # app.register_blueprint(auth_bp, url_prefix="/api/auth")
    # from app.rides.routes import rides_bp
    # app.register_blueprint(rides_bp, url_prefix="/api/rides")
    # from app.users.routes import users_bp
    # app.register_blueprint(users_bp, url_prefix="/api/users")
    # from app.admin.routes import admin_bp
    # app.register_blueprint(admin_bp, url_prefix="/api/admin")

    # Since no blueprints exist yet, this is a placeholder for future modular route registration.

    return app

app = create_app()

def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask backend server.")
    parser.add_argument("--host", type=str, default="0.0.0.0", help="Host to listen on (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, help="Port to listen on (default: env PREVIEW_SERVER_PORT or PORT or random free port)")
    return parser.parse_args()

if __name__ == "__main__":
    args = parse_cli_args()

    # Determine port precedence: CLI arg > PREVIEW_SERVER_PORT > PORT > random free port
    port_env = os.getenv("PREVIEW_SERVER_PORT") or os.getenv("PORT")
    try:
        port = args.port or (int(port_env) if port_env else None) or find_free_port()
    except ValueError:
        logger.warning(f"Invalid port environment variable value '{port_env}', falling back to random free port.")
        port = find_free_port()

    host = args.host

    logger.info(f"Starting Flask app on {host}:{port} (debug=False)")
    # Critical: debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)