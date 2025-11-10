import os
import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from flask import Blueprint, request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash
import jwt

from backend.database import get_user_by_email, create_user, update_user_last_login
from backend.token_manager import TokenManager
from backend.user_profile import UserProfileService

logger = logging.getLogger(__name__)

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')


class AuthService:
    def __init__(self, jwt_secret: str, jwt_algorithm: str = 'HS256', access_token_expiry_minutes: int = 15,
                 refresh_token_expiry_days: int = 7):
        self.jwt_secret = jwt_secret
        self.jwt_algorithm = jwt_algorithm
        self.access_token_expiry = timedelta(minutes=access_token_expiry_minutes)
        self.refresh_token_expiry = timedelta(days=refresh_token_expiry_days)
        self.token_manager = TokenManager(jwt_secret, jwt_algorithm)
        self.user_profile_service = UserProfileService()

    def register_user(self, email: str, password: str, profile_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not email or not password:
            logger.debug("Registration failed: Missing email or password")
            raise ValueError("Email and password are required for registration.")

        existing_user = get_user_by_email(email)
        if existing_user:
            logger.debug(f"Registration failed: User with email {email} already exists")
            raise ValueError("User with this email already exists.")

        hashed_password = generate_password_hash(password)
        user_id = create_user(email=email, password_hash=hashed_password)
        logger.info(f"User registered successfully with email: {email}")

        if profile_data:
            self.user_profile_service.create_or_update_profile(user_id, profile_data)

        return {"user_id": user_id, "email": email}

    def authenticate_user(self, email: str, password: str) -> Dict[str, str]:
        user = get_user_by_email(email)
        if not user:
            logger.debug(f"Authentication failed: No user found with email {email}")
            raise ValueError("Invalid email or password.")

        if not check_password_hash(user['password_hash'], password):
            logger.debug(f"Authentication failed: Incorrect password for user {email}")
            raise ValueError("Invalid email or password.")

        access_token = self._generate_access_token(user['id'])
        refresh_token = self._generate_refresh_token(user['id'])

        update_user_last_login(user['id'], datetime.utcnow())
        logger.info(f"User {email} authenticated successfully")

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "Bearer",
            "expires_in": int(self.access_token_expiry.total_seconds())
        }

    def _generate_access_token(self, user_id: int) -> str:
        payload = {
            "sub": user_id,
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + self.access_token_expiry,
            "type": "access"
        }
        token = jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
        logger.debug(f"Access token generated for user_id {user_id}")
        return token

    def _generate_refresh_token(self, user_id: int) -> str:
        payload = {
            "sub": user_id,
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + self.refresh_token_expiry,
            "type": "refresh"
        }
        token = jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
        logger.debug(f"Refresh token generated for user_id {user_id}")
        return token

    def refresh_access_token(self, refresh_token: str) -> Dict[str, str]:
        try:
            payload = jwt.decode(refresh_token, self.jwt_secret, algorithms=[self.jwt_algorithm])
            if payload.get("type") != "refresh":
                logger.debug("Invalid token type for refresh token")
                raise jwt.InvalidTokenError("Invalid token type")
            user_id = payload["sub"]
        except jwt.ExpiredSignatureError:
            logger.warning("Refresh token expired")
            raise ValueError("Refresh token expired")
        except (jwt.InvalidTokenError, KeyError) as e:
            logger.warning(f"Invalid refresh token: {e}")
            raise ValueError("Invalid refresh token")

        access_token = self._generate_access_token(user_id)
        logger.info(f"Access token refreshed for user_id {user_id}")

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": int(self.access_token_expiry.total_seconds())
        }

    def revoke_tokens(self, user_id: int) -> None:
        # Implement token revocation logic if token blacklisting is used.
        # For stateless JWT, this might involve storing revoked tokens or a token version in DB.
        logger.info(f"Revoking tokens for user_id {user_id}")
        self.token_manager.revoke_tokens_for_user(user_id)

    def verify_access_token(self, token: str) -> Optional[int]:
        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=[self.jwt_algorithm])
            if payload.get("type") != "access":
                logger.debug("Invalid token type for access token")
                return None
            user_id = payload["sub"]
            # Optionally check token revocation here
            if self.token_manager.is_token_revoked(token):
                logger.debug("Access token is revoked")
                return None
            return user_id
        except jwt.ExpiredSignatureError:
            logger.debug("Access token expired")
            return None
        except jwt.InvalidTokenError:
            logger.debug("Invalid access token")
            return None


auth_service = AuthService(
    jwt_secret=os.environ.get("JWT_SECRET_KEY", ""),
    jwt_algorithm=os.environ.get("JWT_ALGORITHM", "HS256"),
    access_token_expiry_minutes=int(os.environ.get("ACCESS_TOKEN_EXPIRY_MINUTES", "15")),
    refresh_token_expiry_days=int(os.environ.get("REFRESH_TOKEN_EXPIRY_DAYS", "7"))
)


@auth_bp.route('/register', methods=['POST'])
def register():
    try:
        data = request.get_json(force=True)
        email = data.get('email')
        password = data.get('password')
        profile_data = data.get('profile', None)

        user = auth_service.register_user(email, password, profile_data)
        return jsonify({"message": "User registered successfully", "user": user}), 201
    except ValueError as ve:
        logger.warning(f"Registration error: {ve}")
        return jsonify({"error": str(ve)}), 400
    except Exception as e:
        logger.error(f"Unexpected error during registration: {e}", exc_info=True)
        return jsonify({"error": "Internal server error"}), 500


@auth_bp.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json(force=True)
        email = data.get('email')
        password = data.get('password')

        tokens = auth_service.authenticate_user(email, password)
        return jsonify(tokens), 200
    except ValueError as ve:
        logger.warning(f"Login error: {ve}")
        return jsonify({"error": str(ve)}), 401
    except Exception as e:
        logger.error(f"Unexpected error during login: {e}", exc_info=True)
        return jsonify({"error": "Internal server error"}), 500


@auth_bp.route('/refresh', methods=['POST'])
def refresh_token():
    try:
        data = request.get_json(force=True)
        refresh_token = data.get('refresh_token')
        if not refresh_token:
            logger.debug("Refresh token missing in request")
            return jsonify({"error": "Refresh token is required"}), 400

        new_access_token = auth_service.refresh_access_token(refresh_token)
        return jsonify(new_access_token), 200
    except ValueError as ve:
        logger.warning(f"Refresh token error: {ve}")
        return jsonify({"error": str(ve)}), 401
    except Exception as e:
        logger.error(f"Unexpected error during token refresh: {e}", exc_info=True)
        return jsonify({"error": "Internal server error"}), 500


@auth_bp.route('/logout', methods=['POST'])
def logout():
    try:
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            logger.debug("Authorization header missing or malformed during logout")
            return jsonify({"error": "Authorization header missing or malformed"}), 401

        token = auth_header.split(' ')[1]
        user_id = auth_service.verify_access_token(token)
        if not user_id:
            logger.debug("Invalid or expired token during logout")
            return jsonify({"error": "Invalid or expired token"}), 401

        auth_service.revoke_tokens(user_id)
        logger.info(f"User {user_id} logged out successfully")
        return jsonify({"message": "Logged out successfully"}), 200
    except Exception as e:
        logger.error(f"Unexpected error during logout: {e}", exc_info=True)
        return jsonify({"error": "Internal server error"}), 500


def token_required(f):
    from functools import wraps

    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            logger.debug("Authorization header missing or malformed in protected route")
            return jsonify({"error": "Authorization header missing or malformed"}), 401

        token = auth_header.split(' ')[1]
        user_id = auth_service.verify_access_token(token)
        if not user_id:
            logger.debug("Invalid or expired token in protected route")
            return jsonify({"error": "Invalid or expired token"}), 401

        g.current_user_id = user_id
        return f(*args, **kwargs)

    return decorated