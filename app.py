"""
Databricks Apps Authentication & SSO Demo

Demonstrates how authentication works in Databricks Apps:
1. Automatic SSO - users must be logged into the workspace
2. User identity via X-Forwarded-* headers injected by the Apps proxy
3. JWT token decoding to inspect user claims
4. Databricks SDK current_user API
5. On-Behalf-Of (OBO) vs Service Principal authorization
"""

import json
import os
import traceback
from datetime import datetime

from databricks.sdk import WorkspaceClient
from databricks.sdk.core import Config
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

app = FastAPI(title="Databricks Auth Demo")

# Serve static files
static_dir = os.path.join(os.path.dirname(__file__), "static")
templates_dir = os.path.join(os.path.dirname(__file__), "templates")
app.mount("/static", StaticFiles(directory=static_dir), name="static")
templates = Jinja2Templates(directory=templates_dir)

# Detect environment
IS_DATABRICKS_APP = bool(os.environ.get("DATABRICKS_APP_NAME"))


def get_workspace_client() -> WorkspaceClient:
    """Get WorkspaceClient using auto-injected credentials (remote) or CLI profile (local)."""
    if IS_DATABRICKS_APP:
        return WorkspaceClient()
    else:
        profile = os.environ.get("DATABRICKS_PROFILE", "DEFAULT")
        return WorkspaceClient(profile=profile)


def decode_jwt_unverified(token: str) -> dict:
    """Decode JWT token without verification (for demo/inspection purposes only)."""
    try:
        from jose import jwt as jose_jwt
        claims = jose_jwt.get_unverified_claims(token)
        return claims
    except Exception as e:
        return {"error": str(e)}


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Serve the main demo page."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/api/environment")
async def get_environment():
    """Return environment detection info."""
    return {
        "is_databricks_app": IS_DATABRICKS_APP,
        "app_name": os.environ.get("DATABRICKS_APP_NAME", "N/A (running locally)"),
        "databricks_host": os.environ.get("DATABRICKS_HOST", "N/A"),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.get("/api/headers")
async def get_forwarded_headers(request: Request):
    """
    Return all X-Forwarded-* headers injected by the Databricks Apps proxy.

    When a user accesses a Databricks App, the platform proxy injects these headers:
    - X-Forwarded-Access-Token: The user's OAuth access token (for OBO calls)
    - X-Forwarded-Email: The user's email address
    - X-Forwarded-User: The user's unique ID
    - X-Forwarded-Preferred-Username: The user's display username
    - X-Forwarded-Host: The original host
    - X-Forwarded-For: The client's IP address
    - X-Forwarded-Proto: The original protocol (https)
    - X-Real-Ip: The client's real IP
    """
    forwarded_headers = {}
    all_headers = {}

    for key, value in request.headers.items():
        header_lower = key.lower()
        if header_lower.startswith("x-forwarded-") or header_lower == "x-real-ip":
            # Mask the access token for security (show first/last 8 chars)
            if header_lower == "x-forwarded-access-token":
                if len(value) > 20:
                    forwarded_headers[key] = f"{value[:8]}...{value[-8:]}"
                else:
                    forwarded_headers[key] = value
            else:
                forwarded_headers[key] = value

        # Collect all headers for reference (mask sensitive ones)
        if header_lower in ("authorization", "cookie"):
            all_headers[key] = "[REDACTED]"
        elif header_lower == "x-forwarded-access-token":
            if len(value) > 20:
                all_headers[key] = f"{value[:8]}...{value[-8:]}"
            else:
                all_headers[key] = value
        else:
            all_headers[key] = value

    return {
        "forwarded_headers": forwarded_headers,
        "all_headers": all_headers,
        "description": {
            "X-Forwarded-Access-Token": "User's OAuth token for On-Behalf-Of (OBO) API calls",
            "X-Forwarded-Email": "User's email from workspace identity",
            "X-Forwarded-User": "User's unique ID in the workspace",
            "X-Forwarded-Preferred-Username": "User's display username",
            "X-Forwarded-Host": "Original hostname of the request",
            "X-Forwarded-For": "Client IP address",
            "X-Forwarded-Proto": "Original protocol (always https)",
            "X-Real-Ip": "Client's real IP address",
        },
    }


@app.get("/api/token")
async def get_token_claims(request: Request):
    """
    Decode the user's access token (from X-Forwarded-Access-Token) to show JWT claims.

    The token is decoded WITHOUT verification — this is for inspection/demo only.
    In production, you would validate the token signature.
    """
    token = request.headers.get("X-Forwarded-Access-Token")
    if not token:
        return {
            "available": False,
            "message": "No X-Forwarded-Access-Token header found. "
                       "This header is only available when running as a deployed Databricks App.",
            "claims": None,
        }

    claims = decode_jwt_unverified(token)

    # Translate epoch timestamps to readable format
    for field in ("exp", "iat", "nbf"):
        if field in claims and isinstance(claims[field], (int, float)):
            claims[f"{field}_readable"] = datetime.utcfromtimestamp(claims[field]).isoformat()

    return {
        "available": True,
        "message": "Token decoded successfully (unverified — for inspection only)",
        "claims": claims,
    }


@app.get("/api/sdk-user")
async def get_sdk_user():
    """
    Use the Databricks SDK to get the current authenticated identity.

    - When deployed: Returns the Service Principal identity (the app's own identity)
    - When local: Returns the CLI user's identity
    """
    try:
        w = get_workspace_client()
        me = w.current_user.me()

        user_info = {
            "id": me.id,
            "user_name": me.user_name,
            "display_name": me.display_name,
            "active": me.active,
        }

        # Check if this is a service principal or a user
        if hasattr(me, "application_id") and me.application_id:
            user_info["identity_type"] = "Service Principal"
            user_info["application_id"] = me.application_id
        else:
            user_info["identity_type"] = "User"

        # Include emails if available
        if me.emails:
            user_info["emails"] = [
                {"value": e.value, "primary": e.primary} for e in me.emails
            ]

        # Include groups if available
        if me.groups:
            user_info["groups"] = [g.display for g in me.groups]

        # Include roles if available
        if me.roles:
            user_info["roles"] = [r.value for r in me.roles]

        # Include entitlements if available
        if me.entitlements:
            user_info["entitlements"] = [e.value for e in me.entitlements]

        return {
            "success": True,
            "identity": user_info,
            "note": "When deployed as a Databricks App, this returns the Service Principal identity. "
                    "The SP is the app's own identity, separate from the logged-in user.",
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e),
            "traceback": traceback.format_exc(),
        }


@app.get("/api/obo-user")
async def get_obo_user(request: Request):
    """
    Use On-Behalf-Of (OBO) authorization to get the logged-in user's identity.

    This uses the X-Forwarded-Access-Token to make SDK calls AS the logged-in user,
    rather than as the app's service principal.
    """
    token = request.headers.get("X-Forwarded-Access-Token")
    if not token:
        return {
            "success": False,
            "available": False,
            "message": "No X-Forwarded-Access-Token header. OBO is only available in deployed Databricks Apps.",
        }

    try:
        host = os.environ.get("DATABRICKS_HOST", "")
        if host and not host.startswith("http"):
            host = f"https://{host}"

        # Create a WorkspaceClient using the user's token
        w = WorkspaceClient(host=host, token=token)
        me = w.current_user.me()

        user_info = {
            "id": me.id,
            "user_name": me.user_name,
            "display_name": me.display_name,
            "active": me.active,
        }

        if hasattr(me, "application_id") and me.application_id:
            user_info["identity_type"] = "Service Principal"
            user_info["application_id"] = me.application_id
        else:
            user_info["identity_type"] = "User"

        if me.emails:
            user_info["emails"] = [
                {"value": e.value, "primary": e.primary} for e in me.emails
            ]

        if me.groups:
            user_info["groups"] = [g.display for g in me.groups]

        if me.roles:
            user_info["roles"] = [r.value for r in me.roles]

        if me.entitlements:
            user_info["entitlements"] = [e.value for e in me.entitlements]

        return {
            "success": True,
            "available": True,
            "identity": user_info,
            "note": "This is the LOGGED-IN USER's identity, retrieved using their forwarded OAuth token (OBO).",
        }
    except Exception as e:
        return {
            "success": False,
            "available": True,
            "error": str(e),
            "traceback": traceback.format_exc(),
        }


@app.get("/api/auth-comparison")
async def auth_comparison(request: Request):
    """
    Side-by-side comparison of Service Principal vs OBO identities.
    Demonstrates the difference between the app's identity and the user's identity.
    """
    sp_identity = None
    obo_identity = None

    # Get SP identity
    try:
        w = get_workspace_client()
        me = w.current_user.me()
        sp_identity = {
            "user_name": me.user_name,
            "display_name": me.display_name,
            "identity_type": "Service Principal" if (hasattr(me, "application_id") and me.application_id) else "User",
        }
    except Exception as e:
        sp_identity = {"error": str(e)}

    # Get OBO identity
    token = request.headers.get("X-Forwarded-Access-Token")
    if token:
        try:
            host = os.environ.get("DATABRICKS_HOST", "")
            if host and not host.startswith("http"):
                host = f"https://{host}"
            w = WorkspaceClient(host=host, token=token)
            me = w.current_user.me()
            obo_identity = {
                "user_name": me.user_name,
                "display_name": me.display_name,
                "identity_type": "User",
            }
        except Exception as e:
            obo_identity = {"error": str(e)}
    else:
        obo_identity = {"unavailable": "No access token — only available when deployed"}

    return {
        "service_principal": sp_identity,
        "on_behalf_of_user": obo_identity,
        "explanation": {
            "service_principal": "The app's own identity. Used for background tasks, "
                                 "admin operations, and accessing shared resources.",
            "on_behalf_of_user": "The logged-in user's identity. Used when you want to "
                                 "enforce the user's permissions and audit actions under their name.",
        },
    }
