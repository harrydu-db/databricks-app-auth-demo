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
from enum import Enum
from typing import Optional

from databricks.sdk import WorkspaceClient
from databricks.sdk.core import Config
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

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


def _get_user_from_headers(request: Request) -> dict:
    """Extract user identity from X-Forwarded-* headers (always available when deployed)."""
    return {
        "email": request.headers.get("X-Forwarded-Email"),
        "user_id": request.headers.get("X-Forwarded-User"),
        "preferred_username": request.headers.get("X-Forwarded-Preferred-Username"),
        "ip": request.headers.get("X-Forwarded-For") or request.headers.get("X-Real-Ip"),
    }


def _has_access_token(request: Request) -> bool:
    return bool(request.headers.get("X-Forwarded-Access-Token"))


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
        header_user = _get_user_from_headers(request)
        return {
            "available": False,
            "message": "No X-Forwarded-Access-Token header found. "
                       "To enable this, configure user_api_scopes on the app: "
                       "databricks apps update <app-name> --json '{\"user_api_scopes\": [\"sql\"]}'  "
                       "Note: user token passthrough must be enabled for your workspace org.",
            "header_user": header_user,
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
    Get the logged-in user's identity.

    Strategy:
    1. If X-Forwarded-Access-Token is available → full OBO via SDK
    2. Else if X-Forwarded-Email is available → look up user via SP SDK + show header info
    3. Else → running locally, no user info
    """
    header_user = _get_user_from_headers(request)
    token = request.headers.get("X-Forwarded-Access-Token")

    # --- Path 1: Full OBO with access token ---
    if token:
        try:
            host = os.environ.get("DATABRICKS_HOST", "")
            if host and not host.startswith("http"):
                host = f"https://{host}"
            cfg = Config(host=host, token=token, client_id=None, client_secret=None)
            w = WorkspaceClient(config=cfg)
            me = w.current_user.me()
            user_info = _build_user_info(me)
            return {
                "success": True,
                "available": True,
                "method": "obo_token",
                "identity": user_info,
                "note": "Full OBO: identity retrieved using the user's forwarded OAuth token.",
            }
        except Exception as e:
            return {"success": False, "available": True, "method": "obo_token",
                    "error": str(e), "traceback": traceback.format_exc()}

    # --- Path 2: Header-based identity + SP lookup ---
    if header_user.get("email"):
        user_info = {
            "user_name": header_user["email"],
            "display_name": header_user["preferred_username"] or header_user["email"],
            "identity_type": "User (from headers)",
            "source_headers": header_user,
        }
        # Enrich via SP SDK lookup
        try:
            w = get_workspace_client()
            users = list(w.users.list(filter=f'userName eq "{header_user["email"]}"'))
            if users:
                me = users[0]
                enriched = _build_user_info(me)
                enriched["source_headers"] = header_user
                enriched["identity_type"] = "User (SP lookup by email)"
                return {
                    "success": True,
                    "available": True,
                    "method": "sp_lookup",
                    "identity": enriched,
                    "note": "User identity from X-Forwarded-Email header, enriched via "
                            "SP SDK lookup (w.users.list). Full OBO requires user_api_scopes "
                            "to be configured on the app.",
                }
        except Exception:
            pass  # Fall through to header-only response

        return {
            "success": True,
            "available": True,
            "method": "headers_only",
            "identity": user_info,
            "note": "User identity from X-Forwarded-* headers only. Full OBO and SP-based "
                    "user lookup were not available.",
        }

    # --- Path 3: No user info at all ---
    return {
        "success": False,
        "available": False,
        "method": "none",
        "message": "No user identity headers found. This endpoint requires the app to be "
                   "deployed as a Databricks App.",
    }


def _build_user_info(me) -> dict:
    """Build a user info dict from an SDK User/ServicePrincipal object."""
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
        user_info["emails"] = [{"value": e.value, "primary": e.primary} for e in me.emails]
    if me.groups:
        user_info["groups"] = [g.display for g in me.groups]
    if me.roles:
        user_info["roles"] = [r.value for r in me.roles]
    if me.entitlements:
        user_info["entitlements"] = [e.value for e in me.entitlements]
    return user_info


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

    # Get user identity (OBO token → SP lookup by email → headers)
    header_user = _get_user_from_headers(request)
    token = request.headers.get("X-Forwarded-Access-Token")
    if token:
        try:
            host = os.environ.get("DATABRICKS_HOST", "")
            if host and not host.startswith("http"):
                host = f"https://{host}"
            cfg = Config(host=host, token=token, client_id=None, client_secret=None)
            w = WorkspaceClient(config=cfg)
            me = w.current_user.me()
            obo_identity = {
                "user_name": me.user_name,
                "display_name": me.display_name,
                "identity_type": "User (OBO token)",
            }
        except Exception as e:
            obo_identity = {"error": str(e)}
    elif header_user.get("email"):
        obo_identity = {
            "user_name": header_user["email"],
            "display_name": header_user["preferred_username"] or header_user["email"],
            "identity_type": "User (from headers)",
        }
        # Try to enrich via SP lookup
        try:
            w = get_workspace_client()
            users = list(w.users.list(filter=f'userName eq "{header_user["email"]}"'))
            if users:
                obo_identity = {
                    "user_name": users[0].user_name,
                    "display_name": users[0].display_name,
                    "identity_type": "User (SP lookup)",
                }
        except Exception:
            pass
    else:
        obo_identity = {"unavailable": "No user headers — only available when deployed"}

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


# ---------------------------------------------------------------------------
# Playground: Interactive API Explorer
# ---------------------------------------------------------------------------

def _get_obo_client(request: Request) -> Optional[WorkspaceClient]:
    """Build an OBO WorkspaceClient from the forwarded token, or None."""
    token = request.headers.get("X-Forwarded-Access-Token")
    if not token:
        return None
    host = os.environ.get("DATABRICKS_HOST", "")
    if host and not host.startswith("http"):
        host = f"https://{host}"
    cfg = Config(host=host, token=token, auth_type="pat")
    return WorkspaceClient(config=cfg)


def _serialize(obj) -> dict | list | str:
    """Best-effort serialise SDK objects to JSON-safe dicts."""
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize(i) for i in obj]
    if hasattr(obj, "as_dict"):
        return obj.as_dict()
    return str(obj)


# Registry of playground actions
PLAYGROUND_ACTIONS = {
    "current_user": {
        "label": "Get Current User",
        "description": "w.current_user.me()",
        "code": 'w = WorkspaceClient(...)\nme = w.current_user.me()\nprint(me.display_name, me.user_name)',
    },
    "list_clusters": {
        "label": "List Clusters",
        "description": "w.clusters.list()",
        "code": 'clusters = w.clusters.list()\nfor c in clusters:\n    print(c.cluster_name, c.state)',
    },
    "list_warehouses": {
        "label": "List SQL Warehouses",
        "description": "w.warehouses.list()",
        "code": 'warehouses = w.warehouses.list()\nfor wh in warehouses:\n    print(wh.name, wh.state)',
    },
    "list_jobs": {
        "label": "List Jobs (first 10)",
        "description": "w.jobs.list(limit=10)",
        "code": 'jobs = w.jobs.list(limit=10)\nfor j in jobs:\n    print(j.settings.name)',
    },
    "list_catalogs": {
        "label": "List Unity Catalogs",
        "description": "w.catalogs.list()",
        "code": 'catalogs = w.catalogs.list()\nfor c in catalogs:\n    print(c.name, c.owner)',
    },
    "list_workspace": {
        "label": "List Workspace Home",
        "description": 'w.workspace.list("/")',
        "code": 'items = w.workspace.list("/")\nfor item in items:\n    print(item.path, item.object_type)',
    },
    "list_serving_endpoints": {
        "label": "List Serving Endpoints",
        "description": "w.serving_endpoints.list()",
        "code": 'endpoints = w.serving_endpoints.list()\nfor ep in endpoints:\n    print(ep.name, ep.state)',
    },
    "list_repos": {
        "label": "List Git Repos",
        "description": "w.repos.list()",
        "code": 'repos = w.repos.list()\nfor r in repos:\n    print(r.path, r.url)',
    },
}


@app.get("/api/playground/actions")
async def list_playground_actions():
    """Return the list of available playground actions."""
    return {
        action_id: {"label": info["label"], "description": info["description"], "code": info["code"]}
        for action_id, info in PLAYGROUND_ACTIONS.items()
    }


@app.get("/api/playground/run")
async def run_playground_action(
    request: Request,
    action: str = Query(..., description="Action ID from /api/playground/actions"),
    auth_mode: str = Query("sp", description="'sp' for Service Principal, 'obo' for On-Behalf-Of"),
):
    """
    Execute a playground action with the chosen auth mode and return the result.
    """
    if action not in PLAYGROUND_ACTIONS:
        return {"success": False, "error": f"Unknown action: {action}"}

    action_info = PLAYGROUND_ACTIONS[action]

    # Build the client
    obo_fallback = False
    try:
        if auth_mode == "obo":
            w = _get_obo_client(request)
            if w is None:
                # Fallback: use SP client to look up data, flag the fallback
                header_user = _get_user_from_headers(request)
                if header_user.get("email"):
                    w = get_workspace_client()
                    obo_fallback = True
                else:
                    return {
                        "success": False,
                        "auth_mode": "obo",
                        "label": action_info["label"],
                        "error": "OBO requires user_api_scopes. No X-Forwarded-Access-Token header available. "
                                 "Run: databricks apps update <app> --json '{\"user_api_scopes\": [\"sql\"]}' "
                                 "or enable user token passthrough for this workspace org.",
                        "header_user": header_user,
                    }
        else:
            w = get_workspace_client()

        result = _execute_action(w, action)
        resp = {
            "success": True,
            "auth_mode": auth_mode,
            "action": action,
            "label": action_info["label"],
            "description": action_info["description"],
            "code": action_info["code"],
            "result": result,
        }
        if obo_fallback:
            header_user = _get_user_from_headers(request)
            resp["obo_fallback"] = True
            resp["obo_note"] = (
                f"OBO token not available — ran via SP on behalf of "
                f"{header_user.get('email', 'unknown')} (identified from headers). "
                f"Results reflect the SP's permissions, not the user's."
            )
            resp["header_user"] = header_user
        return resp
    except Exception as e:
        return {
            "success": False,
            "auth_mode": auth_mode,
            "action": action,
            "label": action_info["label"],
            "error": str(e),
            "error_type": type(e).__name__,
            "traceback": traceback.format_exc(),
        }


def _execute_action(w: WorkspaceClient, action: str):
    """Run the SDK call and return serialised results."""
    if action == "current_user":
        me = w.current_user.me()
        return _serialize(me)

    if action == "list_clusters":
        clusters = list(w.clusters.list())
        return [
            {
                "cluster_name": c.cluster_name,
                "cluster_id": c.cluster_id,
                "state": str(c.state) if c.state else None,
                "creator_user_name": c.creator_user_name,
                "spark_version": c.spark_version,
            }
            for c in clusters[:25]
        ]

    if action == "list_warehouses":
        warehouses = list(w.warehouses.list())
        return [
            {
                "name": wh.name,
                "id": wh.id,
                "state": str(wh.state) if wh.state else None,
                "cluster_size": wh.cluster_size,
                "creator_name": wh.creator_name,
            }
            for wh in warehouses[:25]
        ]

    if action == "list_jobs":
        jobs = list(w.jobs.list(limit=10))
        return [
            {
                "job_id": j.job_id,
                "name": j.settings.name if j.settings else None,
                "creator_user_name": j.creator_user_name,
            }
            for j in jobs[:10]
        ]

    if action == "list_catalogs":
        catalogs = list(w.catalogs.list())
        return [
            {
                "name": c.name,
                "owner": c.owner,
                "catalog_type": str(c.catalog_type) if c.catalog_type else None,
                "comment": c.comment,
            }
            for c in catalogs[:25]
        ]

    if action == "list_workspace":
        items = list(w.workspace.list("/"))
        return [
            {
                "path": item.path,
                "object_type": str(item.object_type) if item.object_type else None,
            }
            for item in items[:30]
        ]

    if action == "list_serving_endpoints":
        endpoints = list(w.serving_endpoints.list())
        return [
            {
                "name": ep.name,
                "creator": ep.creator,
                "state": _serialize(ep.state) if ep.state else None,
            }
            for ep in endpoints[:25]
        ]

    if action == "list_repos":
        repos = list(w.repos.list())
        return [
            {
                "path": r.path,
                "url": r.url,
                "branch": r.branch,
                "provider": r.provider,
            }
            for r in repos[:25]
        ]

    return {"error": "Unknown action"}
