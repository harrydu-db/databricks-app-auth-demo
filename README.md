# Databricks Apps Authentication & SSO Demo

A demo Databricks App that showcases how authentication, SSO, and user identity work in Databricks Apps.

## What This Demo Shows

| Tab | What It Demonstrates |
|-----|---------------------|
| **How SSO Works** | Visual explanation of the auth flow: User -> Databricks Proxy -> Your App |
| **User Headers** | All `X-Forwarded-*` headers injected by the Databricks Apps proxy |
| **JWT Token** | Decoded JWT claims from the user's access token |
| **SDK Identity** | Using `WorkspaceClient().current_user.me()` (returns Service Principal) |
| **OBO Identity** | Using the forwarded token to get the logged-in user's identity |
| **SP vs OBO** | Side-by-side comparison of both identity modes |

## Key Concepts

### Automatic SSO
Databricks Apps handle authentication automatically. Users must be logged into the workspace to access the app. No auth code needed in your app.

### Identity Headers
The Databricks proxy injects `X-Forwarded-*` headers into every request:
- `X-Forwarded-Email` — User's email
- `X-Forwarded-User` — User's unique ID
- `X-Forwarded-Preferred-Username` — Display username
- `X-Forwarded-Access-Token` — OAuth token for OBO calls

### Service Principal vs On-Behalf-Of
- **Service Principal**: The app's own identity (default SDK behavior)
- **On-Behalf-Of (OBO)**: Act as the logged-in user using their forwarded token

## Deploy to Databricks

### Using Databricks Asset Bundles (recommended)

```bash
# Authenticate
databricks auth login --host <workspace-url> --profile <profile>

# Deploy the bundle
databricks bundle deploy -p <profile>
```

### Using CLI directly

```bash
# Authenticate
databricks auth login --host <workspace-url> --profile <profile>

# Create the app
databricks apps create auth-demo --description "Auth & SSO Demo" -p <profile>

# Upload files
databricks sync . /Users/<email>/auth-demo \
  --exclude .venv --exclude __pycache__ --exclude .git -p <profile>

# Deploy
databricks apps deploy auth-demo \
  --source-code-path /Workspace/Users/<email>/auth-demo -p <profile>
```

## Run Locally

```bash
# Install dependencies
uv sync

# Run (uses your Databricks CLI profile)
DATABRICKS_PROFILE=<profile> uv run uvicorn app:app --reload --port 8000
```

> **Note:** When running locally, `X-Forwarded-*` headers are not available, so the OBO and Headers tabs will show placeholder messages.

## Tech Stack

- **Backend**: FastAPI + Databricks SDK
- **Frontend**: Vanilla HTML/CSS/JS (no build step)
- **Auth**: Databricks Apps SSO + X-Forwarded headers
