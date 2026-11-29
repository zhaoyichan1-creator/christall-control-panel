import os
import secrets
from functools import wraps
from urllib.parse import urlencode

import requests
from flask import Flask, jsonify, redirect, request, session
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

DISCORD_CLIENT_ID = os.environ.get("DISCORD_CLIENT_ID", "")
DISCORD_CLIENT_SECRET = os.environ.get("DISCORD_CLIENT_SECRET", "")
DISCORD_REDIRECT_URI = os.environ.get("DISCORD_REDIRECT_URI", "")
ADMIN_DISCORD_ID = os.environ.get("ADMIN_DISCORD_ID", "")

@app.get("/")
def home():
    return jsonify({
        "service": "Christall Backend",
        "status": "online",
        "note": "OAuth backend is running. Bot controls are not connected yet."
    })

@app.get("/health")
def health():
    return jsonify({"ok": True})

@app.get("/login")
def login():
    required = [
        DISCORD_CLIENT_ID,
        DISCORD_CLIENT_SECRET,
        DISCORD_REDIRECT_URI,
        app.secret_key,
        ADMIN_DISCORD_ID,
    ]
    if not all(required):
        return jsonify({"error": "Backend environment variables are incomplete."}), 503

    state = secrets.token_urlsafe(32)
    session["oauth_state"] = state
    params = {
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": DISCORD_REDIRECT_URI,
        "response_type": "code",
        "scope": "identify",
        "state": state,
    }
    return redirect("https://discord.com/oauth2/authorize?" + urlencode(params))

@app.get("/callback")
def callback():
    returned_state = request.args.get("state", "")
    saved_state = session.pop("oauth_state", "")
    if not saved_state or not secrets.compare_digest(saved_state, returned_state):
        return jsonify({"error": "Invalid OAuth state. Please try login again."}), 400

    code = request.args.get("code")
    if not code:
        return jsonify({"error": "Discord login was cancelled or no code was returned."}), 400

    token_response = requests.post(
        "https://discord.com/api/oauth2/token",
        data={
            "client_id": DISCORD_CLIENT_ID,
            "client_secret": DISCORD_CLIENT_SECRET,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": DISCORD_REDIRECT_URI,
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=20,
    )
    if token_response.status_code != 200:
        return jsonify({"error": "Discord token exchange failed. Check OAuth settings."}), 400

    access_token = token_response.json().get("access_token")
    user_response = requests.get(
        "https://discord.com/api/users/@me",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    if user_response.status_code != 200:
        return jsonify({"error": "Could not read Discord account."}), 400

    user = user_response.json()
    if str(user.get("id", "")) != ADMIN_DISCORD_ID:
        session.clear()
        return jsonify({"error": "This Discord account is not authorized to administer Christall."}), 403

    session["admin_user"] = {
        "id": str(user["id"]),
        "username": user.get("global_name") or user.get("username", "Admin"),
    }
    return redirect("/api/me")

@app.get("/api/me")
def me():
    user = session.get("admin_user")
    if not user:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "user": user, "bot_control": "not_connected_yet"})

@app.post("/logout")
def logout():
    session.clear()
    return jsonify({"ok": True, "message": "Logged out."})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))
