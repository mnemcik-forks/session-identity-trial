#!/usr/bin/env python3
"""Run one command as one of the trial's GitHub Apps.

Usage: as-app.py ROLE COMMAND [ARG...]      ROLE: author | push | maintainer | gate

The private folder named by $TRIAL_DIR (never inside a repository) holds
config.json, the Apps' keys and the short-lived tokens:

  {"author": {"app_id": "...", "slug": "...", "key": "author.pem",
              "repo": "OWNER/NAME"}, ...}

The command gets a token for that one repository in GH_TOKEN, valid for at most
an hour, and none of the user's own sign-ins: an empty gh config folder, no
global or system git config, no SSH. The token is never printed and never an
argument. Commits made this way have the App's bot user as author and committer;
for `push` it is the author App's, because that App makes the commits.
"""
import base64
import json
import os
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com"
# git asks this helper for the sign-in; it reads the token from the environment.
HELPER = '!f() { test "$1" = get && printf "username=x-access-token\\npassword=%s\\n" "$GH_TOKEN"; }; f'
DROP = (
    "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_HOST", "GH_REPO", "GH_DEBUG",
    "SSH_AUTH_SOCK", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_TRACE", "GIT_TRACE_CURL", "GIT_CURL_VERBOSE",
)


def die(message):
    sys.exit(f"as-app: {message}")


def private_folder():
    path = os.environ.get("TRIAL_DIR") or die("set TRIAL_DIR")
    if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
        die("TRIAL_DIR must be readable by its owner only")
    return path


def call(method, path, bearer, body=None):
    request = urllib.request.Request(API + path, method=method)
    request.add_header("Authorization", "Bearer " + bearer)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(request, data, timeout=30) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as error:
        # GitHub's message names no credential.
        die(f"{method} {path}: HTTP {error.code} {json.loads(error.read() or b'{}').get('message', '')}")


def app_jwt(app_id, key):
    def part(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    if stat.S_IMODE(os.stat(key).st_mode) & 0o077:
        die("the key file must be readable by its owner only")
    now = int(time.time())
    head = part(b'{"alg":"RS256","typ":"JWT"}')
    claims = part(json.dumps({"iat": now - 60, "exp": now + 300, "iss": str(app_id)}).encode())
    signed = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key], input=head + b"." + claims, capture_output=True
    )
    if signed.returncode:
        die("openssl could not sign with the key")
    return b".".join((head, claims, part(signed.stdout))).decode()


def token_for(folder, role, app):
    """A token for app["repo"] only, kept in a private file until 10 minutes before its end."""
    cache = os.path.join(folder, "tokens", role + ".json")
    try:
        with open(cache) as file:
            kept = json.load(file)
        if kept["until"] > time.time() + 600 and kept["repo"] == app["repo"]:
            return kept
    except (OSError, ValueError, KeyError):
        pass
    jwt = app_jwt(app["app_id"], os.path.join(folder, app["key"]))
    installation = call("GET", f"/repos/{app['repo']}/installation", jwt)["id"]
    made = call(
        "POST", f"/app/installations/{installation}/access_tokens", jwt, {"repositories": [app["repo"].split("/")[1]]}
    )
    bot = call("GET", f"/users/{app['slug']}%5Bbot%5D", made["token"])
    kept = {"token": made["token"], "until": time.time() + 3600, "repo": app["repo"], "bot_id": bot["id"]}
    descriptor = os.open(cache + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        json.dump(kept, file)
    os.replace(cache + ".new", cache)
    return kept


def main():
    if len(sys.argv) < 3:
        die("usage: as-app.py ROLE COMMAND [ARG...]")
    role, command = sys.argv[1], sys.argv[2:]
    folder = private_folder()
    with open(os.path.join(folder, "config.json")) as file:
        config = json.load(file)
    if role not in config:
        die(f"no App for the role {role}")
    kept = token_for(folder, role, config[role])
    committer = "author" if role == "push" else role
    bot_id = kept["bot_id"] if committer == role else token_for(folder, committer, config[committer])["bot_id"]
    name = config[committer]["slug"] + "[bot]"
    address = f"{bot_id}+{name}@users.noreply.github.com"

    env = {k: v for k, v in os.environ.items() if k not in DROP and not k.startswith("GIT_CONFIG")}
    empty = os.path.join(folder, "gh")
    env.update(
        GH_TOKEN=kept["token"], GH_CONFIG_DIR=empty, GH_PROMPT_DISABLED="1",
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND="false",
        GIT_CONFIG_COUNT="2",
        GIT_CONFIG_KEY_0="credential.helper", GIT_CONFIG_VALUE_0="",
        GIT_CONFIG_KEY_1="credential.https://github.com.helper", GIT_CONFIG_VALUE_1=HELPER,
        GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=address, GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=address,
    )
    os.execvpe(command[0], command, env)


if __name__ == "__main__":
    main()
