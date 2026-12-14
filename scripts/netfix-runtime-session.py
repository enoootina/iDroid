#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Encrypted, single-session panel control for the disposable native runtime.

Only the bootstrap public key/manifest and authenticated ciphertext are public.
The controller authenticates the bootstrap's run and source provenance before
using encode_command. Codec functions are importable by that controller.
"""

import argparse
import base64
import contextlib
import fcntl
import hashlib
import hmac
import io
import json
import math
import os
import pathlib
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PROTOCOL = "idroid-runtime-v1"
CONTEXT_FIELDS = {"protocol", "repository", "run_id", "run_attempt", "session_nonce",
                  "production_sha", "harness_sha"}
COMMAND_LIMIT, FRAME_LIMIT, TAIL_LIMIT = 256 * 1024, 40 * 1024 * 1024, 8 * 1024 * 1024
RESULT_LIMIT, ACTION_LIMIT = 64 * 1024 * 1024, 512
BRANCH, MAILBOX = "netfix-runtime-controls", "runtime-control/command.json"


class Rejected(ValueError):
    """Fixed reason codes only: never include decrypted input or subprocess output."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def strict_json(data):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise Rejected("duplicate-json-field")
            value[key] = item
        return value
    def constant(_):
        raise Rejected("invalid-json-number")
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def validate_context(context):
    if not isinstance(context, dict) or set(context) != CONTEXT_FIELDS:
        raise Rejected("context-fields")
    if context["protocol"] != PROTOCOL or not all(isinstance(v, str) for v in context.values()):
        raise Rejected("context-protocol")
    patterns = {"repository": r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", "run_id": r"[1-9][0-9]{0,19}",
                "run_attempt": r"[1-9][0-9]{0,5}", "session_nonce": r"[0-9a-f]{64}",
                "production_sha": r"[0-9a-f]{40}", "harness_sha": r"[0-9a-f]{40}"}
    if any(not re.fullmatch(pattern, context[key]) for key, pattern in patterns.items()):
        raise Rejected("context-value")


def derive_keys(master, context):
    validate_context(context)
    if not isinstance(master, bytes) or len(master) != 32:
        raise Rejected("master-length")
    def derive(direction):
        return HKDF(algorithm=hashes.SHA256(), length=32,
                    salt=bytes.fromhex(context["session_nonce"]),
                    info=canonical(context) + b"\0" + direction).derive(master)
    return derive(b"command"), derive(b"result")


def aad(context, kind, seq, deadline):
    return canonical({"context": context, "kind": kind, "seq": seq, "deadline": deadline})


def oaep(context):
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                        label=canonical(context))


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value, minimum, maximum):
    if not isinstance(value, str) or len(value) > (maximum + 2) // 3 * 4:
        raise Rejected("base64-size")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError) as error:
        raise Rejected("base64-value") from error
    if not minimum <= len(data) <= maximum:
        raise Rejected("decoded-size")
    return data


def validate_actions(actions):
    if not isinstance(actions, list) or not 1 <= len(actions) <= ACTION_LIMIT:
        raise Rejected("action-count")
    cost = 4.0  # The final screenshot is always taken.
    def number(action, name, low, high):
        value = action[name]
        if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
            raise Rejected("action-number")
        return value
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            raise Rejected("action-object")
        op = action.get("op")
        fields = {"tap": {"op", "x", "y"}, "swipe": {"op", "x1", "y1", "x2", "y2", "duration"},
                  "key": {"op", "key"}, "wait": {"op", "seconds"}, "shot": {"op"}, "stop": {"op"}}
        if not isinstance(op, str) or op not in fields or set(action) != fields[op]:
            raise Rejected("action-fields")
        if op == "tap":
            number(action, "x", 0, 1); number(action, "y", 0, 1)
            cost += 0.1
        elif op == "swipe":
            for name in ("x1", "y1", "x2", "y2"):
                number(action, name, 0, 1)
            cost += number(action, "duration", 0.1, 2)
        elif op == "key":
            if action["key"] not in ("power", "home", "volup", "voldown"):
                raise Rejected("action-key")
            cost += 0.1
        elif op == "wait":
            cost += number(action, "seconds", 0, 10)
        elif op == "shot":
            cost += 4
        elif op == "stop" and index != len(actions) - 1:
            raise Rejected("stop-must-be-last")
    if cost > 120:
        raise Rejected("action-duration")


def encode_command(public_pem, master, context, seq, deadline, actions):
    if type(seq) is not int or not 1 <= seq <= 512 or type(deadline) is not int or deadline <= 0:
        raise Rejected("command-header")
    validate_actions(actions)
    command_key, _ = derive_keys(master, context)
    public_key = serialization.load_pem_public_key(public_pem)
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 3072:
        raise Rejected("public-key-type")
    nonce = secrets.token_bytes(12)
    return {"context": context, "kind": "command", "seq": seq, "deadline": deadline,
            "wrapped_key": b64(public_key.encrypt(master, oaep(context))), "nonce": b64(nonce),
            "ciphertext": b64(AESGCM(command_key).encrypt(nonce, canonical({"actions": actions}),
                                                         aad(context, "command", seq, deadline)))}


def unwrap_master(wrapped, private_key, context, commitment):
    master = private_key.decrypt(unb64(wrapped, 384, 384), oaep(context))
    if len(master) != 32 or not hmac.compare_digest(hashlib.sha256(master).hexdigest(), commitment):
        raise Rejected("controller-authentication")
    return master


def decode_command(envelope, private_key, context, commitment, sequence, expires_at, now=None):
    fields = {"context", "kind", "seq", "deadline", "wrapped_key", "nonce", "ciphertext"}
    if not isinstance(envelope, dict) or set(envelope) != fields:
        raise Rejected("envelope-fields")
    if envelope["context"] != context or envelope["kind"] != "command":
        raise Rejected("envelope-context")
    if type(envelope["seq"]) is not int or envelope["seq"] != sequence:
        raise Rejected("envelope-sequence")
    now = time.time() if now is None else now
    if type(envelope["deadline"]) is not int or not now < envelope["deadline"] <= expires_at:
        raise Rejected("envelope-deadline")
    master = unwrap_master(envelope["wrapped_key"], private_key, context, commitment)
    command_key, _ = derive_keys(master, context)
    plaintext = AESGCM(command_key).decrypt(unb64(envelope["nonce"], 12, 12),
        unb64(envelope["ciphertext"], 16, COMMAND_LIMIT + 16),
        aad(context, "command", sequence, envelope["deadline"]))
    payload = strict_json(plaintext)
    if not isinstance(payload, dict) or set(payload) != {"actions"}:
        raise Rejected("payload-fields")
    validate_actions(payload["actions"])
    return master, payload["actions"]


def encode_result(master, context, seq, deadline, payload, kind="result"):
    if (kind not in ("result", "final") or len(payload) > RESULT_LIMIT or
        type(seq) is not int or seq <= 0 or type(deadline) is not int or deadline <= 0):
        raise Rejected("result-size-or-kind")
    _, result_key = derive_keys(master, context)
    nonce = secrets.token_bytes(12)
    return {"context": context, "kind": kind, "seq": seq, "deadline": deadline,
            "nonce": b64(nonce), "ciphertext": b64(AESGCM(result_key).encrypt(
                nonce, payload, aad(context, kind, seq, deadline)))}


def decode_result(envelope, master, context, seq, kind="result"):
    if not isinstance(envelope, dict) or set(envelope) != {"context", "kind", "seq", "deadline", "nonce", "ciphertext"}:
        raise Rejected("result-fields")
    if (kind not in ("result", "final") or envelope["context"] != context or envelope["kind"] != kind or
        type(envelope["seq"]) is not int or envelope["seq"] != seq or
        type(envelope["deadline"]) is not int or envelope["deadline"] <= 0):
        raise Rejected("result-context")
    _, result_key = derive_keys(master, context)
    return AESGCM(result_key).decrypt(unb64(envelope["nonce"], 12, 12),
        unb64(envelope["ciphertext"], 16, RESULT_LIMIT + 16),
        aad(context, kind, seq, envelope["deadline"]))


def clean_environment():
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "IDROID_PANEL_PORT": "27042"}
    if "RUNNER_TRACKING_ID" in os.environ:
        env["RUNNER_TRACKING_ID"] = os.environ["RUNNER_TRACKING_ID"]
    return env


def read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > limit:
            raise Rejected("private-file-type-or-size")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Rejected("private-file-growth")
    return data


def atomic(path, data, mode=0o600):
    fd, temporary = tempfile.mkstemp(prefix=".session-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def save_state(directory, state):
    atomic(directory / "state.json", canonical(state))


def outputs(continuing=False, result=None):
    # Only fixed flags and a generated ciphertext pathname enter Actions output.
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(f"continue={str(continuing).lower()}\nhas_result={str(result is not None).lower()}\nresult={result or ''}\n")


def stop_runtime(work):
    flag = work / "runtime-stop"
    try:
        fd = os.open(flag, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    except FileExistsError:
        info = flag.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise Rejected("invalid-stop-flag")


def live_tail(work):
    directories = list(work.glob("runtime-private-*"))
    if len(directories) != 1:
        return None
    directory = directories[0]
    if directory.is_symlink() or not directory.resolve().is_relative_to(work):
        raise Rejected("private-runtime-path")
    try:
        return read_private(directory / "boot.log", TAIL_LIMIT)
    except FileNotFoundError:
        return None


def result_zip(frame, result, tail):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        if frame is not None:
            if len(frame) > FRAME_LIMIT or not frame.startswith(b"\x89PNG\r\n\x1a\n"):
                raise Rejected("frame-format")
            archive.writestr("frame.png", frame)
        archive.writestr("result.json", canonical(result))
        if tail is not None:
            archive.writestr("boot-tail.log", tail)
    data = output.getvalue()
    if len(data) > RESULT_LIMIT:
        raise Rejected("result-size")
    return data


def panel_command(source, private, actions, deadline):
    argv = [sys.executable, str(source / "tools/panel.py")]
    with tempfile.TemporaryDirectory(prefix="panel-", dir=private) as temporary:
        frame_path = pathlib.Path(temporary) / "frame.png"
        for action in actions:
            op = action["op"]
            if op == "tap":
                argv += ["tap", str(action["x"]), str(action["y"])]
            elif op == "swipe":
                argv += ["swipe"] + [str(action[n]) for n in ("x1", "y1", "x2", "y2", "duration")]
            elif op == "key":
                argv += ["key", action["key"]]
            elif op == "wait":
                argv += ["sleep", str(action["seconds"])]
            elif op == "shot":
                argv += ["shot", str(frame_path)]
        argv += ["shot", str(frame_path)]
        timeout = min(120, deadline - time.time())
        if timeout <= 0:
            raise Rejected("execution-deadline")
        subprocess.run(argv, env=clean_environment(), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=timeout)
        return read_private(frame_path, FRAME_LIMIT)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Rejected("mailbox-redirect")


def fetch_mailbox(repository, token, etag, timeout):
    url = f"https://api.github.com/repos/{repository}/contents/{MAILBOX}?ref={BRANCH}"
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": PROTOCOL}
    if etag:
        headers["If-None-Match"] = etag
    try:
        with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(url, headers=headers), timeout=timeout) as response:
            raw = response.read(2 * COMMAND_LIMIT + 1)
            if len(raw) > 2 * COMMAND_LIMIT:
                raise Rejected("mailbox-size")
            document = strict_json(raw)
            if document.get("type") != "file" or document.get("path") != MAILBOX or document.get("encoding") != "base64":
                raise Rejected("mailbox-object")
            content = document.get("content")
            if not isinstance(content, str):
                raise Rejected("mailbox-content")
            data = unb64(content.replace("\n", ""), 1, COMMAND_LIMIT)
            return data, response.headers.get("ETag", "")[:256], 0
    except urllib.error.HTTPError as error:
        if error.code in (304, 404):
            return None, etag, 0
        retry = error.headers.get("Retry-After")
        if error.code == 429 or error.code >= 500 or (error.code == 403 and retry is not None):
            try:
                delay = int(retry) if retry is not None else 15
            except ValueError:
                delay = 15
            return None, etag, min(60, max(1, delay))
        raise Rejected("mailbox-http-failed") from error
    except (urllib.error.URLError, TimeoutError):
        return None, etag, 15


def initialize(args, directory, paths):
    directory.parent.mkdir(mode=0o700, exist_ok=True)
    info = directory.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Rejected("session-parent-permissions")
    directory.mkdir(mode=0o700)
    commitment = os.environ.get("RUNTIME_CONTROLLER_SHA256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", commitment):
        raise Rejected("controller-commitment-required")
    def revision(path):
        return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"],
            env=clean_environment(), stderr=subprocess.DEVNULL, timeout=10).decode("ascii").strip()
    context = {"protocol": PROTOCOL, "repository": os.environ["GITHUB_REPOSITORY"],
               "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
               "session_nonce": secrets.token_hex(32), "production_sha": revision(paths["source"]),
               "harness_sha": revision(pathlib.Path(__file__).resolve().parents[1])}
    validate_context(context)
    if context["production_sha"] != os.environ["PRODUCTION_SHA"] or context["harness_sha"] != os.environ["GITHUB_SHA"]:
        raise Rejected("checkout-provenance")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    atomic(directory / "private.pem", key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    manifest = {"context": context, "controller_sha256": commitment, "created_at": now,
                "expires_at": now + args.deadline, "public_key_sha256": hashlib.sha256(public).hexdigest(),
                "mailbox_branch": BRANCH, "mailbox_path": MAILBOX}
    state = {**manifest, "paths": {key: str(value) for key, value in paths.items()}, "next_sequence": 1,
             "last_seq": 0, "last_deadline": None, "last_wrapped_key": None,
             "actions_used": 0, "in_flight": None, "stopped": False}
    save_state(directory, state)
    atomic(paths["public"] / "session-public.pem", public)
    atomic(paths["public"] / "session-manifest.json", canonical(manifest))
    print("NETFIX_SESSION initialized", flush=True)


def wait_ready(args, state, paths):
    end = min(time.time() + args.timeout, state["expires_at"])
    while time.time() < end and not (paths["work"] / "runtime-stop").exists():
        try:
            report_path = paths["private"] / "runtime-report.json"
            report = strict_json(read_private(report_path, 2 * 1024 * 1024))
            processes = report.get("processes", {})
            panel = report.get("panel", {})
            if (time.time() - report_path.stat().st_mtime < 45 and
                report.get("verdicts", {}).get("HOME_SIGNAL") == "OBSERVED" and
                all(type(processes.get(name)) is int and processes[name] > 0
                    for name in ("launchd", "backboardd", "SpringBoard", "Preferences")) and
                panel.get("connected") is True and panel.get("on") is True):
                print("NETFIX_SESSION ready", flush=True)
                outputs(True)
                return 0
        except (FileNotFoundError, ValueError):
            pass
        time.sleep(2)
    outputs(False)
    print("NETFIX_SESSION not-ready", flush=True)
    return 1


def round_trip(args, directory, state, paths, key):
    if state["stopped"] or state["in_flight"] is not None or args.sequence != state["next_sequence"]:
        stop_runtime(paths["work"])
        outputs(False)
        return 1
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        raise Rejected("mailbox-token-required")
    end = min(time.monotonic() + args.timeout, time.monotonic() + max(0, state["expires_at"] - time.time()))
    etag = ""
    while time.monotonic() < end and not (paths["work"] / "runtime-stop").exists():
        data, etag, retry = fetch_mailbox(state["context"]["repository"], token, etag, min(10, end - time.monotonic()))
        if data is not None:
            try:
                envelope = strict_json(data)
                master, actions = decode_command(envelope, key, state["context"], state["controller_sha256"],
                                                  args.sequence, state["expires_at"])
                if state["actions_used"] + len(actions) > ACTION_LIMIT:
                    raise Rejected("session-action-limit")
            except Exception:
                # Authentication failures disclose neither payload nor decryption details.
                print("NETFIX_SESSION command-rejected", flush=True)
            else:
                # Persist the reservation before any UI side effect. A crash makes the
                # session stop on its next invocation, never replay the accepted batch.
                state.update(next_sequence=args.sequence + 1, last_seq=args.sequence,
                             last_deadline=envelope["deadline"], last_wrapped_key=envelope["wrapped_key"],
                             in_flight=args.sequence, actions_used=state["actions_used"] + len(actions))
                save_state(directory, state)
                frame = None
                result = {"seq": args.sequence, "status": "completed", "actions_requested": len(actions),
                          "actions_completed": len(actions), "signin": "EXTERNAL_CONTROL_NOT_VERIFIED"}
                stop = actions[-1]["op"] == "stop"
                try:
                    frame = panel_command(paths["source"], paths["private"], actions,
                                          min(envelope["deadline"], state["expires_at"]))
                except Exception:
                    result.update(status="execution-incomplete", actions_completed=None)
                    stop = True  # Unknown partial execution must never be retried.
                if stop:
                    stop_runtime(paths["work"])
                result["frame"] = "captured" if frame is not None else "unavailable"
                payload = result_zip(frame, result, live_tail(paths["work"]))
                encrypted = encode_result(master, state["context"], args.sequence, envelope["deadline"], payload)
                destination = paths["public"] / f"result-{args.sequence:04d}.enc"
                atomic(destination, canonical(encrypted))
                state.update(in_flight=None, stopped=stop)
                save_state(directory, state)
                outputs(not stop, destination)
                print("NETFIX_SESSION encrypted-result", flush=True)
                return 0
        delay = min(max(args.poll_seconds, retry), max(0, end - time.monotonic()))
        if delay:
            time.sleep(delay)
    # A missing controller batch ends the session. Never silently advance to a
    # sequence the controller has not observed or execute a delayed old batch.
    stop_runtime(paths["work"])
    state["stopped"] = True
    save_state(directory, state)
    outputs(False)
    print("NETFIX_SESSION no-command", flush=True)
    return 0


def final_result(directory, state, paths, key):
    frame = None
    if state["last_wrapped_key"] is not None and not (paths["work"] / "runtime-stop").exists():
        try:
            frame = panel_command(paths["source"], paths["private"], [{"op": "shot"}], time.time() + 10)
        except Exception:
            pass
    stop_runtime(paths["work"])
    end = time.monotonic() + 20
    cleanup = "NOT_VERIFIED"
    while time.monotonic() < end:
        try:
            report = strict_json(read_private(paths["private"] / "runtime-report.json", 2 * 1024 * 1024))
            if report.get("verdicts", {}).get("CLEANUP") in ("PASS", "FAIL"):
                cleanup = report["verdicts"]["CLEANUP"]
                if frame is None and state["last_wrapped_key"] is not None:
                    captures = report.get("captures", [])
                    if captures and captures[-1].get("phase") == "final":
                        name = captures[-1].get("file", "")
                        if isinstance(name, str) and re.fullmatch(r"capture-[0-9]{2}-final\.png", name):
                            frame = read_private(paths["private"] / name, FRAME_LIMIT)
                break
        except (FileNotFoundError, ValueError):
            pass
        time.sleep(1)
    destination = None
    if state["last_wrapped_key"] is not None:
        master = unwrap_master(state["last_wrapped_key"], key, state["context"], state["controller_sha256"])
        result = {"status": "final", "seq": state["last_seq"], "cleanup": cleanup,
                  "frame": "captured" if frame is not None else "unavailable",
                  "unfinished_sequence": state["in_flight"], "signin": "EXTERNAL_CONTROL_NOT_VERIFIED"}
        encrypted = encode_result(master, state["context"], state["last_seq"], state["last_deadline"],
                                  result_zip(frame, result, live_tail(paths["work"])), kind="final")
        destination = paths["public"] / "result-final.enc"
        atomic(destination, canonical(encrypted))
    state["stopped"] = True
    save_state(directory, state)
    (directory / "private.pem").unlink(missing_ok=True)
    outputs(False, destination)
    print("NETFIX_SESSION finalized", flush=True)
    return 0 if cleanup == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("init", "wait-ready", "round", "final"))
    for name in ("source", "work", "private", "public"):
        parser.add_argument("--" + name, type=pathlib.Path, required=True)
    parser.add_argument("--deadline", type=int, default=2400)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--sequence", type=int, default=1)
    parser.add_argument("--poll-seconds", type=int, default=15)
    args = parser.parse_args()
    if not (60 <= args.deadline <= 3600 and 1 <= args.timeout <= (900 if args.stage == "wait-ready" else 300)
            and 1 <= args.sequence <= 512 and 1 <= args.poll_seconds <= 60):
        parser.error("invalid bounded session parameters")
    if os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("disposable GitHub Actions runtime required")
    workspace = pathlib.Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    paths = {name: getattr(args, name).resolve() for name in ("source", "work", "private", "public")}
    if any(p == workspace or not p.is_relative_to(workspace) for p in paths.values()):
        parser.error("dedicated workspace directories required")
    if any(a.is_relative_to(b) or b.is_relative_to(a) for i, a in enumerate(paths.values())
           for b in list(paths.values())[i + 1:]):
        parser.error("source, firmware, private and public directories must be separate")
    paths["private"].mkdir(mode=0o700, parents=True, exist_ok=True)
    paths["public"].mkdir(mode=0o700, parents=True, exist_ok=True)
    run, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run) or not re.fullmatch(r"[1-9][0-9]{0,5}", attempt):
        parser.error("invalid Actions run identity")
    directory = pathlib.Path(os.environ["RUNNER_TEMP"]).resolve() / "netfix-runtime-session" / f"{run}-{attempt}"
    try:
        if args.stage == "init":
            initialize(args, directory, paths)
            return 0
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected("session-directory-permissions")
        lock_fd = os.open(directory / "lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_fd, "wb"):
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = strict_json(read_private(directory / "state.json", 64 * 1024))
            validate_context(state["context"])
            if (state["context"]["run_id"] != run or state["context"]["run_attempt"] != attempt or
                state["context"]["repository"] != os.environ["GITHUB_REPOSITORY"] or
                state["context"]["production_sha"] != os.environ["PRODUCTION_SHA"] or
                state["context"]["harness_sha"] != os.environ["GITHUB_SHA"] or
                not hmac.compare_digest(state["controller_sha256"], os.environ.get("RUNTIME_CONTROLLER_SHA256", "")) or
                state["paths"] != {key: str(value) for key, value in paths.items()}):
                raise Rejected("session-binding")
            if args.stage == "wait-ready":
                return wait_ready(args, state, paths)
            private_pem = read_private(directory / "private.pem", 8192)
            if (directory / "private.pem").stat().st_mode & 0o077:
                raise Rejected("private-key-permissions")
            key = serialization.load_pem_private_key(private_pem, password=None)
            if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 3072:
                raise Rejected("private-key-type")
            if args.stage == "round":
                return round_trip(args, directory, state, paths, key)
            return final_result(directory, state, paths, key)
    except (Exception, KeyboardInterrupt):
        # Never print exception text: requests, paths and subprocess arguments may be sensitive.
        with contextlib.suppress(Exception):
            stop_runtime(paths["work"])
        outputs(False)
        print("NETFIX_SESSION failed", flush=True)
        return 1


def interrupt(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    raise SystemExit(main())
