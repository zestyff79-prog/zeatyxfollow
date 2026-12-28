#!/usr/bin/env python3
"""
Craftland BD UDP — no-login bulk player + live map stats.
Railway / local: PORT env, gunicorn ready.
"""
import json
import os
import queue
import re
import time
from collections import deque
from threading import RLock

from flask import Flask, request, jsonify, send_from_directory, Response

from bulk_runner import BulkMatchManager, extract_accounts, MAP_POOL
from craftland import DEFAULT_MAP

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INDEX_HTML = "index.html"

INFINITE_MATCHES      = 10 ** 9
DEFAULT_RESTART_DELAY = 4.0
DEFAULT_BATCH_SIZE    = 200


class StreamingBulkManager(BulkMatchManager):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._history: deque = deque(maxlen=3000)
        self._subs_lock = RLock()
        self._subs: list = []

    def log(self, msg: str):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self._history.append(line)
        with self._subs_lock:
            dead = []
            for q in self._subs:
                try:
                    q.put_nowait(line)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                try:
                    self._subs.remove(q)
                except ValueError:
                    pass

    def subscribe(self):
        q = queue.Queue(maxsize=3000)
        with self._subs_lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q):
        with self._subs_lock:
            try:
                self._subs.remove(q)
            except ValueError:
                pass

    def history(self):
        return list(self._history)

    def stats(self):
        s = super().stats()
        s["restart_delay"] = self.restart_delay
        s["matches_per_account"] = self.matches_per_account
        s["infinite"] = self.matches_per_account >= 10 ** 8
        return s


manager = StreamingBulkManager(
    batch_size=DEFAULT_BATCH_SIZE,
    matches_per_account=INFINITE_MATCHES,
    map_code=DEFAULT_MAP,
    restart_delay=DEFAULT_RESTART_DELAY,
)

app = Flask(__name__)


@app.route("/api/health")
def health():
    return jsonify({"ok": True, "service": "craftland-bd-udp", "maps": len(MAP_POOL)})


@app.route("/api/maps", methods=["GET"])
def list_maps():
    return jsonify({
        "ok": True,
        "count": len(MAP_POOL),
        "maps": [f"#FREEFIRE{c}" for c in MAP_POOL],
        "codes": list(MAP_POOL),
    })


@app.route("/api/accounts/upload", methods=["POST"])
def upload_accounts():
    if manager.running:
        return jsonify({"error": "a run is already in progress — stop first"}), 400

    if request.is_json:
        data = request.get_json(silent=True)
    elif "file" in request.files:
        try:
            data = json.load(request.files["file"])
        except Exception as e:
            return jsonify({"error": f"invalid JSON file: {e}"}), 400
    else:
        return jsonify({"error": "send JSON body or multipart file"}), 400

    if data is None:
        return jsonify({"error": "invalid JSON"}), 400

    accounts = extract_accounts(data)
    if not accounts:
        return jsonify({"error": "no accounts found (need uid + password)"}), 400

    manager.accounts = accounts
    manager.playing = 0
    manager.finished = 0
    manager.log(f"Loaded {len(accounts)} accounts")
    return jsonify({"ok": True, "count": len(accounts)})


@app.route("/api/matches/start", methods=["POST"])
def start_matches():
    data = request.get_json(silent=True) or {}

    map_code = (data.get("map_code") or "").strip()
    map_code = re.sub(r"(?i)^#?FREEFIRE", "", map_code).split("/")[0].strip()
    if map_code and not re.fullmatch(r"[0-9A-Za-z]{36}", map_code):
        return jsonify({
            "error": "map_code must be 36 chars, or leave empty for 20-map BD pool"
        }), 400

    if manager.running:
        return jsonify({"error": "already running"}), 400

    if "accounts" in data and data["accounts"]:
        accounts = extract_accounts(data["accounts"])
        if not accounts:
            return jsonify({"error": "no valid accounts in payload"}), 400
        manager.accounts = accounts

    if not manager.accounts:
        return jsonify({"error": "upload accounts first"}), 400

    if "restart_delay" in data:
        try:
            manager.restart_delay = max(0.0, float(data["restart_delay"]))
        except (TypeError, ValueError):
            pass

    pool = data.get("map_pool")
    if isinstance(pool, list) and pool:
        try:
            manager.set_map_pool(pool)
        except Exception as e:
            return jsonify({"error": f"bad map_pool: {e}"}), 400

    if map_code:
        manager.start(manager.accounts, map_code=map_code)
        mode = "single"
    else:
        manager.start(manager.accounts)
        mode = "pool-rotate"

    return jsonify({
        "ok": True,
        "mode": mode,
        "map_code": map_code or "(20-map BD pool)",
        "map_pool_size": len(manager.map_pool),
        "accounts": len(manager.accounts),
        "restart_delay": manager.restart_delay,
        "matches_per_account": "infinite",
    })


@app.route("/api/matches/stop", methods=["POST"])
def stop_matches():
    manager.stop()
    return jsonify({"ok": True})


@app.route("/api/stats", methods=["GET"])
def stats():
    return jsonify(manager.stats())


@app.route("/api/logs/history", methods=["GET"])
def logs_history():
    return jsonify({"logs": manager.history()})


@app.route("/api/logs", methods=["GET"])
def logs():
    q = manager.subscribe()
    history = manager.history()

    def stream():
        try:
            for line in history:
                yield f"data: {line}\n\n"
            while True:
                try:
                    yield f"data: {q.get(timeout=15)}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            manager.unsubscribe(q)

    return Response(stream(), mimetype="text/event-stream")


@app.route("/")
@app.route("/app")
def serve_ui():
    return send_from_directory(BASE_DIR, INDEX_HTML)


@app.errorhandler(404)
def _404(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "not found"}), 404
    return send_from_directory(BASE_DIR, INDEX_HTML)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f" → UI   : http://0.0.0.0:{port}/")
    print(f" → API  : http://0.0.0.0:{port}/api/*")
    print(f" → Maps : {len(MAP_POOL)} BD pool (empty map code = rotate)")
    app.run(host="0.0.0.0", port=port, threaded=True)
