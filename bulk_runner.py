

import asyncio
import contextvars
import json
import queue
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from inspect import signature

import requests

from proto_util import assemble_proto, aes_encrypt

from ZestyXMaJor import (
    oauth, major_login, get_login_data, tcp_open_and_auth,
    tcp_heartbeat_loop, parse_proto, first, to_str, to_int,
    ok, info, warn, err,
)
from ZestyxImp import TCP_HEARTBEAT_INTERVAL
import main as M

from craftland import (
    match_start_plain, find_udp_info, big_ints, room_match_id,
    DEFAULT_MAP, DEFAULT_CLIENT_VERSION, _dicts,
)

# ── Constants ───────────────────────────────────────────────────
DISCONNECT_OPCODES = ("0b00", "0c00", "1e00")

DEFAULT_UDP_INFO_TIMEOUT = 30.0  
DEFAULT_RESTART_DELAY    = 4.0
DEFAULT_BATCH_SIZE       = 200
DEFAULT_MATCHES_PER_ACC  = 300

# ── 20 BD Play Map IDs (no-repeat rotation per account) ─────────
MAP_POOL = [
    "C31FAFFDBC2AE02A5FB393B4FC7BEBEAK062",
    "FD74B302771F93A77D7DE50EAB1C1EB0K062",
    "97FE119E78D6909DB2459B8915355A0EK062",
    "769B7075011DDD92C62B8C388D826A41K520",
    "C8CE29B64FFB1991868E4D3E89973807K675",
    "10530ECCC3CE298B0F8087AA1564F3C1K675",
    "E6DC42110A5B69631EE9853E78142B29K675",
    "147945BDE1CF8D7784FD95D729BE570DK675",
    "E0373DB0ADBF335E7A75DAD04371574AK675",
    "9C3274204675529868827073722B1B52K675",
    "80234ADFEF9EB16CDE3EC52A5085FC68K675",
    "4F063CFBABF58FA3AD72DF9B0ABC1847K675",
    "71B4D97D1D2721E9B5A132FA59F118D8K675",
    "1C261D466D69BDCBAF0856F4E270BA43K675",
    "464FA58723F51E80EEFAA1734A259391K675",
    "9A882B03B35E14585D76F7907FC25C2FK675",
    "23266187DBAC9C9DFBB38D9CA22DA15AK366",
    "19202C75EB7E17B7421F2F302A359B1BK366",
    "33C67699B2BC4A1B0BA6B71E7EDCE0C0K675",
    "FF19D982984EEA6956E0B9C3B2626A04K543",
]

WORKSHOP_LIKE_HOST = "clientbp.ppmainecoonghj.com"
WORKSHOP_LIKE_URL  = f"https://{WORKSHOP_LIKE_HOST}/SendWorkshopLike"
WORKSHOP_LIKE_MODE = 53



def _send_workshop_like_sync(jwt, map_code, match_id):

    try:
        payload = assemble_proto({
            1: map_code,
            2: int(match_id),
            4: 12,
            5: WORKSHOP_LIKE_MODE,
            6: 30,
        })
        encrypted = aes_encrypt(payload)

        headers = {
            "Host":             WORKSHOP_LIKE_HOST,
            "User-Agent":       "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept":           "*/*",
            "Accept-Encoding":  "deflate, gzip",
            "Authorization":    f"Bearer {jwt}",
            "X-GA":             "v1 1",
            "ReleaseVersion":   "OB56",
            "Content-Type":     "application/x-www-form-urlencoded",
            "X-Unity-Version":  "2018.4.12f1",
            "Content-Length":   str(len(encrypted)),
        }

        resp = requests.post(
            WORKSHOP_LIKE_URL,
            data=encrypted,
            headers=headers,
            timeout=20,
            verify=False,
        )

        preview = ""
        try:
            preview = resp.text[:200]
        except Exception:
            pass

        return resp.status_code == 200, resp.status_code, preview

    except Exception as e:
        return False, 0, str(e)


# ================================================================
# Context-aware stdout capture for UDP traffic
# ================================================================
_ORIGINAL_STDOUT = sys.stdout
_current_udp_log: "contextvars.ContextVar" = contextvars.ContextVar(
    "current_udp_log", default=None
)
_current_udp_buf: "contextvars.ContextVar" = contextvars.ContextVar(
    "current_udp_buf", default=None
)


class ContextualStdout:
    def write(self, s):
        log_fn = _current_udp_log.get()
        if log_fn is None:
            return _ORIGINAL_STDOUT.write(s)

        buf = _current_udp_buf.get() or ""
        buf += s
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            if line.strip():
                try:
                    log_fn(line)
                except Exception:
                    pass
        _current_udp_buf.set(buf)
        return len(s)

    def flush(self):
        log_fn = _current_udp_log.get()
        if log_fn is None:
            return _ORIGINAL_STDOUT.flush()
        buf = _current_udp_buf.get() or ""
        if buf.strip():
            try:
                log_fn(buf.strip())
            except Exception:
                pass
        _current_udp_buf.set("")

    def __getattr__(self, name):
        return getattr(_ORIGINAL_STDOUT, name)


if not isinstance(sys.stdout, ContextualStdout):
    sys.stdout = ContextualStdout()


# ================================================================
# Manager
# ================================================================
class BulkMatchManager:
    def __init__(
        self,
        batch_size: int = DEFAULT_BATCH_SIZE,
        matches_per_account: int = DEFAULT_MATCHES_PER_ACC,
        map_code: str = DEFAULT_MAP,
        udp_info_timeout: float = DEFAULT_UDP_INFO_TIMEOUT,
        restart_delay: float = DEFAULT_RESTART_DELAY,
    ):
        self.batch_size = batch_size
        self.matches_per_account = matches_per_account
        self.map_code = map_code  # last-used / fallback
        self.map_pool = list(MAP_POOL)
        self.udp_info_timeout = udp_info_timeout
        self.restart_delay = restart_delay
        self.send_like = True

        self.running = False
        self.accounts: list = []
        self.playing = 0
        self.finished = 0
        self.current_batch = 0
        self.total_batches = 0
        self._log_q: "queue.Queue[str]" = queue.Queue()
        self._thread = None
        # per-account map cursor (no repeat until pool exhausted)
        self._map_cursor: dict = {}
        # live map play counters: map_code -> {starts, finished, playing, last_uid, last_name}
        self.map_stats: dict = {}
        # live account presence: uid -> {nickname, map_code, match_no, status}
        self.live_players: dict = {}

    def set_map_code(self, code: str):
        self.map_code = code

    def set_map_pool(self, codes: list):
        cleaned = []
        for c in codes:
            c = str(c).strip()
            c = c.replace("#FREEFIRE", "").replace("#freefire", "").split("/")[0].strip()
            if len(c) == 36 and c not in cleaned:
                cleaned.append(c)
        if not cleaned:
            raise ValueError("map pool empty")
        self.map_pool = cleaned
        self._map_cursor.clear()
        self.map_code = cleaned[0]
        self.map_stats = {}

    def _next_map_for(self, uid) -> str:
        pool = self.map_pool or [self.map_code or DEFAULT_MAP]
        key = str(uid)
        i = self._map_cursor.get(key, 0)
        code = pool[i % len(pool)]
        self._map_cursor[key] = i + 1
        self.map_code = code
        return code

    def _touch_map_stat(self, map_code: str, *, start=False, finish=False,
                        playing_delta=0, uid=None, name=None):
        st = self.map_stats.setdefault(map_code, {
            "map_code": map_code,
            "starts": 0,
            "finished": 0,
            "playing": 0,
            "last_uid": "",
            "last_name": "",
        })
        if start:
            st["starts"] += 1
        if finish:
            st["finished"] += 1
        if playing_delta:
            st["playing"] = max(0, st["playing"] + playing_delta)
        if uid is not None:
            st["last_uid"] = str(uid)
        if name is not None:
            st["last_name"] = str(name or "")


    # ── logging ────────────────────────────────────────────────
    def log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        self._log_q.put(f"[{ts}] {msg}")

    def log_stream(self):
        while True:
            try:
                line = self._log_q.get(timeout=1.0)
                yield f"data: {line}\n\n"
            except queue.Empty:
                yield ": keepalive\n\n"

    # ── stats ──────────────────────────────────────────────────
    def stats(self) -> dict:
        # sorted map rows for UI (most starts first)
        maps = sorted(
            self.map_stats.values(),
            key=lambda x: (-x.get("starts", 0), x.get("map_code", "")),
        )
        players = sorted(
            self.live_players.values(),
            key=lambda x: (x.get("status") != "playing", x.get("uid", "")),
        )
        return {
            "playing":       self.playing,
            "finished":      self.finished,
            "accounts":      len(self.accounts),
            "running":       self.running,
            "map_code":      self.map_code,
            "map_pool_size": len(self.map_pool),
            "map_pool":      list(self.map_pool),
            "maps":          maps,
            "players":       players[:200],
            "current_batch": self.current_batch,
            "total_batches": self.total_batches,
            "send_like":     self.send_like,
        }

    # ── lifecycle ──────────────────────────────────────────────
    def start(self, accounts: list, map_code: str = None):
        if self.running:
            raise RuntimeError("already running")
        if map_code:
            self.map_code = map_code
        self.accounts = accounts
        self.playing = 0
        self.finished = 0
        self.current_batch = 0
        self.total_batches = 0
        self.running = True
        self._thread = threading.Thread(target=self._run_sync, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        self.log("Stop requested — waiting for current matches to finish...")

    def _run_sync(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._run())
        except Exception as e:
            self.log(f"FATAL: {e}")
        finally:
            loop.close()
            self.running = False

    # ── orchestration ──────────────────────────────────────────
    async def _run(self):
        total = len(self.accounts)
        self.total_batches = (total + self.batch_size - 1) // self.batch_size
        self._map_cursor.clear()
        # keep historical map_stats across runs unless you want reset:
        # self.map_stats.clear()
        self.live_players.clear()
        self.log(
            f"Starting: {total} accounts in {self.total_batches} "
            f"batch(es) of {self.batch_size}  "
            f"maps={len(self.map_pool)} BD pool (rotate no-repeat per id)"
        )

        for bi in range(self.total_batches):
            if not self.running:
                break
            self.current_batch = bi + 1
            start = bi * self.batch_size
            batch = self.accounts[start:start + self.batch_size]
            self.log(
                f"=== Batch {self.current_batch}/{self.total_batches} "
                f"({len(batch)} accounts) ==="
            )
            await self._run_batch(batch)
            self.log(f"=== Batch {self.current_batch} complete ===")

        self.log("ALL BATCHES COMPLETE")
        self.running = False

    async def _run_batch(self, batch: list):
        workers = min(max(len(batch), 1), 256)
        executor = ThreadPoolExecutor(max_workers=workers)
        tasks = []
        for idx, acc in enumerate(batch):
            uid = _extract(acc, ("uid", "UID", "id", "ID", "account_id", "user_id"))
            pw  = _extract(acc, ("password", "PASSWORD", "pass", "PASS",
                                 "pw", "PW", "pwd", "PWD"))
            if not uid or not pw:
                self.log(f"[batch] skip invalid account #{idx}")
                continue
            tasks.append(self._account_worker(uid, pw, idx, executor))
        await asyncio.gather(*tasks, return_exceptions=True)
        executor.shutdown(wait=False)

    # ── per-account worker ─────────────────────────────────────
    async def _account_worker(self, uid, pw, idx, executor):
        """
        Infinite, OVERLAPPING match loop for one account.
        """
        finished_count = 0
        started_count = 0
        live_tasks: set = set()

        while finished_count < self.matches_per_account and self.running:
            started_count += 1
            match_no = started_count
            joined_evt = asyncio.Event()

            async def _run_and_count(match_no=match_no, joined_evt=joined_evt):
                nonlocal finished_count
                self.playing += 1
                try:
                    result = await self._run_one_match(
                        uid, pw, idx, match_no, executor, joined_evt
                    )
                    if result == "finished":
                        finished_count += 1
                        self.finished += 1
                        self.log(f"[{idx}.{match_no}] ✅ Match finished "
                                 f"({finished_count}/{self.matches_per_account})")
                    elif result == "no_udp_info":
                        self.log(f"[{idx}.{match_no}] ⚠ No UDP info — gave up on this attempt")
                    else:
                        self.log(f"[{idx}.{match_no}] ↻ Session ended: {result}")
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self.log(f"[{idx}.{match_no}] ✖ Error: {e}")
                finally:
                    self.playing = max(0, self.playing - 1)

            t = asyncio.create_task(_run_and_count())
            live_tasks.add(t)
            t.add_done_callback(live_tasks.discard)

            joined_wait = asyncio.ensure_future(joined_evt.wait())
            try:
                await asyncio.wait({joined_wait, t}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                if not joined_wait.done():
                    joined_wait.cancel()

            if not self.running:
                break
            await asyncio.sleep(self.restart_delay)

        if live_tasks:
            await asyncio.gather(*live_tasks, return_exceptions=True)

    # ── single-match flow ──────────────────────────────────────
    async def _run_one_match(self, uid, pw, idx, match_no, executor, joined_evt):
        tag = f"{idx}.{match_no}"
        loop = asyncio.get_event_loop()

        # 0. Next map for this account (different each match, no repeat in pool)
        map_code = self._next_map_for(uid)
        self._touch_map_stat(map_code, start=True, playing_delta=1, uid=uid)
        self.live_players[str(uid)] = {
            "uid": str(uid),
            "nickname": "",
            "map_code": map_code,
            "match_no": match_no,
            "status": "starting",
        }
        self.log(f"[{tag}] 🗺 map=#FREEFIRE{map_code}")

        # 1. OAuth
        oid, at = await loop.run_in_executor(executor, oauth, uid, pw)

        # 2. MajorLogin
        jwt, sk, siv, acc_id, srv_t, kts = await loop.run_in_executor(
            executor, major_login, oid, at, "4"
        )

        # 3. GetLoginData
        gld = await loop.run_in_executor(executor, get_login_data, jwt, oid, "4")
        online   = gld["online"]
        region   = gld["region"]
        nickname = gld.get("nickname") or gld.get("account_name") or ""
        self.live_players[str(uid)] = {
            "uid": str(uid),
            "nickname": nickname,
            "map_code": map_code,
            "match_no": match_no,
            "status": "playing",
            "region": region,
        }
        self._touch_map_stat(map_code, uid=uid, name=nickname)

        # 4. Build match-start
        ms = match_start_plain(acc_id, map_code)

        # 5. TCP + match-start
        writer, fr = await tcp_open_and_auth(
            online, sk, siv, jwt, acc_id, kts, region, ms,
            start_opcode="0e14",
        )
        if not writer:
            self._touch_map_stat(map_code, playing_delta=-1, uid=uid)
            if str(uid) in self.live_players:
                self.live_players[str(uid)]["status"] = "error"
            return "tcp_auth_failed"

        stop           = asyncio.Event()
        match_finished = asyncio.Event()
        hb = asyncio.create_task(
            tcp_heartbeat_loop(writer, sk, siv, stop, TCP_HEARTBEAT_INTERVAL)
        )

        found    = None
        room_mid = 0

        try:
            # 6. Wait for UDP info frame
            deadline = time.time() + self.udp_info_timeout
            while time.time() < deadline and self.running:
                if found:
                    break
                fm = await fr.next_frame(timeout=2)
                if not fm:
                    continue
                op, payload = fm

                if op.hex() in DISCONNECT_OPCODES:
                    self._touch_map_stat(map_code, playing_delta=-1, uid=uid)
                    if str(uid) in self.live_players:
                        self.live_players[str(uid)]["status"] = "error"
                    return "disconnected"

                found = find_udp_info(payload, map_code)
                room_mid = room_mid or room_match_id(payload)

            if not found:
                self._touch_map_stat(map_code, playing_delta=-1, uid=uid)
                if str(uid) in self.live_players:
                    self.live_players[str(uid)]["status"] = "error"
                return "no_udp_info"

            # 7. Close TCP, start UDP ping
            self.log(f"[{tag}] ⏹ TCP closed → starting UDP ping")
            stop.set()
            hb.cancel()
            try:
                writer.close()
            except Exception:
                pass

            match_id = found.get("match_id", 0) or room_mid
            if not match_id:
                self._touch_map_stat(map_code, playing_delta=-1, uid=uid)
                if str(uid) in self.live_players:
                    self.live_players[str(uid)]["status"] = "error"
                return "no_match_id"

            host, port = M.parse_addr(found["server"])
            port = port or 10018

            def _on_event(ev, _evt=joined_evt):
                if ev == "joined":
                    _evt.set()

            kwargs = dict(
                host=host, port=port,
                key_hex=found["udp_key"], token="",
                player_id=int(acc_id), match_id=int(match_id),
                mask=found["mask"], variant53=True,
                extra448={
                    "device_fingerprint": map_code,
                    **({"player_name": nickname} if nickname else {}),
                },
            )
            _udp_params = signature(M.udp_session).parameters
            if "match_stop" in _udp_params:
                kwargs["match_stop"] = match_finished
            if "tcp_stop" in _udp_params:
                kwargs["tcp_stop"] = stop
            if "on_event" in _udp_params:
                kwargs["on_event"] = _on_event
            else:
                joined_evt.set()

            # ── UDP traffic capture ────────────────────────────
            self.log(
                f"[{tag}] 🔵 UDP session  server={host}:{port}  "
                f"key={found['udp_key'][:8]}…  mask={found['mask']}  "
                f"match_id={match_id}"
            )

            token = _current_udp_log.set(
                lambda m, _t=tag: self.log(f"[{_t}] 🔵 UDP: {m}")
            )
            _current_udp_buf.set("")
            try:
                await M.udp_session(**kwargs)
            finally:
                _current_udp_log.reset(token)
                _current_udp_buf.set("")
                joined_evt.set()

            if match_finished.is_set():
                self.log(f"[{tag}] 🔵 UDP: CMD 103 received — match finished, "
                         f"no more UDP pings for this match")
                self._touch_map_stat(map_code, finish=True, playing_delta=-1,
                                     uid=uid, name=nickname)
                if str(uid) in self.live_players:
                    self.live_players[str(uid)]["status"] = "finished"

                # ── SendWorkshopLike after CMD 103 ──────────────
                if self.send_like:
                    self.log(
                        f"[{tag}] 👍 SendWorkshopLike → "
                        f"map={map_code}  match_id={match_id}"
                    )
                    try:
                        like_ok, like_status, like_body = await loop.run_in_executor(
                            executor, _send_workshop_like_sync,
                            jwt, map_code, match_id,
                        )
                        if like_ok:
                            self.log(f"[{tag}] ✓ Workshop like sent (HTTP {like_status})")
                        else:
                            self.log(
                                f"[{tag}] ✗ Workshop like failed "
                                f"(HTTP {like_status}): {like_body}"
                            )
                    except Exception as e:
                        self.log(f"[{tag}] ✗ Workshop like exception: {e}")

                return "finished"

            self.log(f"[{tag}] 🔵 UDP: session ended without CMD 103")
            self._touch_map_stat(map_code, playing_delta=-1, uid=uid, name=nickname)
            if str(uid) in self.live_players:
                self.live_players[str(uid)]["status"] = "ended"
            return "udp_ended"

        finally:
            # safety: if we never decremented playing for this map (early return)
            try:
                st = self.map_stats.get(map_code)
                if st and st.get("playing", 0) > 0 and not match_finished.is_set():
                    # only if we still think this match is in-flight
                    pass
            except Exception:
                pass
            stop.set()
            try:
                await asyncio.wait_for(hb, timeout=2)
            except (Exception, asyncio.CancelledError):
                hb.cancel()
            try:
                writer.close()
            except Exception:
                pass


# ================================================================
# Helpers
# ================================================================
def _extract(acc: dict, keys):
    for k in keys:
        if k in acc and acc[k]:
            return str(acc[k])
    return None


def extract_accounts(data):
    if isinstance(data, list):
        return [a for a in data if isinstance(a, dict)]
    if isinstance(data, dict):
        for key in ("accounts", "users", "data", "list", "items"):
            if key in data and isinstance(data[key], list):
                return [a for a in data[key] if isinstance(a, dict)]
        if any(k in data for k in ("uid", "UID", "password", "PASSWORD")):
            return [data]
    return []