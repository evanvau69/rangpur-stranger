"""
Rangpurs Strangers - Lightweight real-time anonymous group chat server.

Features:
- Single shared group room where everyone can chat together via WebSocket.
- Non-permanent temporary identities: Stranger 1, Stranger 2, ...
  Numbers are assigned on join and immediately released when a user leaves.
- Silent rolling cleanup: when total messages reach 500, the oldest 300 messages
  are silently deleted (keeping the newest 200) with zero visible notice to users.
- Automatic profanity/slang detection with instant IP ban and kick.
- Admin-toggleable smart chat assistant bot (clearly labeled with a BOT badge,
  supports optional Gemini API key or built-in friendly Banglish/English replies).
- Password-protected Admin Panel at /admin for bot toggle, IP bans, filter words,
  and live honest room monitoring.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiohttp import ClientSession, ClientTimeout, WSMsgType, web

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
STATE_FILE = BASE_DIR / "admin_state.json"

MAX_MESSAGES = int(os.getenv("MAX_MESSAGES", "500"))
TRIM_DELETE_COUNT = int(os.getenv("TRIM_DELETE_COUNT", "300"))
MAX_MESSAGE_LENGTH = 500
RATE_LIMIT_SECONDS = 0.6
TYPING_TIMEOUT_SECONDS = 4.0
TRUST_PROXY = os.getenv("TRUST_PROXY", "0") == "1"
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "rangpur123")
ADMIN_COOKIE_NAME = "rs_admin_session"
ALLOWED_ORIGINS = [
    o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()
]

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

DEFAULT_BANNED_WORDS: list[str] = [
    # Common English abuse
    "fuck",
    "fucker",
    "fucking",
    "motherfucker",
    "mf",
    "bitch",
    "asshole",
    "bastard",
    "dickhead",
    "pussy",
    "slut",
    "whore",
    "cunt",
    "nigger",
    "retard",
    # Common Banglish abuse / slang
    "madarchod",
    "madar chod",
    "bhenchod",
    "bhen chod",
    "behenchod",
    "bokachoda",
    "boka choda",
    "boka coda",
    "choda",
    "chuda",
    "chudi",
    "chudai",
    "khanki",
    "magi",
    "harami",
    "haramjada",
    "kuttar baccha",
    "kutta",
    "shuorer baccha",
    "suorer baccha",
    "gandu",
    "randi",
    "baler",
    "baaler",
    "banchod",
    "bc",
    "mc",
    "shala",
    "sala",
    "kamin",
    "kamina",
    "loda",
    "laura",
    "gud",
    "dhon",
    "dhoon",
    # Common Bangla Unicode abuse
    "মাগি",
    "খানকি",
    "মাদারচোদ",
    "বোকাচোদা",
    "হারামি",
    "হারামজাদা",
    "চোদা",
    "চুদা",
    "চুদি",
    "কুত্তার বাচ্চা",
    "শুয়োরের বাচ্চা",
    "রান্ডি",
    "গান্ডু",
    "বালের",
    "শালা",
    "বাল",
    "ধোন",
    "ভোদাই",
]

# Simple multi-char words that should match as whole tokens/phrases to avoid false positives
LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "@": "a",
        "$": "s",
        "5": "s",
        "!": "i",
        "7": "t",
    }
)


def sanitize_text(text: str, max_len: int = MAX_MESSAGE_LENGTH) -> str:
    cleaned = CONTROL_CHARS_RE.sub("", text)
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()[:max_len]


def normalize_for_filter(text: str) -> tuple[str, str]:
    """Return (spaced_normalized, collapsed_letters) for accurate slang checks."""
    low = ZERO_WIDTH_RE.sub("", text).lower().translate(LEET_MAP)
    # Replace punctuation/symbols with spaces while keeping Bangla Unicode range intact
    spaced = re.sub(r"[^a-z0-9\u0980-\u09ff\s]", " ", low)
    spaced = re.sub(r"\s+", " ", spaced).strip()
    # Collapse 3+ repeated characters (e.g., fuuuuck -> fuuck -> also squeeze 2+ for fuzzy)
    squeezed = re.sub(r"(.)\1{1,}", r"\1", spaced)
    return spaced, squeezed


def get_client_ip(request: web.Request) -> str:
    if TRUST_PROXY:
        fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            return fwd
        real_ip = request.headers.get("X-Real-IP", "").strip()
        if real_ip:
            return real_ip
    return request.remote or "unknown"


def contains_banned_word(text: str, words: list[str]) -> str | None:
    """Return matched banned phrase if text contains profanity/slang, else None."""
    spaced, squeezed = normalize_for_filter(text)
    if not spaced:
        return None
    # Also check a de-punctuated compact version for long obfuscated words like f.u.c.k
    compact = spaced.replace(" ", "")
    for raw_word in words:
        word = raw_word.strip().lower()
        if not word:
            continue
        word_spaced, word_squeezed = normalize_for_filter(word)
        if not word_spaced:
            continue
        # Exact word/phrase boundary match (safe for short tokens like 'mc', 'bc', 'sala')
        pattern = r"(?<![a-z0-9\u0980-\u09ff])" + re.escape(word_spaced) + r"(?![a-z0-9\u0980-\u09ff])"
        if re.search(pattern, spaced):
            return raw_word
        # Repeated-letter match (e.g., 'fuuuuck', 'saaaala', 'madarchooood')
        if len(word_squeezed) >= 3:
            pat_sq = r"(?<![a-z0-9\u0980-\u09ff])" + re.escape(word_squeezed) + r"(?![a-z0-9\u0980-\u09ff])"
            if re.search(pat_sq, squeezed):
                return raw_word
        # Obfuscated spacing for longer words (length >= 4, e.g., 'f u c k')
        compact_word = word_spaced.replace(" ", "")
        if len(compact_word) >= 4 and " " not in word_spaced:
            if compact_word in compact and len(compact_word) >= 5:
                return raw_word
            # Exact space-separated letters like 'f u c k'
            spaced_letters = r"(?<![a-z0-9])" + r"\s+".join(re.escape(c) for c in word_spaced) + r"(?![a-z0-9])"
            if re.search(spaced_letters, spaced):
                return raw_word
    return None


def banned_html_page(reason: str, ip: str) -> str:
    safe_reason = (
        reason.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Access Blocked — Rangpurs Strangers</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: Inter, system-ui, sans-serif; color: #142b23; background: #f3f7f5;
      background-image: radial-gradient(#ccddd5 1.25px, transparent 1.25px); background-size: 16px 16px;
      padding: 20px;
    }}
    .card {{
      max-width: 440px; width: 100%; background: #fff; border-radius: 24px; padding: 32px 28px;
      text-align: center; box-shadow: 0 20px 50px -20px rgba(4, 106, 78, 0.18);
      border: 1px solid rgba(224, 58, 75, 0.25);
    }}
    .badge {{
      display: inline-block; padding: 5px 12px; border-radius: 999px;
      background: #feeceb; color: #dc2626; font-weight: 700; font-size: 0.76rem; margin-bottom: 12px;
    }}
    h1 {{ margin: 0 0 10px; font-size: 1.45rem; color: #034e39; }}
    p {{ margin: 0 0 8px; color: #5a7268; font-size: 0.92rem; line-height: 1.5; }}
    .ip {{ font-family: monospace; font-size: 0.8rem; color: #7c9188; margin-top: 14px; }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">IP BANNED</span>
    <h1>You have been banned</h1>
    <p>{safe_reason}</p>
    <p>Please respect community guidelines. If you believe this is a mistake, contact the site admin.</p>
    <div class="ip">Detected IP: {ip}</div>
  </div>
</body>
</html>"""


def generate_builtin_reply(text: str, sender_name: str, bot_name: str) -> str:
    """Friendly Banglish/English/Bangla fallback replies when no Gemini API key is set."""
    t = text.lower().strip()

    if any(w in t for w in ("assalamu", "salam", "সালাম")):
        return random.choice(
            [
                f"Walaikum Assalam {sender_name}! Kemon achen? 😊",
                f"Walaikum Assalam! Shagotom Rangpurs Strangers e. Ki khobor?",
            ]
        )
    if any(w in t for w in ("hi", "hello", "hey", "হ্যালো", "হাই", "yo")):
        return random.choice(
            [
                f"Hey {sender_name}! Kemon cholche din ta?",
                f"Hello {sender_name}! Adday shobai kemon achen? ✨",
                f"Hi there! Kon dik theke join korlen?",
            ]
        )
    if any(w in t for w in ("kemon", "how are you", "কেমন", "ki khobor", "ki obostha")):
        return random.choice(
            [
                "Alhamdulillah bhalo achi! Apni kemon achen?",
                "Ei toh bhalo cholche! Apnar din ta kemon jacche?",
                "Darun achi 😊 Ki korchen ekhon?",
            ]
        )
    if any(w in t for w in ("rangpur", "রংপুর", "carmichael", "begum rokeya", "modern")):
        return random.choice(
            [
                "Rangpur mane-i shundor shohorti, cha, ar adda! Apni Rangpur er kon elakay?",
                "Rangpur er weather ta bhaloi thande thande hoy! Apnar priyo jayga konta?",
                "Carmichael College ba Tajhat Palace er kotha mone pore gelo! Darun jayga.",
            ]
        )
    if any(w in t for w in ("joke", "funny", "hasir", "মজা", "জোক")):
        return random.choice(
            [
                "Ekta choto joke: Student bollo 'Sir, ami ajke homework kori nai, karon amar kache ekta solid reason ache!' Sir: 'Ki?' Student: 'Amra toh online class e achi, basar kaj bashay rekhe ashchi!' 😄",
                "WiFi slow hole je dhorjo manush dekhay, exam hall eo shei dhorjo thakle sobai topper hoto! 😂",
            ]
        )
    if any(w in t for w in ("name", "tomar nam", "tumar nam", "who are you", "ke tumi", "তুমি কে", "bot", "ai")):
        return f"Ami {bot_name} — ei room er automated assistant bot! Kono question thakle bolte paren. 🤖"
    if any(w in t for w in ("weather", "brishti", "gorom", "sheet", "বৃষ্টি", "শীত", "গরম")):
        return "Amader kache live weather data nai ekhon, tobe Rangpur er hawa ta shob somoy bhaloi lage! Apnar dike kemon?"
    if any(w in t for w in ("time", "koyta", "কয়টা")):
        return f"Ekhon server time onujayi {time.strftime('%I:%M %p')}!"
    if any(w in t for w in ("help", "rule", "niyom", "admin")):
        return "Simple rules: shobai polite thakben, slang/gala-gali korle auto IP ban hobe, ar kono personal number share korben na. Happy chatting!"
    if any(w in t for w in ("bye", "good night", "gn", "allah hafez", "tata")):
        return random.choice(
            [
                f"Allah Hafez {sender_name}! Bhalo thakben. 👋",
                f"Good night {sender_name}! Abar dekha hobe adday. ✨",
            ]
        )
    if "?" in t or any(
        w in t
        for w in ("ki ", "keno", "kivabe", "kothay", "kokhon", "what", "why", "how", "when", "where", "can you", "tell me", "bolto", "bolo")
    ):
        return random.choice(
            [
                f"Bhalo proshno {sender_name}! Aro ektu detail e bolle sundor kore answer dite parbo. 😊",
                "Hmm, besh interesting topic! Onnoder motamot o sunte bhalo lagbe.",
                "Ami ekhon basic mode e achi, tai full deep answer dite parchi na — kintu apnar question ta darun! Group er onnora ki vaben?",
            ]
        )
    return random.choice(
        [
            "Ekhane adda ta jome uthche! 😊",
            "Darun kotha bolchen! Tarpor ki holo?",
            "Interesting! Aro shunte chai.",
        ]
    )


async def call_gemini_api(
    api_key: str,
    text: str,
    sender_name: str,
    bot_name: str,
    recent_context: list[str] | None = None,
) -> tuple[str | None, str | None]:
    """Optional Gemini API integration with model fallback and short conversation context."""
    context_block = ""
    if recent_context:
        context_block = "Recent chat:\n" + "\n".join(recent_context[-6:]) + "\n\n"
    prompt = (
        f"You are {bot_name}, a friendly, polite, concise group chat assistant bot in a Bangladeshi "
        "community room called 'Rangpurs Strangers'. Reply naturally in 1-2 short sentences matching "
        "the user's language (Banglish, Bangla, or English). Be warm, helpful, varied, and never repetitive. "
        f"If asked who you are, be honest that you are {bot_name} (an AI assistant bot).\n\n"
        f"{context_block}{sender_name}: {text}\n{bot_name}:"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.8, "maxOutputTokens": 140},
    }
    models = ("gemini-2.0-flash", "gemini-2.0-flash-lite", "gemini-1.5-flash")
    last_err = None
    try:
        async with ClientSession(timeout=ClientTimeout(total=12)) as session:
            for model in models:
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{model}:generateContent?key={urllib.parse.quote(api_key)}"
                )
                async with session.post(url, json=payload) as resp:
                    if resp.status != 200:
                        body = (await resp.text())[:180]
                        last_err = f"{model} HTTP {resp.status}: {body}"
                        continue
                    data = await resp.json()
                    candidates = data.get("candidates") or []
                    if not candidates:
                        last_err = f"{model} returned no candidates"
                        continue
                    parts = candidates[0].get("content", {}).get("parts") or []
                    if not parts:
                        last_err = f"{model} returned empty parts"
                        continue
                    reply = str(parts[0].get("text", "")).strip()
                    if reply:
                        return sanitize_text(reply, 360), None
    except Exception as exc:
        last_err = str(exc)
    if last_err:
        print(f"[bot] Gemini fallback triggered: {last_err}")
    return None, last_err


@dataclass
class Participant:
    client_id: str
    number: int
    name: str
    color_index: int
    ip: str
    ws: web.WebSocketResponse
    joined_at: float = field(default_factory=time.time)
    last_message_at: float = 0.0
    last_typing_at: float = 0.0
    typing: bool = False

    def public_info(self) -> dict[str, Any]:
        return {
            "id": self.client_id,
            "name": self.name,
            "number": self.number,
            "colorIndex": self.color_index,
            "typing": self.typing,
        }

    def admin_info(self) -> dict[str, Any]:
        info = self.public_info()
        info["ip"] = self.ip
        info["joinedAt"] = self.joined_at
        return info


@dataclass
class ChatMessage:
    msg_id: str
    sender_id: str
    sender_name: str
    sender_number: int
    color_index: int
    text: str
    timestamp: float
    kind: str = "chat"  # "chat" | "system"
    is_bot: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.msg_id,
            "senderId": self.sender_id,
            "senderName": self.sender_name,
            "senderNumber": self.sender_number,
            "colorIndex": self.color_index,
            "text": self.text,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "isBot": self.is_bot,
        }


class GroupChatHub:
    """Manages participants, silent 500->200 rolling buffer, IP bans, bot, and admin state."""

    def __init__(self) -> None:
        self.participants: dict[str, Participant] = {}
        self.used_numbers: set[int] = set()
        self.messages: list[ChatMessage] = []
        self.reports: list[dict[str, Any]] = []
        self.admin_sessions: set[str] = set()

        # Persisted admin settings (never stores chat messages)
        self.bot_enabled: bool = True
        self.bot_name: str = "Rangpur Assistant"
        self.bot_cooldown_seconds: float = 2.0
        self.gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
        self.banned_words: list[str] = list(DEFAULT_BANNED_WORDS)
        self.banned_ips: dict[str, dict[str, Any]] = {}
        self.admin_password_hash: str = ""
        self.admin_password_salt: str = ""

        # Telemetry (visible only in admin panel)
        self.trim_cycles: int = 0
        self.total_trimmed_messages: int = 0
        self.total_auto_bans: int = 0
        self.last_bot_reply_at: float = 0.0
        self.last_bot_text: str = ""
        self.last_bot_error: str = ""

        self._typing_task: asyncio.Task[None] | None = None
        self._bot_tasks: set[asyncio.Task[None]] = set()
        self._lock = asyncio.Lock()
        self._load_state()

    def _load_state(self) -> None:
        if not STATE_FILE.exists():
            return
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data.get("botEnabled"), bool):
                self.bot_enabled = data["botEnabled"]
            if isinstance(data.get("botName"), str) and data["botName"].strip():
                self.bot_name = sanitize_text(data["botName"], 32)
            if isinstance(data.get("botCooldownSeconds"), (int, float)):
                self.bot_cooldown_seconds = max(0.5, min(60.0, float(data["botCooldownSeconds"])))
            if isinstance(data.get("geminiApiKey"), str):
                self.gemini_api_key = data["geminiApiKey"].strip()
            if isinstance(data.get("bannedWords"), list):
                cleaned = [str(w).strip() for w in data["bannedWords"] if str(w).strip()]
                if cleaned:
                    self.banned_words = cleaned
            if isinstance(data.get("bannedIps"), dict):
                self.banned_ips = data["bannedIps"]
            if isinstance(data.get("adminPasswordHash"), str) and isinstance(data.get("adminPasswordSalt"), str):
                self.admin_password_hash = data["adminPasswordHash"]
                self.admin_password_salt = data["adminPasswordSalt"]
            self.total_auto_bans = int(data.get("totalAutoBans", 0))
        except Exception as exc:
            print(f"[state] failed to load {STATE_FILE.name}: {exc}")

    def _save_state(self) -> None:
        try:
            payload = {
                "botEnabled": self.bot_enabled,
                "botName": self.bot_name,
                "botCooldownSeconds": self.bot_cooldown_seconds,
                "geminiApiKey": self.gemini_api_key,
                "bannedWords": self.banned_words,
                "bannedIps": self.banned_ips,
                "adminPasswordHash": self.admin_password_hash,
                "adminPasswordSalt": self.admin_password_salt,
                "totalAutoBans": self.total_auto_bans,
            }
            STATE_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as exc:
            print(f"[state] failed to save {STATE_FILE.name}: {exc}")

    def set_admin_password(self, new_password: str) -> None:
        salt = secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", new_password.encode("utf-8"), salt.encode("utf-8"), 120_000
        ).hex()
        self.admin_password_salt = salt
        self.admin_password_hash = digest
        self._save_state()

    def verify_admin_password(self, candidate: str) -> bool:
        if self.admin_password_hash and self.admin_password_salt:
            digest = hashlib.pbkdf2_hmac(
                "sha256",
                candidate.encode("utf-8"),
                self.admin_password_salt.encode("utf-8"),
                120_000,
            ).hex()
            return hmac.compare_digest(digest, self.admin_password_hash)
        return hmac.compare_digest(candidate, ADMIN_PASSWORD)

    def _allocate_number(self) -> int:
        candidate = 1
        while candidate in self.used_numbers:
            candidate += 1
        self.used_numbers.add(candidate)
        return candidate

    def _release_number(self, number: int) -> None:
        self.used_numbers.discard(number)

    def start_background_tasks(self) -> None:
        if self._typing_task is None:
            self._typing_task = asyncio.create_task(self._typing_expiry_loop())

    async def stop_background_tasks(self) -> None:
        if self._typing_task:
            self._typing_task.cancel()
            try:
                await self._typing_task
            except asyncio.CancelledError:
                pass
            self._typing_task = None
        for task in list(self._bot_tasks):
            task.cancel()
        self._bot_tasks.clear()
        for p in list(self.participants.values()):
            await p.ws.close(message=b"Server shutting down")

    def is_ip_banned(self, ip: str) -> dict[str, Any] | None:
        return self.banned_ips.get(ip)

    async def ban_ip(
        self,
        ip: str,
        reason: str,
        matched_word: str = "",
        snippet: str = "",
        user_name: str = "",
        auto: bool = True,
    ) -> dict[str, Any]:
        record = {
            "ip": ip,
            "reason": sanitize_text(reason, 180),
            "word": matched_word,
            "snippet": sanitize_text(snippet, 120),
            "name": user_name,
            "auto": auto,
            "bannedAt": time.time(),
        }
        self.banned_ips[ip] = record
        if auto:
            self.total_auto_bans += 1
        self._save_state()

        # Immediately notify and disconnect every active session from this IP
        targets = [p for p in list(self.participants.values()) if p.ip == ip]
        for p in targets:
            try:
                await p.ws.send_json(
                    {
                        "type": "banned",
                        "reason": record["reason"],
                    }
                )
                await p.ws.close(code=4003, message=b"Banned")
            except Exception:
                pass
            await self.leave(p.client_id)
        return record

    def unban_ip(self, ip: str) -> bool:
        if ip in self.banned_ips:
            del self.banned_ips[ip]
            self._save_state()
            return True
        return False

    async def _append_message_and_trim(self, msg: ChatMessage) -> None:
        """Append message; when buffer hits MAX_MESSAGES (500), silently delete oldest 300."""
        self.messages.append(msg)
        if len(self.messages) >= MAX_MESSAGES:
            delete_n = min(TRIM_DELETE_COUNT, len(self.messages))
            removed = self.messages[:delete_n]
            self.messages = self.messages[delete_n:]
            self.trim_cycles += 1
            self.total_trimmed_messages += delete_n
            removed_ids = [m.msg_id for m in removed]
            # Silent internal DOM sync — NO system text, NO toast, NO notice shown to users
            await self.broadcast(
                {
                    "type": "trim",
                    "removedIds": removed_ids,
                }
            )

    async def broadcast(self, payload: dict[str, Any], exclude_id: str | None = None) -> None:
        stale_ids: list[str] = []
        for client_id, participant in list(self.participants.items()):
            if exclude_id and client_id == exclude_id:
                continue
            if participant.ws.closed:
                stale_ids.append(client_id)
                continue
            try:
                await participant.ws.send_json(payload)
            except (ConnectionResetError, RuntimeError):
                stale_ids.append(client_id)

        for stale_id in stale_ids:
            await self.leave(stale_id)

    def _online_list(self) -> list[dict[str, Any]]:
        return [
            p.public_info()
            for p in sorted(self.participants.values(), key=lambda x: x.number)
        ]

    async def join(self, ws: web.WebSocketResponse, ip: str) -> Participant:
        async with self._lock:
            num = self._allocate_number()
            client_id = uuid.uuid4().hex[:12]
            participant = Participant(
                client_id=client_id,
                number=num,
                name=f"Stranger {num}",
                color_index=(num - 1) % 12,
                ip=ip,
                ws=ws,
            )
            self.participants[client_id] = participant

        await ws.send_json(
            {
                "type": "welcome",
                "you": participant.public_info(),
                "onlineCount": len(self.participants),
                "users": self._online_list(),
                "messages": [m.to_dict() for m in self.messages],
                "botName": self.bot_name if self.bot_enabled else None,
            }
        )

        join_msg = ChatMessage(
            msg_id=uuid.uuid4().hex[:12],
            sender_id="system",
            sender_name="System",
            sender_number=0,
            color_index=-1,
            text=f"{participant.name} joined the room",
            timestamp=time.time(),
            kind="system",
        )
        await self._append_message_and_trim(join_msg)

        await self.broadcast(
            {
                "type": "presence",
                "action": "join",
                "user": participant.public_info(),
                "onlineCount": len(self.participants),
                "users": self._online_list(),
                "systemMessage": join_msg.to_dict(),
            },
            exclude_id=client_id,
        )
        return participant

    async def leave(self, client_id: str) -> None:
        async with self._lock:
            participant = self.participants.pop(client_id, None)
            if not participant:
                return
            self._release_number(participant.number)

        leave_msg = ChatMessage(
            msg_id=uuid.uuid4().hex[:12],
            sender_id="system",
            sender_name="System",
            sender_number=0,
            color_index=-1,
            text=f"{participant.name} left the room",
            timestamp=time.time(),
            kind="system",
        )
        await self._append_message_and_trim(leave_msg)

        await self.broadcast(
            {
                "type": "presence",
                "action": "leave",
                "user": participant.public_info(),
                "onlineCount": len(self.participants),
                "users": self._online_list(),
                "systemMessage": leave_msg.to_dict(),
            }
        )

    async def reassign_identity(self, client_id: str) -> None:
        async with self._lock:
            participant = self.participants.get(client_id)
            if not participant:
                return
            old_name = participant.name
            old_num = participant.number
            new_num = self._allocate_number()
            self._release_number(old_num)
            participant.number = new_num
            participant.name = f"Stranger {new_num}"
            participant.color_index = (new_num - 1) % 12
            participant.typing = False

        notice = ChatMessage(
            msg_id=uuid.uuid4().hex[:12],
            sender_id="system",
            sender_name="System",
            sender_number=0,
            color_index=-1,
            text=(
                f"{old_name} switched identity to {participant.name}"
                if old_name != participant.name
                else f"{participant.name} kept their identity"
            ),
            timestamp=time.time(),
            kind="system",
        )
        await self._append_message_and_trim(notice)

        await participant.ws.send_json(
            {
                "type": "identity_updated",
                "you": participant.public_info(),
            }
        )
        await self.broadcast(
            {
                "type": "presence",
                "action": "rename",
                "user": participant.public_info(),
                "onlineCount": len(self.participants),
                "users": self._online_list(),
                "systemMessage": notice.to_dict(),
            }
        )

    async def handle_chat_message(self, client_id: str, raw_text: Any) -> None:
        participant = self.participants.get(client_id)
        if not participant or not isinstance(raw_text, str):
            return

        now = time.time()
        if now - participant.last_message_at < RATE_LIMIT_SECONDS:
            await participant.ws.send_json(
                {
                    "type": "error",
                    "message": "Slow down a bit — you are sending messages too fast.",
                }
            )
            return

        text = sanitize_text(raw_text, MAX_MESSAGE_LENGTH)
        if not text:
            return

        # Auto moderation: slang / abusive language -> immediate IP ban
        matched = contains_banned_word(text, self.banned_words)
        if matched:
            await self.ban_ip(
                ip=participant.ip,
                reason="Banned automatically for using abusive or slang language.",
                matched_word=matched,
                snippet=text[:80],
                user_name=participant.name,
                auto=True,
            )
            return

        participant.last_message_at = now
        participant.typing = False

        msg = ChatMessage(
            msg_id=uuid.uuid4().hex[:12],
            sender_id=participant.client_id,
            sender_name=participant.name,
            sender_number=participant.number,
            color_index=participant.color_index,
            text=text,
            timestamp=now,
            kind="chat",
            is_bot=False,
        )
        await self._append_message_and_trim(msg)

        await self.broadcast(
            {
                "type": "message",
                "message": msg.to_dict(),
            }
        )
        await self.broadcast(
            {
                "type": "typing",
                "userId": participant.client_id,
                "name": participant.name,
                "typing": False,
            },
            exclude_id=client_id,
        )

        # Trigger transparent, admin-toggleable assistant bot when appropriate
        if self._should_bot_reply(text, now):
            task = asyncio.create_task(self._send_bot_reply(text, participant.name))
            self._bot_tasks.add(task)
            task.add_done_callback(self._bot_tasks.discard)

    def _should_bot_reply(self, text: str, now: float) -> bool:
        if not self.bot_enabled:
            return False
        if (now - self.last_bot_reply_at) < self.bot_cooldown_seconds:
            return False
        low = text.lower()
        bot_mention = (
            self.bot_name.lower() in low
            or "@bot" in low
            or "@assistant" in low
            or re.search(r"\b(bot|assistant|ai)\b", low) is not None
        )
        looks_like_question_or_greeting = "?" in text or any(
            kw in low
            for kw in (
                "ki ",
                " ki",
                "keno",
                "kivabe",
                "kothay",
                "kemon",
                "koto",
                "kokhon",
                "what",
                "why",
                "how",
                "who",
                "when",
                "where",
                "joke",
                "help",
                "assalamu",
                "salam",
                "rangpur",
                "hello",
                "hey",
                "hi",
                "bye",
                "good night",
                "koro",
                "bolo",
                "bhai",
                "vai",
                "apu",
                "tumi",
            )
        )
        # Always respond to mentions, questions, greetings, or active small rooms (1-2 humans)
        if bot_mention or looks_like_question_or_greeting:
            return True
        if len(self.participants) <= 2 and len(text) >= 1:
            return True
        return False

    async def _send_bot_reply(self, user_text: str, sender_name: str) -> None:
        self.last_bot_reply_at = time.time()
        bot_id = "bot-assistant"
        await self.broadcast(
            {
                "type": "typing",
                "userId": bot_id,
                "name": f"{self.bot_name} (BOT)",
                "typing": True,
            }
        )
        try:
            await asyncio.sleep(random.uniform(0.5, 1.0))
            reply_text: str | None = None
            recent_ctx = [
                f"{m.sender_name}: {m.text}"
                for m in self.messages[-7:-1]
                if m.kind == "chat"
            ]
            if self.gemini_api_key:
                reply_text, err = await call_gemini_api(
                    self.gemini_api_key,
                    user_text,
                    sender_name,
                    self.bot_name,
                    recent_context=recent_ctx,
                )
                self.last_bot_error = err or ""
            if not reply_text:
                # Pick a fresh built-in reply avoiding immediate repetition
                for _ in range(4):
                    candidate = generate_builtin_reply(user_text, sender_name, self.bot_name)
                    if candidate != self.last_bot_text:
                        reply_text = candidate
                        break
                if not reply_text:
                    reply_text = generate_builtin_reply(user_text, sender_name, self.bot_name)

            if not self.bot_enabled:
                return

            self.last_bot_text = reply_text
            bot_msg = ChatMessage(
                msg_id=uuid.uuid4().hex[:12],
                sender_id=bot_id,
                sender_name=self.bot_name,
                sender_number=0,
                color_index=0,
                text=reply_text,
                timestamp=time.time(),
                kind="chat",
                is_bot=True,
            )
            await self._append_message_and_trim(bot_msg)
            await self.broadcast({"type": "message", "message": bot_msg.to_dict()})
        except Exception as exc:
            self.last_bot_error = str(exc)
            print(f"[bot] unexpected reply error: {exc}")
        finally:
            self.last_bot_reply_at = time.time()
            await self.broadcast(
                {
                    "type": "typing",
                    "userId": bot_id,
                    "name": f"{self.bot_name} (BOT)",
                    "typing": False,
                }
            )

    async def handle_typing(self, client_id: str, is_typing: bool) -> None:
        participant = self.participants.get(client_id)
        if not participant:
            return
        now = time.time()
        is_typing = bool(is_typing)
        if is_typing and participant.typing and (now - participant.last_typing_at) < 1.5:
            return
        if not is_typing and not participant.typing:
            return

        participant.typing = is_typing
        participant.last_typing_at = now
        await self.broadcast(
            {
                "type": "typing",
                "userId": participant.client_id,
                "name": participant.name,
                "typing": is_typing,
            },
            exclude_id=client_id,
        )

    async def handle_report(self, client_id: str, payload: dict[str, Any]) -> None:
        participant = self.participants.get(client_id)
        if not participant:
            return
        target_name = sanitize_text(str(payload.get("target", "")), 40)
        reason = sanitize_text(str(payload.get("reason", "")), 200)
        if not target_name or not reason:
            return
        self.reports.append(
            {
                "at": time.time(),
                "reporter": participant.name,
                "reporterIp": participant.ip,
                "target": target_name,
                "reason": reason,
            }
        )
        if len(self.reports) > 100:
            self.reports = self.reports[-100:]
        await participant.ws.send_json(
            {
                "type": "report_ack",
                "message": f"Report for {target_name} received. Thank you for keeping the room safe.",
            }
        )

    async def clear_all_messages_silently(self) -> int:
        removed_ids = [m.msg_id for m in self.messages]
        self.messages = []
        if removed_ids:
            await self.broadcast({"type": "trim", "removedIds": removed_ids})
        return len(removed_ids)

    async def _typing_expiry_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(1.5)
                now = time.time()
                expired: list[Participant] = []
                for p in list(self.participants.values()):
                    if p.typing and (now - p.last_typing_at) > TYPING_TIMEOUT_SECONDS:
                        p.typing = False
                        expired.append(p)
                for p in expired:
                    await self.broadcast(
                        {
                            "type": "typing",
                            "userId": p.client_id,
                            "name": p.name,
                            "typing": False,
                        },
                        exclude_id=p.client_id,
                    )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                print(f"[typing] error: {exc}")

    def public_stats(self) -> dict[str, Any]:
        return {
            "online": len(self.participants),
            "botEnabled": self.bot_enabled,
            "botName": self.bot_name if self.bot_enabled else None,
        }

    def admin_state(self) -> dict[str, Any]:
        return {
            "onlineCount": len(self.participants),
            "users": [
                p.admin_info()
                for p in sorted(self.participants.values(), key=lambda x: x.number)
            ],
            "messagesCount": len(self.messages),
            "chatMessagesCount": sum(1 for m in self.messages if m.kind == "chat"),
            "maxMessages": MAX_MESSAGES,
            "trimDeleteCount": TRIM_DELETE_COUNT,
            "trimCycles": self.trim_cycles,
            "totalTrimmedMessages": self.total_trimmed_messages,
            "totalAutoBans": self.total_auto_bans,
            "botEnabled": self.bot_enabled,
            "botName": self.bot_name,
            "botCooldownSeconds": self.bot_cooldown_seconds,
            "hasGeminiKey": bool(self.gemini_api_key),
            "bannedIps": sorted(
                self.banned_ips.values(),
                key=lambda x: x.get("bannedAt", 0),
                reverse=True,
            ),
            "bannedWords": list(self.banned_words),
            "reports": list(reversed(self.reports[-30:])),
        }


hub = GroupChatHub()


def is_admin_authenticated(request: web.Request) -> bool:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        bearer = auth_header[7:].strip()
        if bearer and bearer in hub.admin_sessions:
            return True
    token = request.cookies.get(ADMIN_COOKIE_NAME, "")
    return bool(token) and token in hub.admin_sessions


def _current_admin_token(request: web.Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        bearer = auth_header[7:].strip()
        if bearer:
            return bearer
    return request.cookies.get(ADMIN_COOKIE_NAME, "")


def require_admin(request: web.Request) -> web.Response | None:
    if not is_admin_authenticated(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    return None


# ==================== PUBLIC ROUTES ====================
async def handle_index(request: web.Request) -> web.StreamResponse:
    ip = get_client_ip(request)
    ban = hub.is_ip_banned(ip)
    if ban:
        return web.Response(
            text=banned_html_page(ban.get("reason", "Banned from chat."), ip),
            content_type="text/html",
            status=403,
        )
    if not (STATIC_DIR / "index.html").exists():
        return web.json_response({"status": "ok", "service": "Rangpurs Strangers API", "ws": "/ws"})
    return web.FileResponse(STATIC_DIR / "index.html")


async def handle_stats(request: web.Request) -> web.Response:
    ip = get_client_ip(request)
    ban = hub.is_ip_banned(ip)
    if ban:
        return web.json_response(
            {"error": "banned", "reason": ban.get("reason", "You are banned.")},
            status=403,
        )
    return web.json_response(hub.public_stats())


async def handle_ws(request: web.Request) -> web.StreamResponse:
    ip = get_client_ip(request)
    ban = hub.is_ip_banned(ip)
    if ban:
        return web.json_response(
            {"error": "banned", "reason": ban.get("reason", "You are banned.")},
            status=403,
        )

    ws = web.WebSocketResponse(heartbeat=25.0, max_msg_size=16 * 1024)
    await ws.prepare(request)

    participant = await hub.join(ws, ip)
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    data = msg.json()
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                msg_type = data.get("type")
                if msg_type == "message":
                    await hub.handle_chat_message(participant.client_id, data.get("text"))
                elif msg_type == "typing":
                    await hub.handle_typing(participant.client_id, bool(data.get("typing")))
                elif msg_type == "new_identity":
                    await hub.reassign_identity(participant.client_id)
                elif msg_type == "report":
                    await hub.handle_report(participant.client_id, data)
                elif msg_type == "ping":
                    await ws.send_json({"type": "pong", "ts": time.time()})
            elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                break
    finally:
        await hub.leave(participant.client_id)

    return ws


# ==================== ADMIN ROUTES ====================
async def handle_admin_page(_request: web.Request) -> web.StreamResponse:
    if not (STATIC_DIR / "admin.html").exists():
        return web.json_response({"status": "ok", "service": "Rangpurs Strangers Admin API"})
    return web.FileResponse(STATIC_DIR / "admin.html")


async def handle_admin_login(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"error": "Invalid JSON"}, status=400)
    pw = str(body.get("password", ""))
    if not hub.verify_admin_password(pw):
        return web.json_response({"error": "Invalid password"}, status=401)
    token = secrets.token_urlsafe(32)
    hub.admin_sessions.add(token)
    resp = web.json_response({"ok": True, "token": token, "state": hub.admin_state()})
    resp.set_cookie(ADMIN_COOKIE_NAME, token, httponly=True, samesite="Lax", path="/")
    return resp


async def handle_admin_logout(request: web.Request) -> web.Response:
    token = _current_admin_token(request)
    hub.admin_sessions.discard(token)
    resp = web.json_response({"ok": True})
    resp.del_cookie(ADMIN_COOKIE_NAME, path="/")
    return resp


async def handle_admin_password(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    current_pw = str(body.get("currentPassword", ""))
    new_pw = str(body.get("newPassword", ""))

    if not hub.verify_admin_password(current_pw):
        return web.json_response({"error": "Current password is incorrect."}, status=403)
    if len(new_pw) < 6:
        return web.json_response({"error": "New password must be at least 6 characters."}, status=400)
    if len(new_pw) > 128:
        return web.json_response({"error": "New password is too long."}, status=400)

    hub.set_admin_password(new_pw)
    # Keep only the current session active; invalidate any other old admin sessions
    current_token = _current_admin_token(request)
    hub.admin_sessions = {current_token} if current_token else set()
    return web.json_response({"ok": True})


async def handle_admin_state(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    return web.json_response(hub.admin_state())


async def handle_admin_settings(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    if "botEnabled" in body:
        hub.bot_enabled = bool(body["botEnabled"])
    if "botName" in body:
        cleaned_name = sanitize_text(str(body["botName"]), 32)
        if cleaned_name:
            hub.bot_name = cleaned_name
    if "botCooldownSeconds" in body:
        try:
            hub.bot_cooldown_seconds = max(0.5, min(60.0, float(body["botCooldownSeconds"])))
        except (TypeError, ValueError):
            pass
    if body.get("clearGeminiKey"):
        hub.gemini_api_key = ""
    elif isinstance(body.get("geminiApiKey"), str) and body["geminiApiKey"].strip():
        hub.gemini_api_key = body["geminiApiKey"].strip()

    hub._save_state()
    return web.json_response({"ok": True, "state": hub.admin_state()})


async def handle_admin_words(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    action = body.get("action")
    if action == "add":
        word = sanitize_text(str(body.get("word", "")), 40).lower()
        if word and word not in [w.lower() for w in hub.banned_words]:
            hub.banned_words.append(word)
    elif action == "remove":
        word = str(body.get("word", "")).strip().lower()
        hub.banned_words = [w for w in hub.banned_words if w.lower() != word]
    elif action == "reset":
        hub.banned_words = list(DEFAULT_BANNED_WORDS)
    else:
        return web.json_response({"error": "Invalid action"}, status=400)

    hub._save_state()
    return web.json_response({"ok": True, "state": hub.admin_state()})


async def handle_admin_ban_add(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    try:
        body = await request.json()
    except ValueError:
        return web.json_response({"error": "Invalid JSON"}, status=400)
    ip = sanitize_text(str(body.get("ip", "")), 64)
    reason = sanitize_text(str(body.get("reason", "Banned by admin.")), 180)
    if not ip:
        return web.json_response({"error": "IP address required"}, status=400)
    await hub.ban_ip(ip=ip, reason=reason, auto=False)
    return web.json_response({"ok": True, "state": hub.admin_state()})


async def handle_admin_ban_delete(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    ip = urllib.parse.unquote(request.match_info["ip"])
    hub.unban_ip(ip)
    return web.json_response({"ok": True, "state": hub.admin_state()})


async def handle_admin_kick(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    client_id = request.match_info["client_id"]
    target = hub.participants.get(client_id)
    if target:
        try:
            await target.ws.send_json({"type": "error", "message": "You were disconnected by admin."})
            await target.ws.close(code=4001, message=b"Kicked by admin")
        except Exception:
            pass
        await hub.leave(client_id)
    return web.json_response({"ok": True, "state": hub.admin_state()})


async def handle_admin_clear_chat(request: web.Request) -> web.Response:
    err = require_admin(request)
    if err:
        return err
    removed = await hub.clear_all_messages_silently()
    return web.json_response({"ok": True, "removed": removed, "state": hub.admin_state()})


async def on_startup(_app: web.Application) -> None:
    hub.start_background_tasks()


async def on_cleanup(_app: web.Application) -> None:
    await hub.stop_background_tasks()


@web.middleware
async def cors_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    origin = request.headers.get("Origin", "")
    allow_all = "*" in ALLOWED_ORIGINS
    allowed_origin = ""
    if origin and (allow_all or origin in ALLOWED_ORIGINS):
        allowed_origin = origin if not allow_all else "*"

    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        resp = await handler(request)

    if allowed_origin:
        resp.headers["Access-Control-Allow-Origin"] = allowed_origin
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        if allowed_origin != "*":
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Vary"] = "Origin"
    return resp


def create_app() -> web.Application:
    app = web.Application(middlewares=[cors_middleware])
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    app.router.add_get("/", handle_index)
    app.router.add_get("/api/stats", handle_stats)
    app.router.add_get("/ws", handle_ws)

    app.router.add_get("/admin", handle_admin_page)
    app.router.add_post("/api/admin/login", handle_admin_login)
    app.router.add_post("/api/admin/logout", handle_admin_logout)
    app.router.add_post("/api/admin/password", handle_admin_password)
    app.router.add_get("/api/admin/state", handle_admin_state)
    app.router.add_post("/api/admin/settings", handle_admin_settings)
    app.router.add_post("/api/admin/words", handle_admin_words)
    app.router.add_post("/api/admin/bans", handle_admin_ban_add)
    app.router.add_delete("/api/admin/bans/{ip}", handle_admin_ban_delete)
    app.router.add_post("/api/admin/kick/{client_id}", handle_admin_kick)
    app.router.add_post("/api/admin/clear-chat", handle_admin_clear_chat)

    if STATIC_DIR.exists():
        app.router.add_static("/static/", path=STATIC_DIR, name="static")
    return app


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    host = os.getenv("HOST", "0.0.0.0")
    print(f"Rangpurs Strangers running at http://127.0.0.1:{port}")
    print(f"Admin panel: http://127.0.0.1:{port}/admin (password from ADMIN_PASSWORD env or default)")
    print(f"Silent rolling cleanup: at {MAX_MESSAGES} msgs -> delete oldest {TRIM_DELETE_COUNT}")
    web.run_app(create_app(), host=host, port=port, print=None)
