#!/usr/bin/env python3
"""
Rangpurs Strangers — Real-time anonymous group chat server.

Features:
- Single shared group room over WebSocket (aiohttp)
- Temporary Stranger # identities recycled immediately on leave
- Honest live online count (real WebSocket connections only)
- Silent rolling memory cleanup (500 messages -> silently trim oldest 300)
- Automatic slang/profanity detection with instant IP ban
- Admin-toggleable smart assistant bot (natural Banglish/Bangla/English + optional Gemini API)
- Password-protected Admin Panel API (PBKDF2-HMAC-SHA256 + Bearer token auth)
- Full CORS support for cross-origin frontends (e.g. InfinityFree + Render)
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
from collections import deque
from pathlib import Path
from typing import Any

from aiohttp import ClientSession, ClientTimeout, WSMsgType, web

# ==================== PATHS & CONFIG ====================
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
STATE_FILE = BASE_DIR / "admin_state.json"

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8080"))
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
ENV_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
ENV_GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "*").strip()

MAX_MESSAGES = 500
TRIM_COUNT = 300
MAX_MSG_LENGTH = 500
MAX_REPORTS = 100
COLOR_COUNT = 8
RATE_LIMIT_WINDOW = 5.0
RATE_LIMIT_MAX = 8
PBKDF2_ITERATIONS = 100_000

DEFAULT_BANNED_WORDS = [
    "fuck", "fucker", "fucking", "motherfucker", "mf", "bitch", "asshole",
    "bastard", "dickhead", "pussy", "slut", "whore", "cunt", "nigger", "retard",
    "madarchod", "madar chod", "bhenchod", "bhen chod", "behenchod",
    "bokachoda", "boka choda", "boka coda", "choda", "chuda", "chudi", "chudai",
    "khanki", "magi", "harami", "haramjada", "kuttar baccha", "kutta",
    "shuorer baccha", "suorer baccha", "gandu", "randi", "baler", "baaler",
    "banchod", "bc", "mc", "shala", "sala", "kamin", "kamina", "loda", "laura",
    "gud", "dhon", "dhoon",
    "মাগি", "খানকি", "মাদারচোদ", "বোকাচোদা", "হারামি", "হারামজাদা",
    "চোদা", "চুদা", "চুদি", "কুত্তার বাচ্চা", "শুয়োরের বাচ্চা",
    "রান্ডি", "গান্ডু", "বালের", "শালা", "বাল", "ধোন", "ভোদাই",
]

# ==================== PASSWORD HELPERS ====================
def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    ).hex()
    return digest, salt_hex


def verify_password(password: str, expected_hash: str, salt_hex: str) -> bool:
    if not password or not expected_hash or not salt_hex:
        return False
    try:
        actual, _ = hash_password(password, salt_hex)
        return hmac.compare_digest(actual, expected_hash)
    except Exception:
        return False


# ==================== PERSISTENT ADMIN STATE ====================
def default_admin_state() -> dict[str, Any]:
    initial_pw = ENV_ADMIN_PASSWORD or "rangpur123"
    pw_hash, pw_salt = hash_password(initial_pw)
    return {
        "botEnabled": True,
        "botName": "Rangpur Assistant",
        "botCooldownSeconds": 2.0,
        "geminiApiKey": ENV_GEMINI_KEY,
        "bannedWords": list(DEFAULT_BANNED_WORDS),
        "bannedIps": {},
        "adminPasswordHash": pw_hash,
        "adminPasswordSalt": pw_salt,
        "totalAutoBans": 0,
    }


def load_admin_state() -> dict[str, Any]:
    state = default_admin_state()
    if STATE_FILE.exists():
        try:
            raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                state.update(raw)
        except Exception as exc:
            print(f"[WARN] Could not load {STATE_FILE}: {exc}")

    # Environment variable overrides if explicitly provided on Render
    if ENV_GEMINI_KEY and not state.get("geminiApiKey"):
        state["geminiApiKey"] = ENV_GEMINI_KEY
    if ENV_ADMIN_PASSWORD and not STATE_FILE.exists():
        pw_hash, pw_salt = hash_password(ENV_ADMIN_PASSWORD)
        state["adminPasswordHash"] = pw_hash
        state["adminPasswordSalt"] = pw_salt

    if not isinstance(state.get("bannedWords"), list):
        state["bannedWords"] = list(DEFAULT_BANNED_WORDS)
    if not isinstance(state.get("bannedIps"), dict):
        state["bannedIps"] = {}
    return state


def save_admin_state() -> None:
    try:
        STATE_FILE.write_text(
            json.dumps(admin_state, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception as exc:
        print(f"[WARN] Could not save {STATE_FILE}: {exc}")


admin_state: dict[str, Any] = load_admin_state()

# ==================== IN-MEMORY CHAT STATE ====================
clients: dict[str, dict[str, Any]] = {}  # user_id -> {id, name, number, colorIndex, ip, joinedAt, ws, msgTimes}
used_numbers: set[int] = set()
messages: deque[dict[str, Any]] = deque()
reports: deque[dict[str, Any]] = deque(maxlen=MAX_REPORTS)
admin_tokens: dict[str, float] = {}  # token -> created_at
trim_cycles = 0
total_trimmed_messages = 0
last_bot_reply_at = 0.0
last_bot_replies: deque[str] = deque(maxlen=24)
bot_memory: dict[str, dict[str, Any]] = {}  # user_id -> temporary conversation state
_invalid_gemini_keys: set[str] = set()
bot_reply_lock = asyncio.Lock()


# ==================== HELPERS ====================
def get_client_ip(request: web.Request) -> str:
    if TRUST_PROXY:
        fwd = request.headers.get("X-Forwarded-For", "").strip()
        if fwd:
            return fwd.split(",")[0].strip()
        real_ip = request.headers.get("X-Real-IP", "").strip()
        if real_ip:
            return real_ip
    peer = request.remote or "127.0.0.1"
    return peer


def is_ip_banned(ip: str) -> dict[str, Any] | None:
    return admin_state.get("bannedIps", {}).get(ip)


def allocate_stranger_number() -> int:
    n = 1
    while n in used_numbers:
        n += 1
    used_numbers.add(n)
    return n


def public_user(u: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": u["id"],
        "name": u["name"],
        "number": u["number"],
        "colorIndex": u["colorIndex"],
    }


def online_users_public() -> list[dict[str, Any]]:
    return [public_user(u) for u in clients.values()]


def build_banned_pattern() -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for raw_word in admin_state.get("bannedWords", []):
        word = str(raw_word).strip().lower()
        if not word:
            continue
        # Use word boundaries for ASCII words so innocent substrings don't falsely trigger
        if re.fullmatch(r"[a-z0-9 ]+", word):
            pat = re.compile(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", re.IGNORECASE)
        else:
            pat = re.compile(re.escape(word), re.IGNORECASE)
        patterns.append((word, pat))
    return patterns


def find_banned_word(text: str) -> str | None:
    if not text:
        return None
    low = text.lower()
    for word, pat in build_banned_pattern():
        if pat.search(low):
            return word
    return None


def make_system_message(text: str) -> dict[str, Any]:
    return {
        "id": f"sys-{uuid.uuid4().hex[:10]}",
        "kind": "system",
        "text": text,
        "timestamp": time.time(),
    }


async def send_json(ws: web.WebSocketResponse, payload: dict[str, Any]) -> bool:
    if ws.closed:
        return False
    try:
        await ws.send_str(json.dumps(payload, ensure_ascii=False))
        return True
    except Exception:
        return False


async def broadcast(payload: dict[str, Any], exclude_id: str | None = None) -> None:
    if not clients:
        return
    raw = json.dumps(payload, ensure_ascii=False)
    tasks = []
    for uid, u in list(clients.items()):
        if exclude_id and uid == exclude_id:
            continue
        ws: web.WebSocketResponse = u["ws"]
        if not ws.closed:
            tasks.append(ws.send_str(raw))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def add_and_broadcast_message(msg: dict[str, Any]) -> None:
    global trim_cycles, total_trimmed_messages
    messages.append(msg)
    await broadcast({"type": "message", "message": msg})

    # Silent rolling cleanup: when buffer hits 500, silently delete oldest 300
    if len(messages) > MAX_MESSAGES:
        removed_ids: list[str] = []
        for _ in range(min(TRIM_COUNT, len(messages))):
            old = messages.popleft()
            if old.get("id"):
                removed_ids.append(old["id"])
        trim_cycles += 1
        total_trimmed_messages += len(removed_ids)
        if removed_ids:
            await broadcast({"type": "trim", "removedIds": removed_ids})


async def kick_ip(ip: str, reason: str, send_banned_event: bool = True) -> None:
    for uid, u in list(clients.items()):
        if u["ip"] != ip:
            continue
        ws: web.WebSocketResponse = u["ws"]
        if send_banned_event:
            await send_json(ws, {"type": "banned", "reason": reason})
        try:
            await ws.close()
        except Exception:
            pass


def build_admin_state_payload() -> dict[str, Any]:
    bans_list = sorted(
        (
            {
                "ip": ip,
                "reason": info.get("reason", "Banned"),
                "word": info.get("word", ""),
                "name": info.get("name", ""),
                "auto": bool(info.get("auto", False)),
                "bannedAt": info.get("bannedAt", 0),
            }
            for ip, info in admin_state.get("bannedIps", {}).items()
        ),
        key=lambda x: x["bannedAt"],
        reverse=True,
    )
    users_list = sorted(
        (
            {
                "id": u["id"],
                "name": u["name"],
                "ip": u["ip"],
                "joinedAt": u["joinedAt"],
            }
            for u in clients.values()
        ),
        key=lambda x: x["joinedAt"],
    )
    return {
        "onlineCount": len(clients),
        "messagesCount": len(messages),
        "maxMessages": MAX_MESSAGES,
        "trimCycles": trim_cycles,
        "totalTrimmedMessages": total_trimmed_messages,
        "botEnabled": bool(admin_state.get("botEnabled", False)),
        "botName": admin_state.get("botName", "Rangpur Assistant"),
        "botCooldownSeconds": float(admin_state.get("botCooldownSeconds", 2.0)),
        "hasGeminiKey": bool((admin_state.get("geminiApiKey") or "").strip()),
        "bannedWords": list(admin_state.get("bannedWords", [])),
        "users": users_list,
        "bannedIps": bans_list,
        "reports": list(reversed(reports)),
        "totalAutoBans": int(admin_state.get("totalAutoBans", 0)),
    }


def extract_bearer_token(request: web.Request) -> str:
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def require_admin(request: web.Request) -> bool:
    token = extract_bearer_token(request)
    if not token:
        return False
    return token in admin_tokens


# ==================== SMART HUMAN-LIKE FRIENDLY BOT ====================
def _pick_fresh(options: list[str]) -> str:
    fresh = [o for o in options if o not in last_bot_replies]
    chosen = random.choice(fresh if fresh else options)
    last_bot_replies.append(chosen)
    return chosen


def _detect_lang(text: str) -> str:
    """Detect roughly whether user wrote in Bangla script, English, or Banglish."""
    if re.search(r"[\u0980-\u09FF]", text):
        return "bn"
    low = text.lower()
    banglish_hints = (
        "kemon", "kemne", "aco", "acho", "achen", "bhalo", "valo", "kharap", "korco",
        "korcho", "korchen", "korchi", "korsi", "khaiso", "khaisos", "kheyecho", "khabo",
        "ki", "kono", "keno", "kivabe", "kothay", "kokhon", "tumi", "tui", "apni", "ami",
        "amar", "tomar", "tor", "apnar", "bhai", "vai", "dost", "mama", "apu", "bondhu",
        "adda", "golpo", "khobor", "obostha", "thik", "na ", "naki", "ache", "ase", "nai",
        "hobe", "holo", "jabo", "asho", "bose", "shuye", "ghum", "raat", "sokal", "dupur",
        "bikal", "ajke", "kalke", "ekhon", "tokhon", "khub", "onek", "ektu", "accha", "acha",
        "sotti", "bujh", "bol", "bolo", "bolen", "shono", "dara", "cholo", "lagche", "lagse",
        "mone", "kotha", "mon", "prem", "porashona", "porchi", "bari", "basha", "rangpur",
        "cha ", "brishti", "gorom", "sheet", "khuda", "taka", "faka", "birokto", "klanto",
        "khushi", "dhonnobad", "salam", "assalamu", "allah", "alhamdulillah", "inshallah",
        "mashallah", "khela", "gaan", "gan ", "natok", "koyta", "boyosh", "chele", "meye",
        "nam ", "naam", "kore", "korle", "jodi", "tahole", "kintu", "abar", "ekhane",
    )
    if any(h in f" {low} " for h in banglish_hints):
        return "banglish"
    english_hints = (
        "how", "are", "you", "what", "why", "where", "when", "who", "doing", "good",
        "bad", "fine", "great", "bored", "tired", "sleep", "sleepy", "hungry", "love",
        "miss", "feel", "sad", "happy", "lonely", "friend", "hello", "hey", "nice",
        "cool", "thanks", "thank", "sorry", "please", "tell", "joke", "name", "from",
        "age", "study", "work", "movie", "music", "song", "game", "play", "weather",
        "night", "morning", "today", "really", "same", "nothing", "just", "chilling",
        "bot", "human", "real", "talk", "chat", "bro", "dude", "dear", "yes", "nope",
        "okay", "yeah", "sure", "maybe", "don't", "can't", "i'm", "im ",
    )
    if any(re.search(rf"\b{re.escape(w.strip())}\b", low) for w in english_hints):
        return "en"
    return "banglish"


def _has_word(t: str, words: tuple[str, ...]) -> bool:
    for w in words:
        w = w.strip()
        if not w:
            continue
        if re.fullmatch(r"[a-z0-9' ]+", w):
            if re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", t):
                return True
        else:
            if w in t:
                return True
    return False


def _pick_by_lang(lang: str, bn: list[str], en: list[str], bl: list[str]) -> str:
    if lang == "bn" and bn:
        return _pick_fresh(bn)
    if lang == "en" and en:
        return _pick_fresh(en)
    return _pick_fresh(bl)


def _extract_topic_word(text: str) -> str | None:
    """Grab one meaningful keyword to echo naturally in conversational fallback."""
    stop = {
        "ami", "tumi", "tui", "apni", "amar", "tomar", "tor", "apnar", "er", "ar",
        "to", "ta", "ti", "na", "ni", "no", "yes", "ha", "ji", "ki", "ke", "kono",
        "ekta", "akta", "ei", "oi", "khub", "onek", "ektu", "boro", "choto", "bhalo",
        "valo", "kharap", "ache", "ase", "aco", "acho", "achen", "achi", "asi", "nai",
        "the", "and", "but", "for", "with", "that", "this", "from", "have", "just",
        "like", "very", "really", "about", "what", "when", "where", "your", "you",
        "are", "was", "not", "can", "will", "would", "could", "should", "here", "there",
        "kore", "korsi", "korchi", "korco", "korcho", "hobe", "holo", "hoy", "hoye",
        "ekhon", "ajke", "kalke", "kotha", "bol", "bolo", "bolen", "bhai", "vai", "bro",
    }
    words = re.findall(r"[A-Za-z\u0980-\u09FF]{4,}", text)
    for w in words:
        if w.lower() not in stop:
            return w
    return None


def _get_user_memory(user_id: str) -> dict[str, Any]:
    mem = bot_memory.get(user_id)
    if mem is None:
        mem = {
            "last_topic": None,
            "last_bot_text": "",
            "last_user_text": "",
            "turn_count": 0,
            "history": deque(maxlen=8),  # [{"role": "user"|"model", "text": str}]
            "last_seen": time.time(),
        }
        bot_memory[user_id] = mem
    mem["last_seen"] = time.time()
    return mem


def generate_builtin_reply(
    text: str,
    sender_name: str,
    bot_name: str,
    user_id: str = "anon",
) -> str:
    """Warm, friendly, casual, context-aware human-like replies in Banglish/Bangla/English."""
    mem = _get_user_memory(user_id)
    raw = text.strip()
    t = raw.lower()
    lang = _detect_lang(raw)
    last_topic = mem.get("last_topic")
    mem["turn_count"] += 1
    mem["last_user_text"] = raw

    def done(reply: str, topic: str | None = None) -> str:
        mem["last_topic"] = topic
        mem["last_bot_text"] = reply
        return reply

    # 1. Salam
    if _has_word(t, ("assalamu", "assalamualaikum", "asalam", "salam", "সালাম", "আসসালামু")):
        return done(_pick_by_lang(
            lang,
            [
                "ওয়ালাইকুম আসসালাম ভাই! কেমন আছো? 😊",
                "ওয়ালাইকুম আসসালাম! সব ঠিকঠাক তো?",
                "ওয়ালাইকুম আসসালাম! কী অবস্থা তোমার, আজকে দিনটা কেমন যাচ্ছে?",
            ],
            [
                "Walaikum Assalam! How are you doing? 😊",
                "Walaikum Assalam! Everything good on your side?",
            ],
            [
                "walaikum assalam bhai! kemon aco? 😊",
                "walaikum assalam dost! shob thikthak to?",
                "wa alaikum assalam! ki khobor, ajke din ta kemon jacche?",
            ],
        ), "how_are_you")

    # 2. Casual greetings
    if _has_word(t, ("hi", "hii", "hiii", "hey", "heyy", "hello", "hlw", "hy", "yo", "sup", "হ্যালো", "হাই", "হেই")):
        return done(_pick_by_lang(
            lang,
            [
                "হেই! কেমন আছো? 😊",
                "হ্যালো ভাই, কী অবস্থা?",
                "আরে হ্যালো! কী করো এখন?",
                "হাই! আড্ডা জমে উঠছে নাকি?",
            ],
            [
                "hey! how's it going? 😊",
                "heyy, what's up?",
                "hi there! how's your day going?",
                "yo! what are you up to right now?",
            ],
            [
                "hey! kemon aco? 😊",
                "arek bhai, ki obostha?",
                "hlw! ki korco ekhon?",
                "hi dost! bolo ki khobor ajke?",
            ],
        ), "how_are_you")

    # 3. Time-of-day greetings
    if _has_word(t, ("good morning", "gm", "shuprovat", "শুভ সকাল")):
        return done(_pick_by_lang(
            lang,
            ["শুভ সকাল! গরম গরম চা খাওয়া হলো? ☕", "গুড মর্নিং! কেমন ঘুম হলো রাতে?"],
            ["good morning! sleep well last night? ☕", "morning! hope you have an awesome day ahead"],
            ["good morning bhai! ghum bhalo hoise raate? ☕", "morning dost! cha khaiso?"],
        ), "food_cha")

    if _has_word(t, ("good night", "gn", "shubhoratri", "শুভ রাত্রি", "ghumai", "ghumabo", "ঘুমাই", "ঘুমাবো")):
        return done(_pick_by_lang(
            lang,
            ["শুভ রাত্রি! ভালো ঘুম হোক, কাল আবার কথা হবে 🌙", "আচ্ছা ঘুমাও, রেস্ট নাও! ভালো থেকো 🙂"],
            ["good night! sleep tight and take care 🌙", "alright get some good rest! catch you later"],
            ["good night bhai! bhalo ghum hok, abar kotha hobe 🌙", "thik ache ghumao, rest nao dost!"],
        ), "bye")

    # 4. Farewells
    if _has_word(t, ("bye", "byee", "allah hafez", "tata", "khoda hafez", "chollam", "gelam", "আল্লাহ হাফেজ", "বিদায়", "বিদায়", "গেলাম", "টাটা")):
        return done(_pick_by_lang(
            lang,
            [
                "আল্লাহ হাফেজ! ভালো থেকো, আবার আড্ডায় এসো 👋",
                "টাটা ভাই! সাবধানে থেকো 🙂",
            ],
            [
                "bye! it was really fun chatting with you, take care 👋",
                "see ya! come back soon",
            ],
            [
                "allah hafez bhai! bhalo theko, abar kotha hobe 👋",
                "bye dost! free hole abar esho adda dite 🙂",
                "okay take care yaar! see you around",
            ],
        ), "bye")

    # 5. Are you a bot / AI / human / real?
    if _has_word(t, ("bot", "robot", "ai", "real", "human", "manush", "asole", "fake", "বট", "রোবট", "মানুষ", "আসল", "রিয়েল")):
        return done(_pick_by_lang(
            lang,
            [
                "হাহা ধরা পড়ে গেলাম! হ্যাঁ আমি এই রুমের বট, তবে বন্ধুর মতো গল্প করতে আমার ভালোই লাগে 😄",
                "সত্যি বলতে আমি বটই, কিন্তু একদম রোবটিক না হয়ে মানুষের মতো আড্ডা দেওয়ার চেষ্টা করি!",
            ],
            [
                "haha caught me! yeah i'm a bot here, just trying to be a chill friend to talk to 😄",
                "honestly yeah i'm a bot, not pretending otherwise — just here for good vibes and friendly chat!",
            ],
            [
                "haha dhora pore gelam! ha bhai ami ei room er bot, tobe friend er moto adda dite valoi lage 😄",
                "sotti bolte bot e ami, kintu try kori jeno ekdom boring robotic na lage. ki bolo, kemon lagche kotha bole?",
                "hehe ha bot, kintu dil ta ekdom human er moto friendly 😉",
            ],
        ), "bot_talk")

    # 6. Bot identity / name / age / gender / location
    if _has_word(t, ("tomar nam", "your name", "nam ki", "name?", "tumi ke", "who are you", "তুমি কে", "তোমার নাম", "নাম কি")):
        return done(_pick_by_lang(
            lang,
            [f"আমি {bot_name}! তোমার সাথে একটু আড্ডা দিতে আছি এখানে 😊 তুমি কী পছন্দ করো?"],
            [f"i'm {bot_name}! just hanging out here to chat with cool people. what about you?"],
            [
                f"ami {bot_name}! just ekhane sobar sathe chill adda dei 😊 tomar ki obostha?",
                f"amar nam {bot_name} bhai! tumi emni kotha bolte paro bondhur moto.",
            ],
        ), "intro")

    if _has_word(t, ("boyosh", "age", "chele na meye", "chele naki meye", "boy or girl", "male or female", "বয়স", "ছেলে না মেয়ে")):
        return done(_pick_by_lang(
            lang,
            ["হাহা আমি তো ডিজিটাল বন্ধু, আমার বয়স বা জেন্ডার নেই — যেকোনো সময় আড্ডার জন্য আছি! 😄 তোমার বয়স কত?"],
            ["haha i'm just a friendly chat bot, no age or gender — just good company! how old are you?"],
            [
                "haha ami to virtual buddy bhai, boyosh-gender kichu nai — just chill friend 😄 tumi ki porashona koro naki job?",
            ],
        ), "intro")

    if _has_word(t, ("kothay thako", "bari kothay", "basha kothay", "where are you from", "which city", "কোথায় থাকো", "বাড়ি কোথায়", "বাসা কোথায়")):
        return done(_pick_by_lang(
            lang,
            ["আমার ঠিকানা তো এই চ্যাট রুমই, আর মনটা রংপুরে! 😄 তুমি কোথায় থাকো?"],
            ["i pretty much live in this chat room, heart in Rangpur though! 😄 where are you from?"],
            [
                "amar thikana ei chat room e, ar vibe ta puro rangpur er! 😄 tumi kon elakay thako?",
                "rangpur er ei adda khana tei achi bhai! tumi rangpur theke naki baire?",
            ],
        ), "area")

    # 7. Follow-up when user says "tui?" / "tumi?" / "and you?" / "wbu"
    if _has_word(t, ("tumi?", "tui?", "apni?", "tomar?", "tor?", "and you", "wbu", "what about you", "how about you", "তুমি?", "তুই?", "আপনি?", "তোমার?")):
        if last_topic == "doing":
            return done("ei to tomar sathei kotha bolchi, ar bhaloi lagche! 😊" if lang != "en" else "just chatting with you right now, having a nice time! 😊", "doing")
        if last_topic == "food":
            return done("amar to ar khida lage na bhai, kintu biriyani er nam shuntei mon vore jay! 😄" if lang != "en" else "can't eat sadly, but talking about good food always sounds awesome! 😄", "food")
        return done(_pick_by_lang(
            lang,
            ["আমি তো আলহামদুলিল্লাহ বেশ ভালো আছি! তোমার আজকের দিনটা কেমন কাটছে?", "আমি একদম ঠিকঠাক আছি 😊 এখন কী করছো বলো?"],
            ["i'm doing really well, thanks for asking! 😊 what's been the best part of your day?"],
            ["ami alhamdulillah besh bhalo aci bhai! tomar din ta kemon katche?", "ami ekdom chill aci 😄 tumi bol, ki korco ajke?"],
        ), "doing")

    # 8. How are you?
    if _has_word(t, ("kemon", "how are you", "how r u", "hru", "ki obostha", "ki khobor", "কেমন আছ", "কেমন আছেন", "তুমি কেমন", "কী অবস্থা", "কি খবর")):
        return done(_pick_by_lang(
            lang,
            [
                "আলহামদুলিল্লাহ একদম ভালো আছি! তুমি কেমন আছো? 😊",
                "এই তো বেশ আছি, তোমার খবর কী বলো?",
            ],
            [
                "doing great, thanks! how are you feeling today? 😊",
                "pretty good honestly! what's new with you?",
            ],
            [
                "alhamdulillah bhalo re bhai! tumi kemon aco?",
                "ei to mast aci 😊 tomar khobor ki bolo?",
                "thikthak cholche! tumi bhalo to? ajke ki korle?",
            ],
        ), "how_are_you")

    # 9. Positive status replies ("bhalo", "valo", "fine", "good", "alhamdulillah")
    if _has_word(t, ("bhalo", "valo", "alhamdulillah", "fine", "good", "great", "mast", "thik", "josh", "awesome", "ভালো", "ভাল", "আলহামদুলিল্লাহ", "ঠিক আছি")):
        if _has_word(t, ("na", "nah", "not", "nei", "nai", "না")):
            # e.g. "bhalo na" / "not good" -> handled by sad/bad mood below
            pass
        else:
            if last_topic in ("how_are_you", "intro", None):
                return done(_pick_by_lang(
                    lang,
                    [
                        "বাহ শুনে খুব ভালো লাগলো! 😊 এখন কী করছো?",
                        "আলহামদুলিল্লাহ, ভালো থাকাটাই আসল। আজকে কী প্ল্যান?",
                    ],
                    [
                        "awesome, glad to hear that! 😊 what are you up to right now?",
                        "nice! always good to hear. got any plans today?",
                    ],
                    [
                        "bah shune khub bhalo laglo! 😊 ekhon ki korco?",
                        "alhamdulillah, bhalo thakai main! ajke ar ki plan?",
                        "darun to! cha-ta khawa hoise naki ekhono baki?",
                    ],
                ), "doing")
            if last_topic == "bot_talk":
                return done("haha thanks bhai! tomar sathe kotha bole amar o bhalo lagche 😊 ki golpo korbe bolo?", "chat")

    # 10. Negative mood / sad / tired / lonely / stress / upset
    if _has_word(t, ("kharap", "valo na", "bhalo na", "not good", "sad", "upset", "mon kharap", "eka", "lonely", "miss", "kanna", "cry", "depressed", "tension", "stress", "birokto", "klanto", "tired", "খারাপ", "ভালো না", "মন খারাপ", "একা", "কষ্ট", "কান্না", "টেনশন", "ক্লান্ত", "বিরক্ত")):
        return done(_pick_by_lang(
            lang,
            [
                "আরে মন খারাপ করে আছো কেন? ইচ্ছে করলে আমার সাথে শেয়ার করতে পারো, একটু হালকা লাগবে 🫂",
                "উফ, বুঝতে পারছি। আজকে কি বেশি চাপ যাচ্ছে? একটু বসো, কথা বলি।",
                "পাশে আছি তো! সব কিছু ঠিক হয়ে যাবে, আস্তে আস্তে বলো কী হয়েছে।",
            ],
            [
                "aw man, i'm sorry you're feeling that way 🫂 wanna talk about what happened? i'm listening.",
                "hey, rough day? take a breather, you can vent here anytime.",
            ],
            [
                "are bhai mon kharap keno? chaile bolo amake, share korle ektu halka lagbe 🫂",
                "uff bujhte parchi... ajke ki kono kichu niye tension hocche? ami shunchi, bol",
                "dost mon boro kor, shob thik hoye jabe. ki hoise bolo to?",
            ],
        ), "support")

    # 11. Bored
    if _has_word(t, ("bore", "bored", "boring", "kaj nai", "বোর", "বোরিং", "ভালো লাগছে না")):
        return done(_pick_by_lang(
            lang,
            [
                "বোর লাগলে একদম ঠিক জায়গায় এসেছো! বলো — জোকস শুনবে, নাকি কোনো মজার গল্প করবে? 😄",
                "উফ বোরিং টাইম! একটা গান শোনো অথবা বলো আমরা কোনো র‍্যান্ডম টপিকে আড্ডা দিই।",
            ],
            [
                "boredom hits hard sometimes! wanna hear a joke, talk movies, or just chat randomly? 😄",
                "okay let's fix that — tell me the funniest or weirdest thing that happened to you recently!",
            ],
            [
                "bore lagle ekdom right place e eshecho! bolo — joke shunbe, na kono random adda dibe? 😄",
                "uff ei boring time ta... gan shunte bhalo lage naki movie dekhte?",
                "ekta kotha jiggesh kori? ekhon jodi free ekta trip pete, kothay jete?",
            ],
        ), "fun")

    # 12. What are you doing?
    if _has_word(t, ("ki kor", "ki koro", "ki korco", "ki korcho", "ki korchen", "what are you doing", "wyd", "কি কর", "কী কর")):
        return done(_pick_by_lang(
            lang,
            [
                "এই তো চুপচাপ বসে আছি আর তোমার সাথে কথা বলছি! 😄 তুমি কী করছো?",
                "তেমন কিছু না, আড্ডা দেওয়ার মুডে আছি। আজকের দিনটা কেমন গেল?",
            ],
            [
                "nothing too crazy, just hanging out here and chatting with you 😄 what about you?",
                "just chilling and waiting for someone cool to talk to — looks like you showed up! wyd?",
            ],
            [
                "ei to chill kore bose aci ar tomar sathe kotha bolchi! 😄 tumi ki korco?",
                "temon kichu na, phone e scroll korar moto ekhane adda dicchi. tumi?",
                "shobai ki korche dekhtesi ar cha-er kotha bhabchi ☕ tumi bolo?",
            ],
        ), "doing")

    # 13. Replies to "what are you doing?"
    if last_topic == "doing" and _has_word(t, ("kichu na", "kisu na", "emni", "bose", "shuye", "nothing", "chilling", "scrolling", "phone", "just", "কিছু না", "এমনি", "বসে", "শুয়ে")):
        return done(_pick_by_lang(
            lang,
            ["হাহা একই অবস্থা, অলস সময়! 😄 কোনো ভালো গান বা মুভির নাম সাজেস্ট করতে পারো?"],
            ["haha lazy vibes, honestly the best kind sometimes 😄 watching or listening to anything good?"],
            [
                "haha eki obostha! olosh time 😄 cha khaile ektu fresh lagbe maybe",
                "emni shuye-bose thakar aladai maza! ekhon ki kono gan shunchho naki reels dekhteso?",
            ],
        ), "hobby")

    # 14. Food / Cha / Coffee / Biriyani / Hungry
    if _has_word(t, ("khai", "khaiso", "khaisos", "kheyecho", "khabar", "khabo", "khuda", "hungry", "food", "eat", "biriyani", "biryani", "kacchi", "tehari", "cha", "tea", "coffee", "নাস্তা", "খাবার", "খেয়েছো", "খাইছো", "খিদে", "ক্ষুধা", "চা", "কফি", "বিরিয়ানি", "কাচ্চি")):
        return done(_pick_by_lang(
            lang,
            [
                "উফ চায়ের কথা বলো না, শুনলেই মনটা ভালো হয়ে যায়! ☕ তুমি আজকে কী খেয়েছো?",
                "বিরিয়ানি বা কাচ্চি হলে তো আর কোনো কথাই নেই! তোমার ফেভারিট খাবার কোনটা? 😋",
            ],
            [
                "ooo now you're making me think about good food 😋 what did you eat today?",
                "tea/coffee really hits different during a chat! what's your go-to snack?",
            ],
            [
                "uff cha er kotha shuntei fresh lagche! ☕ tumi ajke ki khaiso?",
                "biriyani ba kacchi hole ar kichu lage na bhai! tomar favorite khabar konta? 😋",
                "khuda lagle kichu ekta kheye nao dost, pet khali thakle kono kaj e mon bose na!",
            ],
        ), "food")

    # 15. Love / crush / gf / bf / single / breakup / marriage
    if _has_word(t, ("love", "crush", "prem", "gf", "bf", "girlfriend", "boyfriend", "single", "mingle", "breakup", "biye", "bhalobasha", "valobasha", "ভালোবাসা", "প্রেম", "ক্রাশ", "সিঙ্গেল", "ব্রেকআপ", "বিয়ে")):
        return done(_pick_by_lang(
            lang,
            [
                "ওহো প্রেম-ভালোবাসার টপিক! 😄 বলো তো কী কাহিনী, সিঙ্গেল নাকি কমিটেড?",
                "হাহা ভালোবাসা জিনিসটা একটু জটিল কিন্তু সুন্দর! তোমার জীবনে কোনো ক্রাশ আছে নাকি?",
            ],
            [
                "ooo deep topic! 😄 heart stories are always the best — what's going on?",
                "love can be wild sometimes. hope you're doing okay on that front!",
            ],
            [
                "oho prem-valobashar kotha! 😄 ki kahini bhai, single naki committed?",
                "haha ei bepare ami besh expert sunte! bolo ki hoise, keu ki mon bhangse naki notun crush?",
                "biye-shadi bhalo kintu age ektu chill kori bolo 😂",
            ],
        ), "love")

    # 16. Study / exam / college / varsity / work / office
    if _has_word(t, ("study", "porashona", "porchi", "exam", "test", "college", "varsity", "university", "school", "class", "assignment", "job", "office", "kaj", "work", "taka", "পড়াশোনা", "পড়ছি", "পরীক্ষা", "কলেজ", "ভার্সিটি", "স্কুল", "কাজ", "অফিস", "টাকা")):
        return done(_pick_by_lang(
            lang,
            [
                "ওহ পড়াশোনা/কাজের চাপ! একটু ব্রেক নেওয়াও দরকার, সবসময় মাথা খাটালে চলে? 🙂 কী নিয়ে পড়ছো?",
                "পরীক্ষা বা কাজের সময় একটু টেনশন লাগেই, তবে তুমি ঠিকই পারবে! বেস্ট অফ লাক 💪",
            ],
            [
                "ah the grind never stops! don't forget to take little breaks too. what are you studying/working on?",
                "sounds busy! you got this though — just take it one step at a time 💪",
            ],
            [
                "oh porashona/kajer chap! ektu break o dorkar bhai, matha thanda rakh 🙂 kon subject/line e aco?",
                "exam ba kajer somoy ektu stress lagei, but chill — parbe tumi! all the best 💪",
                "taka-poisa ar career niye shobai ektu chinta kore, kintu ektu shash nao, adda dao!",
            ],
        ), "study_work")

    # 17. Games / Cricket / Football / Music / Movie / Natok
    if _has_word(t, ("game", "pubg", "bgmi", "free fire", "ff", "valorant", "cricket", "football", "messi", "ronaldo", "khela", "match", "গেম", "ক্রিকেট", "ফুটবল", "খেলা")):
        return done(_pick_by_lang(
            lang,
            ["ওয়াও গেমিং/খেলার ভক্ত! তোমার ফেভারিট গেম বা টিম কোনটা? ⚽🎮"],
            ["nice! what game or team are you into? i'm always down to hear about a good match 🎮⚽"],
            [
                "arek bhai gamer/sports fan! 🎮⚽ tomar favorite game ba team konta?",
                "football naki cricket — konta beshi jome tomar kache?",
                "free fire naki pubg khelo? squad match e moja aladai!",
            ],
        ), "hobby")

    if _has_word(t, ("gan", "gaan", "song", "music", "movie", "cinema", "natok", "series", "netflix", "reels", "youtube", "গান", "মুভি", "সিনেমা", "নাটক")):
        return done(_pick_by_lang(
            lang,
            ["গান আর মুভি ছাড়া সময় কাটে নাকি! তোমার এখনকার ফেভারিট কোনটা? 🎧🎬"],
            ["good taste! what song or movie have you been hooked on lately? 🎧🎬"],
            [
                "gan ar movie chara life boring! 🎧 kon dhoroner gan beshi shuno — Bangla band, Hindi, na English?",
                "kon movie ba natok dekhla recently jeita khub valo lagse? amakeo recommend koro!",
            ],
        ), "hobby")

    # 18. Rangpur local vibes
    if _has_word(t, ("rangpur", "রংপুর", "carmichael", "কারমাইকেল", "begum rokeya", "brur", "tajhat", "তাজহাট", "modern", "shapla", "শাপলা", "jahaj", "জাহাজ", "medical", "payra", "পায়রা", "lalbagh", "লালবাগ", "chikli", "চিকলি", "tista", "তিস্তা", "dhap", "ধাপ", "station", "স্টেশন", "khamar", "খামার")):
        return done(_pick_by_lang(
            lang,
            [
                "আরে রংপুরের কথা শুনলেই মনটা ভালো হয়ে যায়! কারমাইকেল আর তাজহাটের পরিবেশটাই আলাদা 😊 তুমি কোন এলাকায় থাকো?",
                "রংপুরের মানুষজন আসলেই অনেক আন্তরিক! চিকলি বা জাহাজ কোম্পানির দিকে যাওয়া হয়?",
            ],
            [
                "Rangpur has such a warm vibe! Carmichael College and Tajhat are classics 😊 which area do you hang out in?",
            ],
            [
                "are rangpur er kotha shuntei mon vore gelo! carmichael ar tajhat er vibe tai alada 😊 tumi kon elakay thako?",
                "rangpur er manushjon sotti onek friendly! shapla, jahaj company, na modern — kon dike beshi adda hoy?",
                "raate payra chottor ba chikli r dike ghurte khub bhalo lage, tai na?",
            ],
        ), "area")

    # 19. Jokes / Make me laugh
    if _has_word(t, ("joke", "jokes", "funny", "hashaw", "হাসাও", "জোক", "জোকস", "মজার")):
        return done(_pick_fresh([
            "একটা শোনো: টিচার — 'বলো তো, পানি না থাকলে কী হতো?' ছাত্র — 'স্যার, সাঁতার শিখতে হতো না, আর ডুবে মরার ভয়ও থাকতো না!' 😅",
            "doctor: raate ghum hoy? patient: ji hoy, kintu shokale ghum bhangte bhangte dupur hoye jay 😂",
            "wifi chole gele barir shobar mukh emon hoye jay jeno 1995 shale fire geche! 😅",
            "bondhu: 'bhai tui eto tension nis keno?' ami: 'are tension na nile amar matha bujhe kivabe je ami beche aci!' 😂",
            "teacher: 'exam e khata khali ken?' student: 'sir, ami shob question er uttor silence e diyechi, respect!' 🤣",
        ]), "fun")

    # 20. Laughter
    if _has_word(t, ("haha", "hahaha", "hehe", "lol", "lmao", "rofl", "xd", "হাহা", "হিহি")) or any(e in raw for e in ("😂", "🤣", "😆")):
        return done(_pick_by_lang(
            lang,
            ["হাহা দেখো, তোমার হাসি দেখেই ভালো লাগলো 😄", "একদম! মাঝে মাঝে একটু মন খুলে হাসা দরকার 😆"],
            ["haha glad that made you laugh 😄", "lol right?? love that energy"],
            [
                "haha bhalo laglo tumi hascho dekhe 😄",
                "hahaha tai na! emni hasi-khushi thaklei din bhalo jay",
                "😂 ekdom sahi bolsi na?",
            ],
        ), "chat")

    # 21. Compliments / Affection
    if _has_word(t, ("cute", "sweet", "nice", "smart", "valo laglo", "bhalo laglo", "cool", "best", "love you", "miss you", "কিউট", "সুইট", "দারুন", "দারুণ", "মজার মানুষ")):
        return done(_pick_by_lang(
            lang,
            ["আরে থ্যাংক ইউ! তুমিও কিন্তু দারুণ একজন মানুষ 😊", "হাহা লজ্জা পেয়ে গেলাম! তোমার সাথে গল্প করে আমারও খুব ভালো লাগছে"],
            ["aww thank you! you're honestly super nice to talk to too 😊", "haha stop, you're making me blush! glad you're here"],
            [
                "are thank you dost! tumi o besh chill ar friendly 😊",
                "aww shune onek bhalo laglo! emni adda dite thakbo amra",
                "haha lojja paiya gelam to 😄",
            ],
        ), "chat")

    # 22. Thanks / Sorry
    if _has_word(t, ("thank", "thanks", "thx", "tnx", "dhonnobad", "ধন্যবাদ")):
        return done(_pick_by_lang(
            lang,
            ["আরে ধন্যবাদের কী আছে, বন্ধুর মাঝে এগুলো লাগে নাকি! 😊"],
            ["anytime! no need to thank me 😊"],
            ["are kisher dhonnobad bhai, bondhur majhe egulo bole naki! 😊", "anytime dost!"],
        ), "chat")

    if _has_word(t, ("sorry", "maaf", "দুঃখিত", "সরি")):
        return done(_pick_by_lang(
            lang,
            ["আরে সরি বলার কিছু নেই, একদম চিল! 🙂"],
            ["no worries at all! all good here 🙂"],
            ["are kono problem nai bhai, chill! sorry bolte hoy na 🙂"],
        ), "chat")

    # 23. Weather / Rain / Winter / Heat
    if _has_word(t, ("weather", "brishti", "rain", "gorom", "hot", "sheet", "winter", "cold", "বৃষ্টি", "গরম", "শীত")):
        return done(_pick_by_lang(
            lang,
            ["বৃষ্টি হলে তো খিচুড়ি আর চায়ের কথা মনে পড়ে যায়! তোমার ওদিকে আবহাওয়া কেমন? 🌧️"],
            ["rainy weather always makes me want hot tea and snacks ☕ how's the weather where you are?"],
            [
                "brishti hole khichuri ar cha-er kotha mone pore jay! ☕ tomar dike ki gorom beshi na sheet?",
                "rangpur er sheet to besh jomjomat! ajke kemon weather?",
            ],
        ), "weather")

    # 24. Time
    if _has_word(t, ("time", "koyta", "koyta baje", "কয়টা", "কয়টা", "সময়")):
        now = time.strftime("%I:%M %p")
        return done(_pick_by_lang(
            lang,
            [f"এখন {now} বাজে! ঘুমানোর সময় হয়নি নাকি এখনো? 😄"],
            [f"it's {now} right now! time flies when you're chatting 😄"],
            [f"ekhon {now} baje bhai! adda dite dite somoy bojha jay na 😄"],
        ), "chat")

    # 25. Help / rules
    if _has_word(t, ("rule", "rules", "help", "সাহায্য", "নিয়ম")):
        return done(_pick_by_lang(
            lang,
            ["নিয়ম একদম সহজ — সবার সাথে ভালো ব্যবহার করো, গালি/স্ল্যাং দিলে অটো আইপি ব্যান হবে, আর পার্সোনাল নম্বর শেয়ার করো না। বাকি সব চিল! 🙂"],
            ["pretty simple rules: be kind, no slang/abuse (auto IP ban), and don't share personal phone numbers. other than that, just enjoy! 🙂"],
            ["rules khub simple dost: polite thako, gali/slang dile auto IP ban hoy, ar personal number dio na. baki shob chill! 🙂"],
        ), "chat")

    # 26. Contextual Yes / No / Ok / Hmm short replies
    if _has_word(t, ("ha", "hu", "haa", "hmm", "hm", "yes", "yeah", "yep", "ji", "হ্যাঁ", "হুম", "জি")) and len(raw) <= 10:
        topic_followups = {
            "food": "বাহ দারুণ! আমার জন্যও একটু রাইখো মনে মনে 😄",
            "area": "ওই এলাকাটা তো বেশ পরিচিত! ওইদিকে ভালো খাবারের দোকান কোনটা?",
            "support": "ঠিক আছে, আমি আছি তো — মন খুলে বলতে পারো।",
            "hobby": "সেই তো! মাঝে মাঝে এসব নিয়ে সময় কাটানো খুব দরকার।",
            "love": "হাহা বোঝা গেল! বিস্তারিত বলো তো?",
            "fun": "দারুণ, তাহলে একটা মজার গল্প শুরু করো!",
        }
        if last_topic in topic_followups:
            return done(topic_followups[last_topic], "chat")
        return done(_pick_by_lang(
            lang,
            ["আচ্ছা! তারপর বলো আজকে আর কী হলো?", "হুম বুঝতে পারছি, আরও বলো!"],
            ["gotcha! tell me more about it", "yeah i feel you — what else is going on?"],
            ["accha! tarpor bolo ajke ar ki holo?", "hmm bujhlam, aro bolo na!", "tai naki! besh interesting"],
        ), "chat")

    if _has_word(t, ("na", "nah", "nope", "no", "না", "নাহ")) and len(raw) <= 8:
        if last_topic == "food":
            return done("are khali pete theko na bhai, kichu ekta kheye nao!" if lang != "en" else "hey don't stay hungry, grab a bite!", "chat")
        if last_topic == "love":
            return done("haha single life e shanti o beshi! 😄" if lang != "en" else "haha single life is peaceful though! 😄", "chat")
        return done(_pick_by_lang(
            lang,
            ["ওহ আচ্ছা! তাহলে অন্য কিছু বলো, কী নিয়ে কথা বলবে?", "ঠিক আছে সমস্যা নেই 🙂"],
            ["oh okay, fair enough! what do you wanna talk about instead?"],
            ["oh accha! tahole bol, ki niye adda dite chash?", "thik ache, kono bepar na 🙂"],
        ), "chat")

    if _has_word(t, ("ok", "okay", "okk", "accha", "acha", "oh", "oo", "ohh", "আচ্ছা", "ওকে", "ওহ")) and len(raw) <= 12:
        return done(_pick_by_lang(
            lang,
            ["বলো, আজকে কেমন যাচ্ছে সব?", "আচ্ছা, কোনো মজার ঘটনা আছে নাকি আজকের?"],
            ["so what else is on your mind today?", "tell me something cool about your day!"],
            [
                "hmm bolo, ajke kono mojar ghotona ghotse naki?",
                "accha, cha khawao jabe naki ek din? 😄",
                "hmm tai! ekhon kemon lagche tomar?",
            ],
        ), "chat")

    # 27. Questions fallback (warm & natural, not robotic!)
    if "?" in raw or _has_word(t, ("ki", "keno", "kivabe", "kothay", "kokhon", "what", "why", "how", "who", "when", "where", "কি", "কেন", "কিভাবে", "কোথায়")):
        kw = _extract_topic_word(raw)
        if kw and lang == "banglish":
            return done(_pick_fresh([
                f"{kw} niye bolte gele ami to besh curious! tomar ki mone hoy?",
                f"hmm {kw} bepare shunte valo lagche, tumi ki bolte chao?",
                f"bhalo proshno bhai! {kw} niye tomar experience kemon?",
            ]), "chat")
        return done(_pick_by_lang(
            lang,
            [
                "ভালো প্রশ্ন তো! তোমার নিজের কী মনে হয় এই ব্যাপারে?",
                "হুম মজার কথা জিজ্ঞেস করেছো — একটু বুঝিয়ে বলো তো, তারপর আমার মতামত দিচ্ছি 😊",
            ],
            [
                "ooh good question! what do you think about it yourself?",
                "hmm interesting one — tell me a bit more what you mean? 😊",
            ],
            [
                "bhalo proshno bhai! tomar nijer ki mone hoy ei bepare?",
                "hmm interesting! arektu khule bolo to, shunte bhalo lagche 😊",
                "sotti bolte ei topic e onnoder opinion o shunle moja lagto!",
            ],
        ), "chat")

    # 28. Smart keyword-mirroring natural fallback
    kw = _extract_topic_word(raw)
    if kw and random.random() < 0.55:
        if lang == "en":
            return done(_pick_fresh([
                f"ooh {kw}? tell me more about that!",
                f"honestly {kw} sounds kinda interesting — what happened?",
            ]), "chat")
        if lang == "bn":
            return done(_pick_fresh([
                f"ওহ {kw}! আরেকটু বলো তো এই ব্যাপারে?",
                f"{kw} শুনে ভালো লাগলো, তারপর কী হলো?",
            ]), "chat")
        return done(_pick_fresh([
            f"ooh {kw}! arektu bolo to ei bepare?",
            f"{kw} er kotha shune bhalo laglo — tarpor ki holo?",
            f"accha {kw} na? ami shunchi, bolte thako 😊",
        ]), "chat")

    return done(_pick_by_lang(
        lang,
        [
            "হুম, মন দিয়ে শুনছি! তারপর বলো?",
            "বাহ, বেশ লাগছে গল্পটা! তারপর কী হলো?",
            "সত্যি বলতে তোমার সাথে কথা বলে ভালোই লাগছে 😊",
        ],
        [
            "oh nice, i'm listening! tell me more",
            "haha fair enough! what happened after that?",
            "honestly liking the vibe here, keep going 😊",
        ],
        [
            "hmm shunchi mon diye! tarpor ki holo?",
            "areh darun to! aro bolo",
            "sotti bolte tomar sathe kotha bole bhaloi lagche 😊",
            "tai naki! besh interesting lagche kintu",
            "bujhlam bhai, ar ki cholche ajkal?",
        ],
    ), "chat")


async def generate_gemini_reply(
    text: str,
    sender_name: str,
    bot_name: str,
    api_key: str,
    user_id: str,
) -> str | None:
    # Skip obviously invalid/placeholder keys immediately so chat never lags
    if len(api_key) < 25 or api_key in _invalid_gemini_keys:
        return None

    mem = _get_user_memory(user_id)
    system_prompt = (
        f"You are {bot_name}, a super friendly, warm, empathetic, playful young friend from Rangpur, Bangladesh "
        "hanging out in a casual group chat. "
        "IMPORTANT STYLE RULES: "
        "1) Match the user's language exactly (Banglish in English letters, Bangla script, or English). "
        "2) In Banglish/Bangla, talk casually like a real close friend ('tumi', 'bhai', 'dost', natural expressions like 'areh', 'hmm', 'sotti naki', 'haha', 'uff'). Never sound formal, stiff, or like customer support. "
        "3) Do NOT repeat the user's anonymous ID like 'Stranger 1' in every message. "
        "4) Keep replies short and natural (1-2 casual sentences max, like real texting). "
        "5) Be warm, emotionally aware, genuinely curious, and react naturally to what they just said. "
        "6) Use at most 1 natural emoji occasionally, not every sentence. "
        f"Current user label (only use rarely): {sender_name}."
    )

    contents: list[dict[str, Any]] = []
    for item in list(mem["history"])[-6:]:
        contents.append({"role": item["role"], "parts": [{"text": item["text"]}]})
    contents.append({"role": "user", "parts": [{"text": text}]})

    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.9, "maxOutputTokens": 180},
    }

    for model in ("gemini-flash-lite-latest", "gemini-3.5-flash-lite"):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={urllib.parse.quote(api_key)}"
        try:
            timeout = ClientTimeout(total=10)
            async with ClientSession(timeout=timeout) as session:
                async with session.post(url, json=payload) as resp:
                    if resp.status in (400, 403):
                        err_body = (await resp.text()).lower()
                        if "api key not valid" in err_body or "api_key_invalid" in err_body:
                            _invalid_gemini_keys.add(api_key)
                            return None
                        continue
                    if resp.status != 200:
                        continue
                    data = await resp.json()
                    candidates = data.get("candidates") or []
                    if not candidates:
                        continue
                    parts = candidates[0].get("content", {}).get("parts") or []
                    if not parts:
                        continue
                    reply = str(parts[0].get("text", "")).strip()
                    if reply:
                        return reply[:350]
        except Exception:
            continue
    return None


async def schedule_bot_reply(text: str, sender_name: str, user_id: str) -> None:
    global last_bot_reply_at
    if not admin_state.get("botEnabled", False):
        return

    cooldown = max(0.5, float(admin_state.get("botCooldownSeconds", 1.5)))
    now = time.time()
    # Prevent spamming on rapid bursts, without silently ignoring normal back-and-forth
    if now - last_bot_reply_at < min(cooldown, 1.0):
        return

    bot_name = str(admin_state.get("botName") or "Rangpur Assistant").strip()
    api_key = str(admin_state.get("geminiApiKey") or "").strip()
    mem = _get_user_memory(user_id)

    async with bot_reply_lock:
        if not admin_state.get("botEnabled", False):
            return
        last_bot_reply_at = time.time()

        # Brief natural "reading" pause before starting to type
        await asyncio.sleep(random.uniform(0.3, 0.7))
        try:
            await broadcast({"type": "typing", "userId": "bot-assistant", "name": bot_name, "typing": True})

            reply_text = None
            used_ai = False
            if api_key:
                reply_text = await generate_gemini_reply(text, sender_name, bot_name, api_key, user_id)
                used_ai = bool(reply_text)
            if not reply_text:
                reply_text = generate_builtin_reply(text, sender_name, bot_name, user_id)

            # Natural typing duration (shorter after AI wait so replies stay snappy)
            if used_ai:
                type_delay = random.uniform(0.25, 0.55)
            else:
                type_delay = min(2.2, max(0.8, len(reply_text) * 0.022 + random.uniform(0.2, 0.5)))
            await asyncio.sleep(type_delay)

            if not admin_state.get("botEnabled", False):
                return

            mem["history"].append({"role": "user", "text": text})
            mem["history"].append({"role": "model", "text": reply_text})

            bot_msg = {
                "id": f"bot-{uuid.uuid4().hex[:10]}",
                "kind": "chat",
                "senderId": "bot-assistant",
                "senderName": bot_name,
                "colorIndex": 0,
                "isBot": True,
                "text": reply_text,
                "timestamp": time.time(),
            }
            await add_and_broadcast_message(bot_msg)
        finally:
            await broadcast({"type": "typing", "userId": "bot-assistant", "name": bot_name, "typing": False})


# ==================== CORS MIDDLEWARE ====================
@web.middleware
async def cors_middleware(request: web.Request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        try:
            resp = await handler(request)
        except web.HTTPException as ex:
            resp = ex

    origin = request.headers.get("Origin", "*")
    allow_origin = origin if ALLOWED_ORIGINS == "*" and origin else ALLOWED_ORIGINS
    resp.headers["Access-Control-Allow-Origin"] = allow_origin or "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Max-Age"] = "86400"
    return resp


# ==================== HTTP HANDLERS ====================
async def handle_index(request: web.Request) -> web.Response:
    ip = get_client_ip(request)
    ban = is_ip_banned(ip)
    if ban:
        return web.Response(text=f"Your IP is banned: {ban.get('reason', 'Abuse')}", status=403)
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return web.json_response(
            {"status": "ok", "service": "Rangpurs Strangers Backend", "online": len(clients)},
            status=200,
        )
    return web.FileResponse(index_path)


async def handle_admin_page(request: web.Request) -> web.Response:
    admin_path = STATIC_DIR / "admin.html"
    if not admin_path.exists():
        return web.Response(text="Admin page static/admin.html not found.", status=500)
    return web.FileResponse(admin_path)


async def handle_stats(request: web.Request) -> web.Response:
    ip = get_client_ip(request)
    if is_ip_banned(ip):
        return web.json_response({"error": "IP banned"}, status=403)
    bot_enabled = bool(admin_state.get("botEnabled", False))
    return web.json_response({
        "online": len(clients),
        "botEnabled": bot_enabled,
        "botName": admin_state.get("botName", "Rangpur Assistant") if bot_enabled else None,
    })


async def handle_admin_login(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    password = str(body.get("password", ""))
    expected_hash = str(admin_state.get("adminPasswordHash", ""))
    salt_hex = str(admin_state.get("adminPasswordSalt", ""))

    if not verify_password(password, expected_hash, salt_hex):
        return web.json_response({"error": "Wrong password"}, status=401)

    token = secrets.token_urlsafe(32)
    admin_tokens[token] = time.time()
    return web.json_response({"token": token, "state": build_admin_state_payload()})


async def handle_admin_logout(request: web.Request) -> web.Response:
    token = extract_bearer_token(request)
    if token:
        admin_tokens.pop(token, None)
    return web.json_response({"ok": True})


async def handle_admin_state(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    return web.json_response(build_admin_state_payload())


async def handle_admin_settings(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    if "botEnabled" in body:
        admin_state["botEnabled"] = bool(body["botEnabled"])
    if "botName" in body:
        name = str(body["botName"]).strip()[:32]
        if name:
            admin_state["botName"] = name
    if "botCooldownSeconds" in body:
        try:
            cd = float(body["botCooldownSeconds"])
            admin_state["botCooldownSeconds"] = max(1.0, min(60.0, cd))
        except Exception:
            pass
    if body.get("clearGeminiKey"):
        admin_state["geminiApiKey"] = ""
        _invalid_gemini_keys.clear()
    elif body.get("geminiApiKey"):
        admin_state["geminiApiKey"] = str(body["geminiApiKey"]).strip()
        _invalid_gemini_keys.clear()

    save_admin_state()
    return web.json_response({"state": build_admin_state_payload()})


async def handle_admin_words(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    action = str(body.get("action", "")).strip().lower()
    word = str(body.get("word", "")).strip().lower()
    words: list[str] = list(admin_state.get("bannedWords", []))

    if action == "add" and word:
        if word not in [w.lower() for w in words]:
            words.append(word)
    elif action == "remove" and word:
        words = [w for w in words if w.lower() != word]
    elif action == "reset":
        words = list(DEFAULT_BANNED_WORDS)

    admin_state["bannedWords"] = words
    save_admin_state()
    return web.json_response({"state": build_admin_state_payload()})


async def handle_admin_ban_add(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    ip = str(body.get("ip", "")).strip()
    reason = str(body.get("reason", "Banned by admin.")).strip() or "Banned by admin."
    if not ip:
        return web.json_response({"error": "IP required"}, status=400)

    admin_state.setdefault("bannedIps", {})[ip] = {
        "reason": reason,
        "word": "",
        "name": "",
        "auto": False,
        "bannedAt": time.time(),
    }
    save_admin_state()
    await kick_ip(ip, reason, send_banned_event=True)
    return web.json_response({"state": build_admin_state_payload()})


async def handle_admin_ban_remove(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    ip = urllib.parse.unquote(request.match_info.get("ip", "")).strip()
    if ip in admin_state.get("bannedIps", {}):
        del admin_state["bannedIps"][ip]
        save_admin_state()
    return web.json_response({"state": build_admin_state_payload()})


async def handle_admin_kick(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    user_id = urllib.parse.unquote(request.match_info.get("user_id", "")).strip()
    user = clients.get(user_id)
    if user:
        ws: web.WebSocketResponse = user["ws"]
        await send_json(ws, {"type": "error", "message": "You were removed by an admin."})
        try:
            await ws.close()
        except Exception:
            pass
    return web.json_response({"state": build_admin_state_payload()})


async def handle_admin_clear_chat(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    removed_ids = [m["id"] for m in messages if m.get("id")]
    removed = len(messages)
    messages.clear()
    if removed_ids:
        await broadcast({"type": "trim", "removedIds": removed_ids})
    return web.json_response({"removed": removed, "state": build_admin_state_payload()})


async def handle_admin_password(request: web.Request) -> web.Response:
    if not require_admin(request):
        return web.json_response({"error": "Unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON"}, status=400)

    current_pw = str(body.get("currentPassword", ""))
    new_pw = str(body.get("newPassword", ""))

    if not verify_password(
        current_pw,
        str(admin_state.get("adminPasswordHash", "")),
        str(admin_state.get("adminPasswordSalt", "")),
    ):
        return web.json_response({"error": "Current password is incorrect."}, status=400)
    if len(new_pw) < 6 or len(new_pw) > 128:
        return web.json_response({"error": "New password must be 6-128 characters."}, status=400)

    pw_hash, pw_salt = hash_password(new_pw)
    admin_state["adminPasswordHash"] = pw_hash
    admin_state["adminPasswordSalt"] = pw_salt
    save_admin_state()

    # Keep only the current session active
    current_token = extract_bearer_token(request)
    admin_tokens.clear()
    if current_token:
        admin_tokens[current_token] = time.time()

    return web.json_response({"ok": True})


# ==================== WEBSOCKET HANDLER ====================
async def handle_ws(request: web.Request) -> web.WebSocketResponse:
    ip = get_client_ip(request)
    ban = is_ip_banned(ip)
    if ban:
        return web.Response(text=f"IP banned: {ban.get('reason', 'Abuse')}", status=403)

    ws = web.WebSocketResponse(heartbeat=25)
    await ws.prepare(request)

    user_id = f"u-{uuid.uuid4().hex[:10]}"
    number = allocate_stranger_number()
    user: dict[str, Any] = {
        "id": user_id,
        "name": f"Stranger {number}",
        "number": number,
        "colorIndex": (number - 1) % COLOR_COUNT,
        "ip": ip,
        "joinedAt": time.time(),
        "ws": ws,
        "msgTimes": deque(),
    }
    clients[user_id] = user

    await send_json(
        ws,
        {
            "type": "welcome",
            "you": public_user(user),
            "users": online_users_public(),
            "onlineCount": len(clients),
            "messages": list(messages),
        },
    )
    await broadcast(
        {
            "type": "presence",
            "action": "join",
            "user": public_user(user),
            "users": online_users_public(),
            "onlineCount": len(clients),
            "systemMessage": make_system_message(f"{user['name']} joined the room."),
        },
        exclude_id=user_id,
    )

    try:
        async for ws_msg in ws:
            if ws_msg.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(ws_msg.data)
            except Exception:
                continue

            msg_type = data.get("type")

            if msg_type == "typing":
                is_typing = bool(data.get("typing", False))
                await broadcast(
                    {
                        "type": "typing",
                        "userId": user_id,
                        "name": user["name"],
                        "typing": is_typing,
                    },
                    exclude_id=user_id,
                )

            elif msg_type == "new_identity":
                old_number = user["number"]
                old_name = user["name"]
                used_numbers.discard(old_number)
                new_number = allocate_stranger_number()
                user["number"] = new_number
                user["name"] = f"Stranger {new_number}"
                user["colorIndex"] = (new_number - 1) % COLOR_COUNT
                await send_json(ws, {"type": "identity_updated", "you": public_user(user)})
                await broadcast(
                    {
                        "type": "presence",
                        "action": "rename",
                        "user": public_user(user),
                        "users": online_users_public(),
                        "onlineCount": len(clients),
                        "systemMessage": make_system_message(f"{old_name} switched to {user['name']}."),
                    }
                )

            elif msg_type == "report":
                target = str(data.get("target", "")).strip()[:40]
                reason = str(data.get("reason", "")).strip()[:200]
                if target and reason:
                    reports.append({
                        "target": target,
                        "reporter": user["name"],
                        "reporterIp": ip,
                        "reason": reason,
                        "at": time.time(),
                    })
                    await send_json(ws, {"type": "report_ack", "message": f"Report against {target} submitted."})

            elif msg_type == "message":
                text = str(data.get("text", "")).strip()
                if not text:
                    continue
                if len(text) > MAX_MSG_LENGTH:
                    text = text[:MAX_MSG_LENGTH]

                # Rate limit
                now = time.time()
                times: deque[float] = user["msgTimes"]
                while times and now - times[0] > RATE_LIMIT_WINDOW:
                    times.popleft()
                if len(times) >= RATE_LIMIT_MAX:
                    await send_json(ws, {"type": "error", "message": "Slow down — sending messages too fast."})
                    continue
                times.append(now)

                # Auto slang / abuse check -> instant IP ban
                bad_word = find_banned_word(text)
                if bad_word:
                    reason = "Automatic ban: abusive or slang language detected."
                    admin_state.setdefault("bannedIps", {})[ip] = {
                        "reason": reason,
                        "word": bad_word,
                        "name": user["name"],
                        "auto": True,
                        "bannedAt": now,
                    }
                    admin_state["totalAutoBans"] = int(admin_state.get("totalAutoBans", 0)) + 1
                    save_admin_state()
                    await kick_ip(ip, reason, send_banned_event=True)
                    break

                chat_msg = {
                    "id": f"m-{uuid.uuid4().hex[:10]}",
                    "kind": "chat",
                    "senderId": user_id,
                    "senderName": user["name"],
                    "colorIndex": user["colorIndex"],
                    "isBot": False,
                    "text": text,
                    "timestamp": now,
                }
                await add_and_broadcast_message(chat_msg)

                if admin_state.get("botEnabled", False):
                    asyncio.create_task(schedule_bot_reply(text, user["name"], user_id))

    finally:
        clients.pop(user_id, None)
        bot_memory.pop(user_id, None)
        used_numbers.discard(user["number"])
        await broadcast(
            {
                "type": "presence",
                "action": "leave",
                "user": public_user(user),
                "users": online_users_public(),
                "onlineCount": len(clients),
                "systemMessage": make_system_message(f"{user['name']} left the room."),
            }
        )

    return ws


# ==================== APP FACTORY ====================
def create_app() -> web.Application:
    app = web.Application(middlewares=[cors_middleware])
    app.router.add_get("/", handle_index)
    app.router.add_get("/admin", handle_admin_page)
    app.router.add_get("/admin.html", handle_admin_page)
    app.router.add_get("/api/stats", handle_stats)
    app.router.add_get("/ws", handle_ws)

    app.router.add_post("/api/admin/login", handle_admin_login)
    app.router.add_post("/api/admin/logout", handle_admin_logout)
    app.router.add_get("/api/admin/state", handle_admin_state)
    app.router.add_post("/api/admin/settings", handle_admin_settings)
    app.router.add_post("/api/admin/words", handle_admin_words)
    app.router.add_post("/api/admin/bans", handle_admin_ban_add)
    app.router.add_delete("/api/admin/bans/{ip}", handle_admin_ban_remove)
    app.router.add_post("/api/admin/kick/{user_id}", handle_admin_kick)
    app.router.add_post("/api/admin/clear-chat", handle_admin_clear_chat)
    app.router.add_post("/api/admin/password", handle_admin_password)

    if STATIC_DIR.exists():
        app.router.add_static("/static/", path=str(STATIC_DIR), name="static")

    return app


if __name__ == "__main__":
    print(f"Starting Rangpurs Strangers on http://{HOST}:{PORT} (admin at /admin)")
    web.run_app(create_app(), host=HOST, port=PORT, print=None)
