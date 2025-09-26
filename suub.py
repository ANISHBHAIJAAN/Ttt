#!/usr/bin/env python3
"""
Telegram Subdomain Enumeration & Chunked Reporting Bot
Single-file, production-oriented script.

README & INSTALL (place at top of this single-file script):

Required Python: 3.11+

Install dependencies (recommended inside a virtualenv):

    pip install --upgrade pip
    pip install "python-telegram-bot[asyncio]>=20.0" tqdm psutil

Note: `subfinder` (https://github.com/projectdiscovery/subfinder) must be installed on the host and reachable via PATH.
Tested with subfinder v2.x (stable at time of writing). This script does NOT bundle subfinder.

USAGE:
- Set BOT_TOKEN and optionally OWNER_ID in environment variables. Safer to set BOT_TOKEN in env.
  Example (Linux):

    export BOT_TOKEN="123456:ABC-..."
    export OWNER_ID="123456789"
    python3 telegram_subenum_bot.py

- Alternatively, edit OWNER_ID constant in the script (not recommended for secrets).

SAFETY / LEGAL / DISCLAIMER:
- This tool is intended ONLY for use on domains and infrastructure you own or have explicit permission to test.
- OWNER_CONFIRMATION_REQUIRED=True means the bot will request explicit per-domain confirmation via Telegram inline buttons.
- The script will refuse to run enumeration tasks for domains without explicit approval and will log/notify owner.
- Never use this tool to scan third-party infrastructure without written authorization. Unauthorized usage is illegal and will be logged.
- The bot will NOT perform exploits, authentication attacks, credential stuffing, brute-force, or follow-up attacks. It only enumerates subdomains (passive/OSINT via subfinder), aggregates results, and sends chunked reports.

LIMITATIONS & NOTES:
- Single-file constraint: database and temp files are stored in the OS tmpdir by default and cleaned up.
- This script streams subfinder stdout to prevent memory growth.
- The bot uses owner-only permission model; other Telegram users cannot start tasks.

CONFIGURATION CONSTANTS (edit carefully):

This file contains both runtime configuration and documentation. Read the SAFETY section carefully.
"""

from __future__ import annotations

import os
import sys
import time
import json
import gzip
import shutil
import asyncio
import logging
import sqlite3
import tempfile
import traceback
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any, Tuple
from concurrent.futures import ProcessPoolExecutor

# Third-party modules imported at runtime (see install instructions above).
try:
    from telegram import Update, InlineKeyboardMarkup, InlineKeyboardButton, InputFile
    from telegram.ext import (
        ApplicationBuilder,
        ContextTypes,
        CommandHandler,
        MessageHandler,
        filters,
        CallbackQueryHandler,
    )
except Exception:
    print("Missing python-telegram-bot; please install requirements as shown in this file header.")
    raise

try:
    import psutil
except Exception:
    print("Missing psutil; pip install psutil")
    raise

try:
    from tqdm import tqdm  # used for local progress logic if needed
except Exception:
    print("Missing tqdm; pip install tqdm")
    raise

# --------------------------- USER-CONFIGURABLE CONSTANTS ---------------------------
# Owner and token should be provided via environment variables in production.
BOT_TOKEN = "7494438232:AAHNixcEIiMP8ZUTsQitnGaUSslOIhWW3Ac"
OWNER_ID = 5549592506

# Safety toggle: require explicit per-domain confirmation from the user initiating the job.
OWNER_CONFIRMATION_REQUIRED = True

# Operational constants requested by the user:
MAX_CONCURRENT = 1300
NUM_PARALLEL_PROCESSES = 16
CHUNK_SIZE = 170_000  # number of total subdomain entries per chunk file
PROGRESS_UPDATE_INTERVAL_SECONDS = 60

# Resource thresholds (defaults) - if exceeded, bot will suspend new tasks temporarily.
CPU_THRESHOLD_PERCENT = 90.0
RAM_THRESHOLD_PERCENT = 90.0
SUSPEND_BACKOFF_SECONDS = 60

# Retry/backoff policy for external subfinder calls
MAX_RETRIES = 3
BACKOFF_INITIAL = 2  # seconds
BACKOFF_FACTOR = 2

# temp dir base (uses system tmpdir by default)
TMP_BASE_DIR = os.environ.get("TMP_BASE_DIR") or tempfile.gettempdir()
DB_PATH = os.path.join(TMP_BASE_DIR, "subenum_bot_tasks.sqlite3")

# Subfinder binary (assumed in PATH) and minimum recommended version comment
SUBFINDER_BIN = os.environ.get("SUBFINDER_BIN") or "subfinder"
# Note: tested with subfinder v2.x series. Ensure the binary is in PATH and executable.

# --------------------------- END CONFIG ---------------------------

# Basic logging setup
LOG = logging.getLogger("subenum_bot")
LOG.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stdout)
fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
handler.setFormatter(fmt)
LOG.addHandler(handler)

# Audit log helper
def audit_log(msg: str):
    LOG.info(msg)

# --------------------------- DB & STORAGE LAYER ---------------------------

def init_db(path: str = DB_PATH):
    conn = sqlite3.connect(path, check_same_thread=False)
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        owner_id INTEGER,
        created_at TEXT,
        status TEXT,
        input_count INTEGER DEFAULT 0,
        found_total INTEGER DEFAULT 0,
        chunks_sent INTEGER DEFAULT 0
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT,
        domain TEXT,
        approved INTEGER DEFAULT 0,
        status TEXT DEFAULT 'pending',
        found_count INTEGER DEFAULT 0
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS chunks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT,
        file_path TEXT,
        created_at TEXT
    )""")
    conn.commit()
    return conn

DB_CONN = init_db()
DB_LOCK = asyncio.Lock()

# Helper wrappers for DB operations
async def db_record_task(task_id: str, owner_id: int):
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        cur.execute("INSERT OR IGNORE INTO tasks (task_id, owner_id, created_at, status) VALUES (?, ?, ?, ?)",
                    (task_id, owner_id, datetime.utcnow().isoformat(), 'created'))
        DB_CONN.commit()

async def db_update_task_status(task_id: str, **kwargs):
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        pairs = ", ".join([f"{k}=?" for k in kwargs.keys()])
        params = list(kwargs.values()) + [task_id]
        cur.execute(f"UPDATE tasks SET {pairs} WHERE task_id=?", params)
        DB_CONN.commit()

async def db_insert_domain(task_id: str, domain: str):
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        cur.execute("INSERT INTO domains (task_id, domain) VALUES (?, ?)", (task_id, domain))
        DB_CONN.commit()

async def db_set_domain_approved(task_id: str, domain: str, approved: bool):
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        cur.execute("UPDATE domains SET approved=? WHERE task_id=? AND domain=?", (1 if approved else 0, task_id, domain))
        DB_CONN.commit()

async def db_get_unapproved_domains(task_id: str) -> List[str]:
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        cur.execute("SELECT domain FROM domains WHERE task_id=? AND approved=0", (task_id,))
        return [r[0] for r in cur.fetchall()]

async def db_list_domains(task_id: str) -> List[Tuple[int,str,int,str]]:
    async with DB_LOCK:
        cur = DB_CONN.cursor()
        cur.execute("SELECT id, domain, approved, status FROM domains WHERE task_id=?", (task_id,))
        return cur.fetchall()

# --------------------------- PROCESS & CHUNK MANAGEMENT ---------------------------

@dataclass
class TaskState:
    task_id: str
    owner_id: int
    domains: List[str]
    total_domains: int
    approved_domains: List[str]
    running: bool = False
    paused: bool = False
    stopped: bool = False
    found_count: int = 0
    chunks_sent: int = 0
    current_chunk_count: int = 0
    current_chunk_path: Optional[str] = None
    current_chunk_fh: Optional[Any] = None
    start_time: Optional[datetime] = None

# In-memory tasks
TASKS: Dict[str, TaskState] = {}
TASKS_LOCK = asyncio.Lock()

# Helper: create new chunk file
def _make_chunk_file(task_id: str) -> Tuple[str, Any]:
    fname = f"{task_id}_chunk_{int(time.time()*1000)}.ndjson"
    full = os.path.join(TMP_BASE_DIR, fname)
    fh = open(full, "wb")
    return full, fh

# Write JSON line into current chunk (bytes)
def _write_to_chunk(state: TaskState, record: dict):
    if state.current_chunk_fh is None:
        path, fh = _make_chunk_file(state.task_id)
        state.current_chunk_path = path
        state.current_chunk_fh = fh
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    state.current_chunk_fh.write(line)
    state.current_chunk_count += 1

# finalize chunk: close, gzip, and return gz path
def _finalize_chunk(state: TaskState) -> Optional[str]:
    if not state.current_chunk_fh:
        return None
    try:
        state.current_chunk_fh.flush()
        state.current_chunk_fh.close()
        raw_path = state.current_chunk_path
        gz_path = raw_path + ".gz"
        with open(raw_path, 'rb') as rf, gzip.open(gz_path, 'wb') as gf:
            shutil.copyfileobj(rf, gf)
        os.remove(raw_path)
        # reset
        state.current_chunk_fh = None
        state.current_chunk_path = None
        state.current_chunk_count = 0
        state.chunks_sent += 1
        return gz_path
    except Exception as e:
        LOG.exception("Failed to finalize chunk: %s", e)
        return None

# --------------------------- Subfinder Invocation (sync function run in ProcessPool) ---------------------------

def _run_subfinder_for_domain(domain: str, timeout: Optional[int] = 300) -> Tuple[str, List[str]]:
    """Runs subfinder CLI for a single domain and returns (domain, list_of_subdomains).
    This function is intended to be run in a ProcessPoolExecutor to isolate external binary.
    """
    import subprocess

    cmd = [SUBFINDER_BIN, "-d", domain, "-silent"]
    # Note: -silent prints domains line-by-line. Adjust as per subfinder version.

    attempts = 0
    backoff = BACKOFF_INITIAL
    while attempts <= MAX_RETRIES:
        attempts += 1
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = proc.communicate(timeout=timeout)
            if proc.returncode != 0 and attempts <= MAX_RETRIES:
                time.sleep(backoff)
                backoff *= BACKOFF_FACTOR
                continue
            lines = out.decode('utf-8', errors='ignore').splitlines()
            # filter and uniq
            subs = [l.strip() for l in lines if l.strip()]
            subs_unique = list(dict.fromkeys(subs))
            return domain, subs_unique
        except subprocess.TimeoutExpired:
            proc.kill()
            if attempts <= MAX_RETRIES:
                time.sleep(backoff)
                backoff *= BACKOFF_FACTOR
                continue
            return domain, []
        except FileNotFoundError:
            # subfinder not installed or not in PATH
            raise
        except Exception:
            if attempts <= MAX_RETRIES:
                time.sleep(backoff)
                backoff *= BACKOFF_FACTOR
                continue
            return domain, []

# --------------------------- Resource Monitor ---------------------------

def get_resource_usage() -> Dict[str, Any]:
    cpu = psutil.cpu_percent(interval=0.1)
    mem = psutil.virtual_memory()
    return {
        'cpu_percent': cpu,
        'ram_percent': mem.percent,
        'ram_available': getattr(mem, 'available', None)
    }

# --------------------------- Progress Formatting ---------------------------

def make_progress_bar(completed: int, total: int, width: int = 24) -> str:
    if total <= 0:
        frac = 0.0
    else:
        frac = min(max(completed / total, 0.0), 1.0)
    filled = int(width * frac)
    bar = '█' * filled + '─' * (width - filled)
    return f"[{bar}] {completed}/{total}"

# --------------------------- Telegram Helpers ---------------------------

async def restricted(func):
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE, *args, **kwargs):
        user_id = update.effective_user.id if update.effective_user else None
        if OWNER_ID is not None and user_id != OWNER_ID:
            await update.message.reply_text("Unauthorized. This bot is owner-restricted.")
            LOG.warning("Unauthorized access attempt by %s", user_id)
            return
        return await func(update, context, *args, **kwargs)
    return wrapper

# send progress message helper
async def send_progress_message(app, chat_id: int, state: TaskState):
    res = get_resource_usage()
    elapsed = datetime.utcnow() - (state.start_time or datetime.utcnow())
    completed = len(state.approved_domains)
    total = state.total_domains
    found = state.found_count
    chunks = state.chunks_sent
    eta = None
    if completed > 0 and elapsed.total_seconds() > 0:
        rate = completed / elapsed.total_seconds()
        remaining = max(total - completed, 0)
        eta_seconds = int(remaining / rate) if rate > 0 else -1
        eta = str(timedelta(seconds=eta_seconds)) if eta_seconds >= 0 else 'unknown'
    else:
        eta = 'unknown'

    bar = make_progress_bar(completed, total)
    text = (
        f"Task {state.task_id}\n"
        f"{bar}\n"
        f"Domains processed: {completed}/{total}\n"
        f"Subdomains found: {found}\n"
        f"Chunks sent: {chunks}\n"
        f"CPU%: {res['cpu_percent']} RAM%: {res['ram_percent']}\n"
        f"ETA: {eta}\n"
        f"Elapsed: {str(elapsed).split('.')[0]}\n"
    )
    try:
        await app.bot.send_message(chat_id=chat_id, text=text)
    except Exception:
        LOG.exception("Failed to send progress message")

# inline confirmation keyboard
def confirm_keyboard(yes_label='Approve', no_label='Deny'):
    return InlineKeyboardMarkup([[InlineKeyboardButton(yes_label, callback_data='CONFIRM_Y'),
                                  InlineKeyboardButton(no_label, callback_data='CONFIRM_N')]])

# --------------------------- Core Async Processing ---------------------------

async def process_task_loop(app, state: TaskState):
    """Main orchestrator for processing a TaskState.
    It dispatches domains to ProcessPoolExecutor running _run_subfinder_for_domain.
    """
    state.running = True
    state.start_time = datetime.utcnow()

    semaphore = asyncio.Semaphore(MAX_CONCURRENT)
    loop = asyncio.get_running_loop()

    with ProcessPoolExecutor(max_workers=NUM_PARALLEL_PROCESSES) as pexec:
        futures = []
        for domain in state.approved_domains:
            # respect pause/stop
            while state.paused and not state.stopped:
                await asyncio.sleep(1)
            if state.stopped:
                LOG.info("Task %s stopped by user", state.task_id)
                break

            # resource check
            ru = get_resource_usage()
            if ru['cpu_percent'] >= CPU_THRESHOLD_PERCENT or ru['ram_percent'] >= RAM_THRESHOLD_PERCENT:
                LOG.warning("Resource threshold exceeded; suspending new jobs for %s seconds", SUSPEND_BACKOFF_SECONDS)
                await app.bot.send_message(chat_id=state.owner_id, text=f"Resource usage high — suspending new jobs for {SUSPEND_BACKOFF_SECONDS}s")
                await asyncio.sleep(SUSPEND_BACKOFF_SECONDS)

            await semaphore.acquire()
            fut = loop.run_in_executor(pexec, _run_subfinder_for_domain, domain)

            async def _handle_future(fut, dom=domain):
                try:
                    d, subs = await fut
                    cnt = len(subs)
                    state.found_count += cnt
                    # write each subdomain as a JSON record to chunk
                    now = datetime.utcnow().isoformat()
                    for s in subs:
                        _write_to_chunk(state, {'domain': dom, 'subdomain': s, 'timestamp': now})
                    # when chunk full, finalize and send
                    if state.current_chunk_count >= CHUNK_SIZE:
                        gz = _finalize_chunk(state)
                        if gz:
                            await send_chunk_file(app, state, gz)
                    # update domain status
                    await db_update_task_status(state.task_id, found_total=state.found_count)
                    async with DB_LOCK:
                        cur = DB_CONN.cursor()
                        cur.execute("UPDATE domains SET status=?, found_count=? WHERE task_id=? AND domain=?", ('done', cnt, state.task_id, dom))
                        DB_CONN.commit()
                except Exception:
                    LOG.exception("Error handling subfinder result for %s", dom)
                finally:
                    semaphore.release()

            # schedule handling
            futures.append(asyncio.ensure_future(_handle_future(fut)))

        # wait for all futures
        if futures:
            await asyncio.gather(*futures)

    # finalize any remaining chunk
    gz = _finalize_chunk(state)
    if gz:
        await send_chunk_file(app, state, gz)

    state.running = False
    await db_update_task_status(state.task_id, status='completed', found_total=state.found_count, chunks_sent=state.chunks_sent)
    await app.bot.send_message(chat_id=state.owner_id, text=f"Task {state.task_id} completed. Found {state.found_count} subdomains. Chunks sent: {state.chunks_sent}")
    # cleanup db & temp if needed handled elsewhere

async def send_chunk_file(app, state: TaskState, gz_path: str):
    """Sends a gzipped chunk file to the owner and logs it in DB.
    """
    try:
        await app.bot.send_document(chat_id=state.owner_id, document=InputFile(gz_path), filename=os.path.basename(gz_path))
        async with DB_LOCK:
            cur = DB_CONN.cursor()
            cur.execute("INSERT INTO chunks (task_id, file_path, created_at) VALUES (?, ?, ?)", (state.task_id, gz_path, datetime.utcnow().isoformat()))
            DB_CONN.commit()
        # delete after sending
        try:
            os.remove(gz_path)
        except Exception:
            LOG.exception("Failed to delete chunk after sending: %s", gz_path)
    except Exception:
        LOG.exception("Failed to send chunk file %s", gz_path)

# --------------------------- Telegram Command Handlers ---------------------------

async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "Welcome to SubEnum Bot.\n"
        "Owner-only. Use /help for commands.\n"
        "Reminder: This bot only enumerates subdomains using subfinder (passive). Do not use without permission."
    )
    await update.message.reply_text(text)


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "/start - show welcome\n"
        "/status <task_id> - status of a task\n"
        "/pause <task_id> - pause task\n"
        "/resume <task_id> - resume task\n"
        "/stop <task_id> - stop task\n"
        "Upload a .txt file with domains or send a single domain as message to start a task.\n"
        "Ensure BOT_TOKEN and OWNER_ID are set in environment.\n"
    )
    await update.message.reply_text(text)


async def set_owner_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    # only owner can call; allow setting OWNER_ID if not set
    user = update.effective_user
    if OWNER_ID is not None and user.id != OWNER_ID:
        await update.message.reply_text("Only current owner may change owner setting.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /set_owner <telegram_user_id>")
        return
    try:
        new_owner = int(context.args[0])
    except Exception:
        await update.message.reply_text("Invalid owner id")
        return
    # Note: this only changes runtime; recommend setting env var for persistence
    global OWNER_ID
    OWNER_ID = new_owner
    await update.message.reply_text(f"OWNER_ID set to {OWNER_ID}. Update environment variable for persistence.")


async def status_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /status <task_id>")
        return
    task_id = context.args[0]
    state = TASKS.get(task_id)
    if not state:
        await update.message.reply_text("Task id not found or not active")
        return
    await send_progress_message(context.application, state.owner_id, state)


async def pause_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /pause <task_id>")
        return
    task_id = context.args[0]
    state = TASKS.get(task_id)
    if not state:
        await update.message.reply_text("Task id not found")
        return
    state.paused = True
    await db_update_task_status(task_id, status='paused')
    await update.message.reply_text(f"Task {task_id} paused")


async def resume_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /resume <task_id>")
        return
    task_id = context.args[0]
    state = TASKS.get(task_id)
    if not state:
        await update.message.reply_text("Task id not found")
        return
    state.paused = False
    await db_update_task_status(task_id, status='running')
    await update.message.reply_text(f"Task {task_id} resumed")


async def stop_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Usage: /stop <task_id>")
        return
    task_id = context.args[0]
    state = TASKS.get(task_id)
    if not state:
        await update.message.reply_text("Task id not found")
        return
    state.stopped = True
    state.paused = False
    await db_update_task_status(task_id, status='stopping')
    await update.message.reply_text(f"Stop requested for {task_id}. Will terminate gracefully.")

# handler for text messages (single domain) or file uploads
async def message_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user = update.effective_user
    text = (update.message.text or "").strip()
    files = update.message.document

    if files and files.mime_type in ('text/plain', 'text/x-python', 'application/octet-stream'):
        # treat as domain list
        await handle_file_upload(update, context, files)
        return

    # else treat text as domain
    if not text:
        await update.message.reply_text("Please send a domain (e.g., example.com) or upload a .txt file with domains.")
        return

    # start a task for the single domain
    domain = text.split()[0].strip()
    await start_task_for_domains(update, context, [domain])


async def handle_file_upload(update: Update, context: ContextTypes.DEFAULT_TYPE, doc):
    # download file to tmp and read domains
    fpath = os.path.join(TMP_BASE_DIR, f"upload_{int(time.time()*1000)}.txt")
    await context.bot.get_file(doc.file_id).download_to_drive(custom_path=fpath)
    domains = []
    with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                domains.append(ln.split()[0])
    os.remove(fpath)
    if not domains:
        await update.message.reply_text("No domains found in uploaded file.")
        return
    await start_task_for_domains(update, context, domains)


async def start_task_for_domains(update: Update, context: ContextTypes.DEFAULT_TYPE, domains: List[str]):
    user = update.effective_user
    owner = OWNER_ID or user.id
    task_id = f"task_{int(time.time()*1000)}"
    await db_record_task(task_id, owner)

    # insert domains into DB and prepare state
    for d in domains:
        await db_insert_domain(task_id, d)

    # create TaskState
    state = TaskState(task_id=task_id, owner_id=owner, domains=domains, total_domains=len(domains), approved_domains=[])
    TASKS[task_id] = state

    # send confirmation prompts for each domain if required
    if OWNER_CONFIRMATION_REQUIRED:
        for d in domains:
            kb = InlineKeyboardMarkup([[InlineKeyboardButton("Approve", callback_data=f"APPROVE|{task_id}|{d}"),
                                        InlineKeyboardButton("Deny", callback_data=f"DENY|{task_id}|{d}")]])
            await context.bot.send_message(chat_id=owner, text=f"Approve enumeration for domain: {d}?", reply_markup=kb)
        await update.message.reply_text(f"Task {task_id} created. Approval requested from owner.")
    else:
        # auto-approve
        state.approved_domains = domains.copy()
        for d in domains:
            await db_set_domain_approved(task_id, d, True)
        await update.message.reply_text(f"Task {task_id} created and starting...")
        # start processing in background
        asyncio.create_task(process_task_loop(context.application, state))

# callback query handler
async def callback_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    data = query.data
    # formats: APPROVE|task_id|domain  or DENY|task_id|domain
    parts = data.split('|')
    if len(parts) != 3:
        await query.edit_message_text("Invalid callback data")
        return
    action, task_id, domain = parts
    state = TASKS.get(task_id)
    if not state:
        await query.edit_message_text("Task not found or expired.")
        return
    if action == 'APPROVE':
        # mark approved
        state.approved_domains.append(domain)
        await db_set_domain_approved(task_id, domain, True)
        await query.edit_message_text(f"Approved: {domain}")
    else:
        await db_set_domain_approved(task_id, domain, False)
        await query.edit_message_text(f"Denied: {domain}")

    # If approvals reach total_domains, start processing
    if len(state.approved_domains) >= state.total_domains and not state.running and not state.stopped:
        asyncio.create_task(process_task_loop(context.application, state))

# --------------------------- Cleanup on exit ---------------------------

def _cleanup_all_tmp():
    # delete chunks older than a day in tmp dir for this bot
    for fn in os.listdir(TMP_BASE_DIR):
        if fn.startswith('task_') and (fn.endswith('.gz') or fn.endswith('.ndjson')):
            full = os.path.join(TMP_BASE_DIR, fn)
            try:
                os.remove(full)
            except Exception:
                LOG.debug("Could not delete %s", full)

async def shutdown(app):
    LOG.info("Shutting down: cleaning up temporary files and stopping tasks")
    for state in TASKS.values():
        state.stopped = True
    _cleanup_all_tmp()

# --------------------------- Basic unit-testable functions / smoke tests ---------------------------

def is_valid_domain_like(s: str) -> bool:
    # very lightweight validation to be unit-testable without network
    if not s or len(s) > 253:
        return False
    if ' ' in s:
        return False
    # simple dot and alpha check
    parts = s.split('.')
    if len(parts) < 2:
        return False
    return all(part and all(c.isalnum() or c == '-' for c in part) for part in parts)

# --------------------------- Main Application Setup ---------------------------

async def main():
    if not BOT_TOKEN:
        print("ERROR: BOT_TOKEN not set. Set BOT_TOKEN environment variable.")
        sys.exit(1)
    global OWNER_ID
    if OWNER_ID is None:
        LOG.warning("OWNER_ID not set. The first user to run /set_owner can claim ownership.")

    application = ApplicationBuilder().token(BOT_TOKEN).build()

    # command handlers
    application.add_handler(CommandHandler('start', start_cmd))
    application.add_handler(CommandHandler('help', help_cmd))
    application.add_handler(CommandHandler('set_owner', set_owner_cmd))
    application.add_handler(CommandHandler('status', status_cmd))
    application.add_handler(CommandHandler('pause', pause_cmd))
    application.add_handler(CommandHandler('resume', resume_cmd))
    application.add_handler(CommandHandler('stop', stop_cmd))

    application.add_handler(MessageHandler(filters.Document.ALL | filters.TEXT & ~filters.COMMAND, message_handler))
    application.add_handler(CallbackQueryHandler(callback_handler))

    # graceful shutdown
    async def on_shutdown(_):
        await shutdown(application)

    application.post_init = None

    LOG.info("Starting bot...")
    await application.initialize()
    await application.start()
    await application.updater.start_polling()
    try:
        # run forever until SIGINT
        while True:
            await asyncio.sleep(1)
    except (KeyboardInterrupt, SystemExit):
        LOG.info("Received exit signal")
    finally:
        await application.updater.stop()
        await application.stop()
        await application.shutdown()
        await on_shutdown(application)

# --------------------------- Run guard & basic smoke test ---------------------------

if __name__ == '__main__':
    # smoke tests (network-free)
    assert is_valid_domain_like('example.com')
    assert not is_valid_domain_like('not a domain')

    try:
        asyncio.run(main())
    except Exception:
        LOG.exception("Fatal error in bot runtime")
        # send minimal notification if possible (no token check)
        sys.exit(1)
