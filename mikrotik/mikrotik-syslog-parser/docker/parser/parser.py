#!/usr/bin/env python3
"""MikroTik syslog -> Telegram.

Принимает строки от rsyslog по TCP, классифицирует их и отправляет в Telegram.

Поддерживаемые форматы входящих строк (одна запись на строку):
  * JSON-шаблон rsyslog: {"host": "...", "severity": "...", "msg": "..."}  (рекомендуется)
  * RSYSLOG_TraditionalForwardFormat: <PRI>Mmm dd hh:mm:ss host msg

Особенности:
  * отправка в Telegram вынесена в отдельный поток с очередью — приём логов не блокируется;
  * ограничение частоты (token bucket) + обработка 429 / retry_after;
  * дедупликация: одинаковые события в окне DEDUP_WINDOW сворачиваются в одну сводку;
  * вся конфигурация — через переменные окружения.
"""

import json
import logging
import os
import queue
import re
import signal
import socketserver
import sys
import threading
import time
from dataclasses import dataclass
from typing import Optional

import requests

log = logging.getLogger("parser")

MAX_LINE = 8192                 # максимальная длина строки syslog, байт
TELEGRAM_MAX_TEXT = 4096        # лимит Telegram на длину сообщения
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
CRITICAL_SEVERITIES = frozenset({"emerg", "alert", "crit", "err"})


# --------------------------------------------------------------------------- config

def env_str(name: str, default: Optional[str] = None, required: bool = False) -> Optional[str]:
    value = os.getenv(name, "").strip()
    if not value:
        if required:
            sys.exit(f"environment variable {name} is required")
        return default
    return value


def env_int(name: str, default: Optional[int]) -> Optional[int]:
    value = env_str(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        sys.exit(f"environment variable {name} must be an integer, got {value!r}")


def env_bool(name: str, default: bool = False) -> bool:
    value = env_str(name)
    if value is None:
        return default
    return value.lower() in ("1", "true", "yes", "on")


def env_regex(name: str) -> Optional[re.Pattern]:
    value = env_str(name)
    if value is None:
        return None
    try:
        return re.compile(value, re.IGNORECASE)
    except re.error as exc:
        sys.exit(f"environment variable {name} is not a valid regex: {exc}")


@dataclass(frozen=True)
class Config:
    token: str
    chat_id: str
    proxy: Optional[str]
    topic_access: Optional[int]
    topic_security: Optional[int]
    topic_vpn: Optional[int]
    vpn_notify: bool
    ipsec_notify: bool
    listen_host: str
    listen_port: int
    rate_per_min: int
    dedup_window: int
    dedup_max_window: int
    ignore_re: Optional[re.Pattern]
    queue_size: int
    log_lines: bool
    api_url: str

    @classmethod
    def from_env(cls) -> "Config":
        # 0 или пусто = не указывать message_thread_id (обычный чат или топик General)
        def topic(name: str) -> Optional[int]:
            return env_int(name, None) or None

        cfg = cls(
            token=env_str("TG_TOKEN", required=True),
            chat_id=env_str("TG_CHAT_ID", required=True),
            proxy=env_str("TG_PROXY"),
            topic_access=topic("TG_TOPIC_ACCESS"),
            topic_security=topic("TG_TOPIC_SECURITY"),
            topic_vpn=topic("TG_TOPIC_VPN"),
            vpn_notify=env_bool("VPN_NOTIFY", True),
            ipsec_notify=env_bool("IPSEC_NOTIFY", False),
            listen_host=env_str("LISTEN_HOST", "0.0.0.0"),
            listen_port=env_int("LISTEN_PORT", 1514),
            rate_per_min=max(1, env_int("RATE_PER_MIN", 20)),
            dedup_window=max(0, env_int("DEDUP_WINDOW", 60)),
            dedup_max_window=max(0, env_int("DEDUP_MAX_WINDOW", 3600)),
            ignore_re=env_regex("IGNORE_REGEX"),
            queue_size=max(1, env_int("QUEUE_SIZE", 1000)),
            log_lines=env_bool("LOG_LINES", False),
            api_url=env_str("TG_API_URL", "https://api.telegram.org").rstrip("/"),
        )
        return cfg


# --------------------------------------------------------------------------- parsing

@dataclass(frozen=True)
class Event:
    host: str
    severity: Optional[str]
    msg: str
    tag: str = ""         # настоящий syslog-тег, напр. "<l2tp-0>:" — только для классификации


TRADITIONAL_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s"
    r"(?P<msg>.*)$"
)


def parse_line(line: str) -> Optional[Event]:
    line = line.strip()
    if not line:
        return None

    if line.startswith("{"):
        try:
            data = json.loads(line)
        except ValueError:
            pass
        else:
            if isinstance(data, dict):
                severity = str(data.get("severity") or "").lower() or None
                tag = str(data.get("tag") or "").strip()
                msg = str(data.get("msg") or "").strip()
                # Настоящий тег оканчивается на ":" ("<l2tp-0>:") — в текст не включаем,
                # но сохраняем для классификации. Иначе rsyslog ошибочно отрезал первое
                # слово сообщения — возвращаем его на место.
                if tag and not tag.endswith(":"):
                    msg = f"{tag} {msg}" if msg else tag
                    tag = ""
                return Event(host=str(data.get("host") or "?"), severity=severity, msg=msg, tag=tag)

    match = TRADITIONAL_RE.match(line)
    if match:
        pri = int(match["pri"])
        return Event(host=match["host"], severity=SEVERITIES[pri % 8], msg=match["msg"].strip())

    # неизвестный формат — классифицируем по тексту целиком
    return Event(host="?", severity=None, msg=line)


# --------------------------------------------------------------------------- classification

@dataclass(frozen=True)
class Rule:
    name: str
    channel: str          # "access" | "security" | "vpn"
    icon: str
    pattern: Optional[re.Pattern] = None
    # True: при дедупликации игнорировать IP, порты, числа и hex-идентификаторы,
    # чтобы "src address=10.0.0.1" и "src address=10.0.0.2" считались одним событием
    fuzzy: bool = False


# Учёт PPP-сессий (PPTP/L2TP/SSTP/OVPN), топик account:
#   "<user> logged in, <выданный IP> from <IP клиента>"
#   "<user> logged out, <секунд> <байт in> <байт out> <пакетов in> <пакетов out> from <IP клиента>"
# Отличие от входа администратора — запятая после in/out и отсутствие "user ... via".
VPN_RE = re.compile(
    r"(?P<user>\S+)\s+logged\s+(?P<action>in|out),\s*(?P<rest>.*?)\s+from\s+(?P<src>\S+)\s*$",
    re.IGNORECASE,
)

RULES = (
    Rule("vpn", "vpn", "🔌", VPN_RE),
    # неудачная авторизация PPP-клиента: "user vpn_user authentication failed"
    Rule("vpn_auth", "vpn", "⛔",
         re.compile(r"\buser\s+\S+\s+authentication\s+failed\b", re.IGNORECASE)),
    # прочие события VPN-серверов: "L2TP connection rejected ...", "<pptp-0>: terminating..."
    Rule("vpn_error", "vpn", "⚠️",
         re.compile(r"\b(?:l2tp|pptp|sstp|ovpn|pppoe)\b", re.IGNORECASE), fuzzy=True),
    # IPsec/IKE: по умолчанию не отправляются (IPSEC_NOTIFY=false), в файлах логов остаются.
    # Стоит после VPN-правил, чтобы "L2TP ... no IPsec encryption" ушло в VPN.
    Rule("ipsec", "ipsec", "🔒",
         re.compile(r"\bphase\s?[12]\b|\bph[12]\b|\bike2?\b|\bipsec\b|\bisakmp\b|\bSA\b"
                    r"|parsing packet failed|negotiation failed|\bproposal\b|\bpeer'?s? ID\b",
                    re.IGNORECASE), fuzzy=True),
    # вход/выход администратора: "user admin logged in from 10.0.0.2 via winbox"
    Rule("login", "access", "🔐",
         re.compile(r"\blogin failure for user\b|\buser\s+\S+\s+logged\s+(?:in|out)\b", re.IGNORECASE)),
    Rule("firewall", "security", "🛡",
         re.compile(r"\b(?:filter|nat|mangle|raw)\s+rule\s+(?:added|changed|removed|moved)\b", re.IGNORECASE)),
    Rule("account", "security", "👤",
         re.compile(r"\buser\s+\S+\s+(?:added|changed|removed)\b", re.IGNORECASE)),
)
CRITICAL_RULE = Rule("critical", "security", "🚨", fuzzy=True)

# для нечёткой дедупликации: что заменяется плейсхолдерами
_FUZZY_SUBS = (
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:\[\d+\]|:\d+)?"), "<ip>"),
    (re.compile(r"\b[0-9a-f]{8,}(?::[0-9a-f]{8,})*\b", re.IGNORECASE), "<id>"),
    (re.compile(r"\d+"), "<n>"),
)


def dedup_key(rule: Rule, event: Event) -> tuple:
    text = event.msg
    if rule.fuzzy:
        for pattern, repl in _FUZZY_SUBS:
            text = pattern.sub(repl, text)
    return (event.host, rule.name, text)
# используется только если severity неизвестна (формат строки не распознан)
CRITICAL_TEXT_RE = re.compile(r"\b(?:critical|error)\b", re.IGNORECASE)


def classify(event: Event) -> Optional[Rule]:
    text = f"{event.tag} {event.msg}" if event.tag else event.msg
    for rule in RULES:
        if rule.pattern.search(text):
            return rule
    if event.severity in CRITICAL_SEVERITIES:
        return CRITICAL_RULE
    if event.severity is None and CRITICAL_TEXT_RE.search(event.msg):
        return CRITICAL_RULE
    return None


def human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{value} B"


def human_duration(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    text = f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{days}д {text}" if days else text


def format_vpn(msg: str) -> str:
    match = VPN_RE.search(msg)
    if not match:
        return msg
    user, src = match["user"], match["src"]
    if match["action"].lower() == "in":
        return f"{user} подключился с {src}, выдан адрес {match['rest']}"

    stats = match["rest"].split()
    if len(stats) >= 3 and all(s.isdigit() for s in stats[:3]):
        duration, bytes_in, bytes_out = (int(s) for s in stats[:3])
        return (f"{user} отключился ({src}), сессия {human_duration(duration)}, "
                f"in {human_bytes(bytes_in)} / out {human_bytes(bytes_out)}")
    return f"{user} отключился ({src})"


def human_window(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds} с"
    if seconds < 3600:
        return f"{seconds // 60} мин"
    return f"{seconds // 3600} ч"


def format_event(rule: Rule, event: Event) -> str:
    head = f"{rule.icon} {event.host}"
    if rule.channel == "vpn":
        head += " · VPN"
    elif event.severity:
        head += f" · {event.severity}"
    body = format_vpn(event.msg) if rule.name == "vpn" else event.msg
    return f"{head}\n{body}"


@dataclass
class Summary:
    rule: Rule
    first: Event          # событие, которое было отправлено (или первое в окне)
    last: Event           # последнее подавленное
    suppressed: int
    variants: int         # сколько разных текстов среди подавленных (для fuzzy)
    window: int


def format_summary(s: Summary) -> str:
    head = f"{s.rule.icon} {s.first.host}"
    if s.rule.channel == "vpn":
        head += " · VPN"
    elif s.first.severity:
        head += f" · {s.first.severity}"
    head += f" · повторилось ещё {s.suppressed} раз за {human_window(s.window)}"
    if s.variants > 1:
        return f"{head}\n{s.last.msg}\n…и похожие: {s.variants} вариантов (IP/числа различаются)"
    body = format_vpn(s.last.msg) if s.rule.name == "vpn" else s.last.msg
    return f"{head}\n{body}"


# --------------------------------------------------------------------------- dedup

class Deduper:
    """Подавление повторов с растущим окном.

    Первое событие отправляется сразу. Повторы в окне считаются и по его окончании
    приходят одной сводкой; если повторы были — окно увеличивается в 4 раза
    (60 с → 4 мин → 16 мин → … → max_window). Окно без повторов — запись удаляется,
    и следующее такое событие снова отправится сразу.
    """

    MAX_VARIANTS = 1000   # ограничение памяти на подсчёт уникальных текстов

    def __init__(self, window: int, max_window: int):
        self.window = window
        self.max_window = max(window, max_window)
        self._lock = threading.Lock()
        self._entries: dict = {}

    def should_send(self, key, rule: Rule, event: Event, now: float) -> bool:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._entries[key] = {
                    "deadline": now + self.window, "window": self.window,
                    "rule": rule, "first": event, "last": event,
                    "suppressed": 0, "variants": set(),
                }
                return True
            entry["suppressed"] += 1
            entry["last"] = event
            if len(entry["variants"]) < self.MAX_VARIANTS:
                entry["variants"].add(event.msg)
            return False

    def pop_expired(self, now: Optional[float] = None) -> list:
        """Сводки по истёкшим окнам. now=None — закрыть все (при остановке)."""
        result = []
        with self._lock:
            for key in [k for k, e in self._entries.items() if now is None or e["deadline"] <= now]:
                entry = self._entries[key]
                if entry["suppressed"]:
                    result.append(Summary(entry["rule"], entry["first"], entry["last"],
                                          entry["suppressed"], len(entry["variants"]), entry["window"]))
                if now is None or not entry["suppressed"]:
                    del self._entries[key]
                    continue
                # повторы были — продолжаем подавлять с увеличенным окном
                entry["window"] = min(entry["window"] * 4, self.max_window)
                entry["deadline"] = now + entry["window"]
                entry["suppressed"] = 0
                entry["variants"] = set()
                entry["first"] = entry["last"]
        return result


# --------------------------------------------------------------------------- telegram

class TelegramSender:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.url = f"{cfg.api_url}/bot{cfg.token}/sendMessage"
        self.queue: "queue.Queue[tuple[str, Optional[int]]]" = queue.Queue(maxsize=cfg.queue_size)
        self.session = requests.Session()
        if cfg.proxy:
            self.session.proxies.update({"http": cfg.proxy, "https": cfg.proxy})

        self._stop = threading.Event()
        self._dropped = 0
        self._dropped_lock = threading.Lock()

        self._capacity = float(cfg.rate_per_min)
        self._tokens = self._capacity
        self._rate = cfg.rate_per_min / 60.0
        self._last = time.monotonic()

    # вызывается из потоков приёма
    def submit(self, text: str, topic: Optional[int]) -> None:
        try:
            self.queue.put_nowait((text, topic))
        except queue.Full:
            with self._dropped_lock:
                self._dropped += 1
            log.warning("telegram queue is full, message dropped")

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not (self._stop.is_set() and self.queue.empty()):
            try:
                text, topic = self.queue.get(timeout=1)
            except queue.Empty:
                self._report_dropped()
                continue
            self._wait_token()
            self._send(text, topic)
            self._report_dropped()

    def _wait_token(self) -> None:
        while True:
            now = time.monotonic()
            self._tokens = min(self._capacity, self._tokens + (now - self._last) * self._rate)
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return
            time.sleep((1 - self._tokens) / self._rate)

    def _report_dropped(self) -> None:
        if not self.queue.empty():
            return
        with self._dropped_lock:
            dropped, self._dropped = self._dropped, 0
        if dropped:
            self._wait_token()
            self._send(f"⚠️ Очередь переполнена: потеряно {dropped} сообщений, см. логи на сервере",
                       self.cfg.topic_security)

    def _send(self, text: str, topic: Optional[int]) -> bool:
        payload = {
            "chat_id": self.cfg.chat_id,
            "text": text[:TELEGRAM_MAX_TEXT],
            "disable_web_page_preview": True,
        }
        if topic:
            payload["message_thread_id"] = topic

        for attempt in range(1, 4):
            try:
                resp = self.session.post(self.url, json=payload, timeout=10)
            except requests.RequestException as exc:
                log.warning("telegram request failed (attempt %d): %s", attempt, exc)
                time.sleep(2 ** attempt)
                continue

            if resp.ok:
                log.debug("telegram: sent")
                return True

            if resp.status_code == 429:
                try:
                    retry_after = int(resp.json()["parameters"]["retry_after"])
                except (ValueError, KeyError, TypeError):
                    retry_after = 5
                log.warning("telegram rate limit, retry after %d s", retry_after)
                time.sleep(retry_after + 1)
                continue

            if resp.status_code >= 500:
                log.warning("telegram server error %d (attempt %d)", resp.status_code, attempt)
                time.sleep(2 ** attempt)
                continue

            # 4xx (кроме 429) — повтор не поможет: неверный токен, chat_id, thread_id и т.п.
            log.error("telegram rejected message: %d %s", resp.status_code, resp.text[:300])
            return False

        log.error("telegram: giving up after retries, message lost: %s", text[:200])
        return False


# --------------------------------------------------------------------------- app

class App:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.sender = TelegramSender(cfg)
        self.deduper = Deduper(cfg.dedup_window, cfg.dedup_max_window) if cfg.dedup_window > 0 else None

    def topic_for(self, rule: Rule) -> Optional[int]:
        # ipsec (при IPSEC_NOTIFY=true) и всё остальное — в security
        return {
            "access": self.cfg.topic_access,
            "vpn": self.cfg.topic_vpn,
        }.get(rule.channel, self.cfg.topic_security)

    def handle_line(self, line: str) -> None:
        if self.cfg.log_lines:
            log.info("LOG: %s", line)

        event = parse_line(line)
        if event is None:
            return
        if self.cfg.ignore_re and self.cfg.ignore_re.search(event.msg):
            log.debug("ignored by IGNORE_REGEX: %s", event.msg)
            return
        rule = classify(event)
        if rule is None:
            return
        if rule.channel == "vpn" and not self.cfg.vpn_notify:
            log.debug("vpn event skipped (VPN_NOTIFY=false): %s", event.msg)
            return
        if rule.channel == "ipsec" and not self.cfg.ipsec_notify:
            log.debug("ipsec event skipped (IPSEC_NOTIFY=false): %s", event.msg)
            return

        key = dedup_key(rule, event)
        if self.deduper is None or self.deduper.should_send(key, rule, event, time.monotonic()):
            log.info("alert [%s] %s: %s", rule.name, event.host, event.msg)
            self.sender.submit(format_event(rule, event), self.topic_for(rule))

    def flush(self, now: Optional[float] = None) -> None:
        if self.deduper is None:
            return
        for summary in self.deduper.pop_expired(now):
            log.info("summary [%s] %s: +%d", summary.rule.name, summary.first.host, summary.suppressed)
            self.sender.submit(format_summary(summary), self.topic_for(summary.rule))

    def flush_loop(self, stop: threading.Event) -> None:
        while not stop.wait(5):
            self.flush(time.monotonic())


# --------------------------------------------------------------------------- tcp server

class SyslogHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        app: App = self.server.app  # type: ignore[attr-defined]
        # healthcheck из контейнера подключается с localhost каждые 30 с — не шумим
        level = logging.DEBUG if self.client_address[0] == "127.0.0.1" else logging.INFO
        log.log(level, "connection from %s:%s", *self.client_address)
        try:
            while True:
                raw = self.rfile.readline(MAX_LINE)
                if not raw:
                    break
                if len(raw) >= MAX_LINE and not raw.endswith(b"\n"):
                    # слишком длинная строка: обрабатываем начало, остаток пропускаем
                    log.warning("line longer than %d bytes, truncated", MAX_LINE)
                    while True:
                        rest = self.rfile.readline(MAX_LINE)
                        if not rest or rest.endswith(b"\n"):
                            break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                try:
                    app.handle_line(line)
                except Exception:
                    log.exception("failed to handle line: %r", line[:200])
        except OSError as exc:
            log.warning("connection error from %s:%s: %s", *self.client_address, exc)
        finally:
            log.log(level, "connection closed %s:%s", *self.client_address)


class SyslogServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# --------------------------------------------------------------------------- main

def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )
    cfg = Config.from_env()
    app = App(cfg)

    stop = threading.Event()
    sender_thread = threading.Thread(target=app.sender.run, name="telegram", daemon=True)
    flush_thread = threading.Thread(target=app.flush_loop, args=(stop,), name="flush", daemon=True)
    sender_thread.start()
    flush_thread.start()

    server = SyslogServer((cfg.listen_host, cfg.listen_port), SyslogHandler)
    server.app = app  # type: ignore[attr-defined]

    def on_signal(signum, _frame):
        log.info("got signal %d, shutting down", signum)
        # shutdown() блокируется до выхода из serve_forever, поэтому из другого потока
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    log.info("parser listening on %s:%d (rate %d/min, dedup %d s)",
             cfg.listen_host, cfg.listen_port, cfg.rate_per_min, cfg.dedup_window)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        stop.set()
        app.flush()            # отправить сводки по незакрытым окнам
        app.sender.stop()
        sender_thread.join(timeout=8)
        log.info("stopped")


if __name__ == "__main__":
    main()
