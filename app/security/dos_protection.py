"""
Сервис безопасности: паттерн защиты от DoS (УБИ 140).
Двухуровневая защита: nginx (limit_req) + прикладной rate-limit.
"""
import ipaddress
import time
from collections import defaultdict
from threading import Lock

from flask import request

from app.extensions import db
from app.models import SecurityEvent


class DosProtectionService:
  """Контейнерный сервис безопасности от отказа в обслуживании."""

  def __init__(
    self,
    rate_limit: int,
    window_seconds: int,
    block_duration: int,
    max_body: int,
    whitelist_local: bool = True,
  ):
    self.rate_limit = rate_limit
    self.window_seconds = window_seconds
    self.block_duration = block_duration
    self.max_body = max_body
    self.whitelist_local = whitelist_local
    self._requests: dict[str, list[float]] = defaultdict(list)
    self._blocked: dict[str, float] = {}
    self._lock = Lock()

  def _client_ip(self) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
      return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"

  def _is_whitelisted(self, ip: str) -> bool:
    """Браузер с localhost — в белом списке. IP из load_test (203.0.113.x) — никогда."""
    if not self.whitelist_local:
      return False
    if ip.startswith("203.0.113."):
      return False
    if request.headers.get("X-Forwarded-For", "").strip():
      return False
    try:
      addr = ipaddress.ip_address(ip)
      return addr.is_loopback or addr.is_private
    except ValueError:
      return ip in ("localhost", "unknown")

  def clear_blocks(self) -> int:
    with self._lock:
      count = len(self._blocked)
      self._blocked.clear()
      self._requests.clear()
      return count

  def check_request(self) -> tuple[bool, str | None]:
    ip = self._client_ip()
    if self._is_whitelisted(ip):
      return True, None

    now = time.time()

    with self._lock:
      if ip in self._blocked and now < self._blocked[ip]:
        return False, "IP временно заблокирован (DoS)"

      if ip in self._blocked and now >= self._blocked[ip]:
        del self._blocked[ip]

      content_length = request.content_length or 0
      if content_length > self.max_body:
        self._register_event(ip, "oversized_body", f"size={content_length}")
        return False, "Превышен размер тела запроса"

      window_start = now - self.window_seconds
      self._requests[ip] = [t for t in self._requests[ip] if t > window_start]
      self._requests[ip].append(now)

      if len(self._requests[ip]) >= self.rate_limit:
        self._blocked[ip] = now + self.block_duration
        self._register_event(
          ip,
          "dos_blocked",
          f"requests={len(self._requests[ip])}/window={self.window_seconds}s",
        )
        return False, "Превышен лимит запросов (DoS)"

    return True, None

  def _register_event(self, ip: str, event_type: str, details: str) -> None:
    event = SecurityEvent(event_type=event_type, client_ip=ip, details=details)
    db.session.add(event)
    db.session.commit()

  def sanitize_input(self, value: str | None, max_len: int = 255) -> str:
    if not value:
      return ""
    cleaned = value.strip()[:max_len]
    return cleaned.replace("<", "&lt;").replace(">", "&gt;")
