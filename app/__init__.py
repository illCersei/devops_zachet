import time

from flask import Flask, g, request

from app.config import Config
from app.extensions import db
from app.models import RequestLog
from app.security.dos_protection import DosProtectionService

dos_service = None


def create_app(config_class=Config):
  global dos_service

  app = Flask(__name__)
  app.config.from_object(config_class)
  db.init_app(app)

  dos_service = DosProtectionService(
    rate_limit=app.config["DOS_RATE_LIMIT"],
    window_seconds=app.config["DOS_WINDOW_SECONDS"],
    block_duration=app.config["DOS_BLOCK_DURATION"],
    max_body=app.config["DOS_MAX_BODY_BYTES"],
    whitelist_local=app.config["DOS_WHITELIST_LOCAL"],
  )

  with app.app_context():
    db.create_all()

  @app.before_request
  def protect_and_log():
    g._start = time.perf_counter()

    if request.endpoint and request.endpoint.startswith("static"):
      return
    if request.path.startswith("/static/"):
      return

    allowed, reason = dos_service.check_request()
    g.blocked = not allowed
    g.block_reason = reason

    if not allowed:
      _log_request(429, g._start, blocked=True, block_reason=reason)
      if request.path.startswith("/api/"):
        from flask import jsonify

        return jsonify({"error": reason, "marker": "DOS_BLOCKED_140"}), 429
      from flask import flash, redirect, url_for

      flash(reason, "danger")
      return redirect(url_for("main.index"))

  @app.after_request
  def after(response):
    if request.endpoint and request.endpoint.startswith("static"):
      return response
    if getattr(g, "blocked", False):
      return response
    if request.endpoint:
      _log_request(response.status_code, getattr(g, "_start", time.perf_counter()))
    return response

  def _log_request(code, start, blocked=False, block_reason=None):
    elapsed = (time.perf_counter() - start) * 1000
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    if "," in ip:
      ip = ip.split(",")[0].strip()
    log = RequestLog(
      client_ip=ip,
      endpoint=request.path,
      method=request.method,
      response_code=code,
      response_time_ms=elapsed,
      blocked=blocked,
      block_reason=block_reason,
    )
    db.session.add(log)
    db.session.commit()

  from app.routes import main, api, analytics

  app.register_blueprint(main.bp)
  app.register_blueprint(api.bp, url_prefix="/api")
  app.register_blueprint(analytics.bp, url_prefix="/analytics")

  return app
