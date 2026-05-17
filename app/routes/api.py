from flask import Blueprint, current_app, jsonify, request

from app import dos_service
from app.models import RequestLog, SecurityEvent

bp = Blueprint("api", __name__)


@bp.route("/health")
def health():
  return jsonify({"status": "ok", "service": "cloud-saas-monitor"})


@bp.route("/metrics", methods=["POST"])
def ingest_metrics():
  """API приёма метрик облачных ресурсов (SaaS)."""
  data = request.get_json(silent=True) or {}
  return jsonify(
    {
      "accepted": True,
      "cpu": data.get("cpu", 0),
      "memory": data.get("memory", 0),
    }
  )


@bp.route("/security/events")
def security_events():
  events = SecurityEvent.query.order_by(SecurityEvent.created_at.desc()).limit(50).all()
  return jsonify(
    [
      {
        "id": e.id,
        "type": e.event_type,
        "ip": e.client_ip,
        "details": e.details,
        "at": e.created_at.isoformat() if e.created_at else None,
      }
      for e in events
    ]
  )


@bp.route("/security/unblock", methods=["POST"])
def security_unblock():
  """Сброс блокировок в памяти (для разработки / после load_test)."""
  if not current_app.config.get("DOS_DEV_MODE"):
    return jsonify({"error": "disabled"}), 403
  cleared = dos_service.clear_blocks()
  return jsonify({"ok": True, "cleared": cleared})


@bp.route("/logs/recent")
def recent_logs():
  logs = RequestLog.query.order_by(RequestLog.created_at.desc()).limit(100).all()
  return jsonify(
    [
      {
        "ip": l.client_ip,
        "endpoint": l.endpoint,
        "code": l.response_code,
        "blocked": l.blocked,
        "reason": l.block_reason,
      }
      for l in logs
    ]
  )
