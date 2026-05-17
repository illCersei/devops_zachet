from flask import Blueprint, render_template, session, redirect, url_for

from app.models import RequestLog
from app.services.intelligent_processing import run_intelligent_analysis

bp = Blueprint("analytics", __name__)


@bp.route("/")
def dashboard():
  if not session.get("user_id"):
    return redirect(url_for("main.login"))

  logs = RequestLog.query.order_by(RequestLog.created_at.desc()).limit(500).all()
  result = run_intelligent_analysis(logs)

  return render_template(
    "analytics.html",
    table_html=result.table_html,
    chart_base64=result.chart_base64,
    ml_summary=result.ml_summary,
    anomaly_count=result.anomaly_count,
    total_records=result.total_records,
  )
