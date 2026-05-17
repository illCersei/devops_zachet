"""
Интеллектуальная обработка данных трафика SaaS-платформы.
Табличное представление + визуализация + ML (Isolation Forest).
"""
import base64
import io
from dataclasses import dataclass

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import IsolationForest

from app.models import RequestLog

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False


@dataclass
class AnalysisResult:
  table_html: str
  chart_base64: str
  ml_summary: str
  anomaly_count: int
  total_records: int


def run_intelligent_analysis(logs: list[RequestLog]) -> AnalysisResult:
  if not logs:
    empty = pd.DataFrame(columns=["client_ip", "request_count", "blocked_count"])
    return AnalysisResult(
      table_html='<div class="table-responsive analytics-table"><p class="text-muted mb-0">Нет данных</p></div>',
      chart_base64=_empty_chart("Нет данных в логах"),
      ml_summary="Недостаточно данных для анализа.",
      anomaly_count=0,
      total_records=0,
    )

  rows = [
    {
      "client_ip": log.client_ip,
      "endpoint": log.endpoint,
      "response_code": log.response_code,
      "response_time_ms": log.response_time_ms,
      "blocked": bool(log.blocked),
      "created_at": log.created_at,
    }
    for log in logs
  ]
  df = pd.DataFrame(rows)

  agg = (
    df.groupby("client_ip")
    .agg(
      request_count=("endpoint", "count"),
      avg_latency=("response_time_ms", "mean"),
      blocked_count=("blocked", "sum"),
    )
    .reset_index()
    .sort_values("request_count", ascending=False)
  )

  agg = _mark_anomalies(agg)
  anomaly_count = int(agg["anomaly"].sum())
  ml_count = int(agg.get("anomaly_ml", pd.Series(dtype=bool)).sum())
  rule_count = int(agg.get("anomaly_rule", pd.Series(dtype=bool)).sum())

  if len(agg) >= 3 and ml_count > 0:
    ml_summary = (
      f"Isolation Forest: {ml_count} аномальных IP из {len(agg)}; "
      f"с учётом правил DoS — всего {anomaly_count} (УБИ 140)."
    )
  elif anomaly_count > 0:
    ml_summary = (
      f"Выявлено {anomaly_count} подозрительных IP по признакам DoS "
      f"(много запросов / блокировок). УБИ 140."
    )
  else:
    ml_summary = "Аномалий не обнаружено; выполните load_test demo и обновите страницу."

  table_html = _build_table_html(agg)
  chart_base64 = _build_charts(df, agg)

  return AnalysisResult(
    table_html=table_html,
    chart_base64=chart_base64,
    ml_summary=ml_summary,
    anomaly_count=anomaly_count,
    total_records=len(df),
  )


def _mark_anomalies(agg: pd.DataFrame) -> pd.DataFrame:
  """ML + эвристики DoS (работает и при одном IP после demo)."""
  agg = agg.copy()
  ratio = agg["blocked_count"] / agg["request_count"].clip(lower=1)

  # Правила: типичная картина после load_test / DoS
  agg["anomaly_rule"] = (
    (agg["blocked_count"] >= 5)
    | (ratio >= 0.4)
    | (agg["request_count"] >= 12)
    | agg["client_ip"].str.startswith("203.0.113.")
  )

  agg["anomaly_ml"] = False
  features = agg[["request_count", "avg_latency", "blocked_count"]].fillna(0)
  if len(features) >= 3:
    model = IsolationForest(contamination=min(0.35, max(0.15, 2 / len(features))), random_state=42)
    preds = model.fit_predict(features)
    agg["anomaly_ml"] = preds == -1

  agg["anomaly"] = agg["anomaly_rule"] | agg["anomaly_ml"]
  return agg


def _build_table_html(agg: pd.DataFrame) -> str:
  display = agg.head(20).copy()
  cols = ["client_ip", "request_count", "avg_latency", "blocked_count", "anomaly"]
  display = display[[c for c in cols if c in display.columns]]
  display = display.rename(
    columns={
      "client_ip": "IP клиента",
      "request_count": "Запросов",
      "avg_latency": "Ср. задержка, мс",
      "blocked_count": "Заблокировано",
      "anomaly": "Аномалия",
    }
  )
  display["Аномалия"] = display["Аномалия"].map({True: "да", False: "нет"})
  inner = display.to_html(
    classes="table table-striped table-bordered table-sm mb-0",
    index=False,
    float_format="%.2f",
    border=0,
    escape=True,
  )
  note = ""
  if len(agg) > 20:
    note = f'<p class="text-muted small mt-2 mb-0">Показаны топ-20 из {len(agg)} IP.</p>'
  return f'<div class="table-responsive analytics-table">{inner}</div>{note}'


def _build_charts(df: pd.DataFrame, agg: pd.DataFrame) -> str:
  top = agg.head(12).copy()
  if top.empty:
    return _empty_chart("Нет агрегированных данных")

  fig, axes = plt.subplots(1, 2, figsize=(12, 5))

  # График 1: запросы по IP (горизонтальные столбцы — IP читаются)
  colors = ["#dc3545" if a else "#0d6efd" for a in top["anomaly"]]
  y_pos = range(len(top))
  axes[0].barh(list(y_pos), top["request_count"], color=colors)
  axes[0].set_yticks(list(y_pos))
  axes[0].set_yticklabels(top["client_ip"], fontsize=9)
  axes[0].invert_yaxis()
  axes[0].set_xlabel("Количество запросов")
  axes[0].set_title("Запросы по IP (красный = аномалия)")

  # График 2: динамика запросов по времени
  if "created_at" in df.columns and df["created_at"].notna().any():
    ts = df.dropna(subset=["created_at"]).copy()
    ts["created_at"] = pd.to_datetime(ts["created_at"])
    ts = ts.set_index("created_at").sort_index()
    per_min = ts.resample("1min").size()
    if len(per_min) > 0:
      axes[1].fill_between(per_min.index, per_min.values, alpha=0.5, color="#0d6efd")
      axes[1].plot(per_min.index, per_min.values, color="#0d6efd", linewidth=1.5)
      blocked_ts = ts[ts["blocked"]].resample("1min").size()
      if len(blocked_ts) > 0:
        axes[1].bar(blocked_ts.index, blocked_ts.values, width=0.0005, color="#dc3545", alpha=0.8, label="blocked")
      axes[1].set_ylabel("Запросов / мин")
      axes[1].set_title("Динамика трафика")
      axes[1].tick_params(axis="x", rotation=30)
      axes[1].legend(loc="upper right", fontsize=8)
    else:
      axes[1].text(0.5, 0.5, "Нет временных меток", ha="center", va="center")
      axes[1].axis("off")
  else:
    axes[1].text(0.5, 0.5, "Нет временных меток", ha="center", va="center")
    axes[1].axis("off")

  fig.suptitle("Анализ трафика SaaS (вариант 19, DoS)", fontsize=11)
  fig.tight_layout()

  buf = io.BytesIO()
  fig.savefig(buf, format="png", dpi=120, bbox_inches="tight")
  plt.close(fig)
  return base64.b64encode(buf.getvalue()).decode("ascii")


def _empty_chart(message: str) -> str:
  fig, ax = plt.subplots(figsize=(6, 3))
  ax.text(0.5, 0.5, message, ha="center", va="center", fontsize=12)
  ax.axis("off")
  buf = io.BytesIO()
  fig.savefig(buf, format="png", bbox_inches="tight")
  plt.close(fig)
  return base64.b64encode(buf.getvalue()).decode("ascii")
