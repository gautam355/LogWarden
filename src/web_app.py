"""FastAPI web server and REST API for Security Log Monitoring & Incident Analysis."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
import pandas as pd
from pydantic import BaseModel, Field

from src.detector import AnalysisResult, DetectionConfig, analyze_logs
from src.log_parser import parse_auth_log_lines
from src.report_generator import generate_markdown_report

_BASE_DIR = Path(__file__).resolve().parent.parent
_STATIC_DIR = Path(__file__).resolve().parent / "static"
_SAMPLE_LOG_PATH = _BASE_DIR / "data" / "sample_auth.log"

app = FastAPI(
    title="LogWarden — Security Log Monitoring & Incident Analysis",
    description="Parse Linux auth logs with Pandas, detect brute-force & anomalous access, and review incident evidence.",
    version="1.0.0",
)


class AnalyzeRequest(BaseModel):
    log_text: str = Field(..., min_length=1)
    log_source: str = "uploaded_auth.log"
    year: Optional[int] = 2026
    window_minutes: int = Field(default=5, ge=1, le=120)
    repeated_fail_threshold: int = Field(default=3, ge=1, le=100)
    brute_force_threshold: int = Field(default=5, ge=2, le=500)
    spray_user_threshold: int = Field(default=4, ge=2, le=100)
    business_hour_start: int = Field(default=8, ge=0, le=22)
    business_hour_end: int = Field(default=19, ge=1, le=24)
    trusted_ips: list[str] = Field(default_factory=list)


def _serialize_df_records(df: Any, time_cols: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    if df.empty:
        return []
    copy_df = df.copy()
    for col in time_cols:
        if col in copy_df.columns:
            copy_df[col] = copy_df[col].dt.strftime("%Y-%m-%d %H:%M:%S")
    for int_col in ("pid", "port"):
        if int_col in copy_df.columns:
            copy_df[int_col] = copy_df[int_col].apply(
                lambda v: int(v) if pd.notna(v) else None
            )
    copy_df = copy_df.astype(object).where(pd.notna(copy_df), None)
    return copy_df.to_dict(orient="records")


def _build_api_response(
    result: AnalysisResult, log_source: str, raw_log_text: str
) -> dict[str, Any]:
    return {
        "log_source": log_source,
        "raw_log_text": raw_log_text,
        "metrics": result.metrics,
        "incidents": [f.to_dict() for f in result.findings],
        "ip_summary": _serialize_df_records(
            result.ip_summary_df, time_cols=("first_seen", "last_seen")
        ),
        "user_summary": _serialize_df_records(
            result.user_summary_df, time_cols=("first_seen", "last_seen")
        ),
        "time_timeline": _serialize_df_records(
            result.time_bucket_df, time_cols=("time_bucket",)
        ),
        "hourly_summary": _serialize_df_records(result.hourly_summary_df),
        "parsed_events": _serialize_df_records(
            result.events_df.head(300), time_cols=("timestamp",)
        ),
        "markdown_report": generate_markdown_report(result, log_source=log_source),
    }


def _run_text_analysis(req: AnalyzeRequest) -> dict[str, Any]:
    if req.business_hour_start >= req.business_hour_end:
        raise HTTPException(
            status_code=400,
            detail="business_hour_start must be strictly less than business_hour_end",
        )
    config = DetectionConfig(
        window_minutes=req.window_minutes,
        repeated_fail_threshold=req.repeated_fail_threshold,
        brute_force_threshold=req.brute_force_threshold,
        spray_user_threshold=req.spray_user_threshold,
        business_hour_start=req.business_hour_start,
        business_hour_end=req.business_hour_end,
        trusted_ips=tuple(ip.strip() for ip in req.trusted_ips if ip.strip()),
    )
    events_df = parse_auth_log_lines(
        req.log_text.splitlines(), default_year=req.year
    )
    result = analyze_logs(events_df, config=config)
    return _build_api_response(result, log_source=req.log_source, raw_log_text=req.log_text)


@app.get("/")
def serve_dashboard() -> FileResponse:
    index_path = _STATIC_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(index_path)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/sample")
def analyze_sample_log() -> dict[str, Any]:
    if not _SAMPLE_LOG_PATH.is_file():
        raise HTTPException(status_code=404, detail="Sample log file not found")
    text = _SAMPLE_LOG_PATH.read_text(encoding="utf-8", errors="replace")
    return _run_text_analysis(
        AnalyzeRequest(log_text=text, log_source="data/sample_auth.log", year=2026)
    )


@app.post("/api/analyze")
def analyze_log_text(req: AnalyzeRequest) -> dict[str, Any]:
    return _run_text_analysis(req)


@app.post("/api/upload")
async def upload_and_analyze(
    file: UploadFile = File(...),
    year: int = Form(2026),
    window_minutes: int = Form(5),
    repeated_fail_threshold: int = Form(3),
    brute_force_threshold: int = Form(5),
    spray_user_threshold: int = Form(4),
    business_hour_start: int = Form(8),
    business_hour_end: int = Form(19),
    trusted_ips: str = Form(""),
) -> dict[str, Any]:
    raw_bytes = await file.read()
    text = raw_bytes.decode("utf-8", errors="replace")
    if not text.strip():
        raise HTTPException(status_code=400, detail="Uploaded log file is empty")
    ip_list = [ip.strip() for ip in trusted_ips.split(",") if ip.strip()]
    req = AnalyzeRequest(
        log_text=text,
        log_source=file.filename or "uploaded_auth.log",
        year=year,
        window_minutes=window_minutes,
        repeated_fail_threshold=repeated_fail_threshold,
        brute_force_threshold=brute_force_threshold,
        spray_user_threshold=spray_user_threshold,
        business_hour_start=business_hour_start,
        business_hour_end=business_hour_end,
        trusted_ips=ip_list,
    )
    return _run_text_analysis(req)


@app.post("/api/export/markdown")
def export_markdown_endpoint(req: AnalyzeRequest) -> PlainTextResponse:
    payload = _run_text_analysis(req)
    return PlainTextResponse(
        content=payload["markdown_report"],
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="incident_report.md"'},
    )


@app.post("/api/export/csv")
def export_ip_csv_endpoint(req: AnalyzeRequest) -> PlainTextResponse:
    if req.business_hour_start >= req.business_hour_end:
        raise HTTPException(
            status_code=400,
            detail="business_hour_start must be strictly less than business_hour_end",
        )
    config = DetectionConfig(
        window_minutes=req.window_minutes,
        repeated_fail_threshold=req.repeated_fail_threshold,
        brute_force_threshold=req.brute_force_threshold,
        spray_user_threshold=req.spray_user_threshold,
        business_hour_start=req.business_hour_start,
        business_hour_end=req.business_hour_end,
        trusted_ips=tuple(ip.strip() for ip in req.trusted_ips if ip.strip()),
    )
    events_df = parse_auth_log_lines(
        req.log_text.splitlines(), default_year=req.year
    )
    result = analyze_logs(events_df, config=config)
    csv_text = result.ip_summary_df.to_csv(index=False)
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="ip_summary.csv"'},
    )
