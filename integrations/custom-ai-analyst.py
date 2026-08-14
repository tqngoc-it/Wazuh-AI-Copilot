#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
import requests

# Model mặc định cho Gemini API
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
MIN_ALERT_LEVEL = int(os.getenv("AI_MIN_ALERT_LEVEL", "12"))
REQUEST_TIMEOUT_SECONDS = 30

WAZUH_BASE_DIR = Path("/var/ossec")
AI_LOG_FILE = WAZUH_BASE_DIR / "logs" / "ai_insights.log"

def redact_sensitive_data(text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    text = re.sub(r"Bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"(?i)\b(password|passwd|pwd|secret|token)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", text)
    return text

def build_prompt(alert: dict) -> str:
    rule = alert.get("rule", {}) or {}
    agent = alert.get("agent", {}) or {}
    mitre = rule.get("mitre", {}) or {}

    rule_id = str(rule.get("id", "N/A"))
    rule_level = rule.get("level", 0)
    rule_desc = str(rule.get("description", "N/A"))

    agent_name = str(agent.get("name", "N/A"))
    agent_ip = str(agent.get("ip", "N/A"))

    full_log = alert.get("full_log") or alert.get("data", {})
    sanitized_log = redact_sensitive_data(full_log)

    return f"""
Bạn là Senior SOC Analyst L3. Hãy phân tích cảnh báo an ninh mạng từ Wazuh SIEM sau đây và tạo báo cáo Triage ngắn gọn bằng tiếng Việt:

--- THÔNG TIN CẢNH BÁO ---
- Máy chủ: {agent_name} ({agent_ip})
- Rule ID: {rule_id} (Level {rule_level})
- Mô tả: {rule_desc}
- MITRE ATT&CK: ID={mitre.get('id', 'N/A')} | Tactic={mitre.get('tactic', 'N/A')}
- Full Log: {sanitized_log}

--- YÊU CẦU TRÌNH BÀY ---
## 1. Tóm tắt hành vi
(Viết 2-3 câu ngắn gọn)

## 2. Đánh giá rủi ro
- Severity: Critical / High / Medium / Low
- Confidence: High / Medium

## 3. Top 2 việc SOC Analyst cần làm ngay
1. 
2. 
"""

def analyze_with_gemini(api_key: str, alert: dict) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    
    # Dùng header x-goog-api-key chính chủ của Google để cân mọi loại Key (AQ... hay AIza...)
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key
    }
    
    payload = {
        "contents": [{"parts": [{"text": build_prompt(alert)}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900}
    }

    response = requests.post(url, headers=headers, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
    
    if response.status_code != 200:
        raise RuntimeError(f"Gemini API HTTP {response.status_code}: {response.text[:300]}")

    res_json = response.json()
    try:
        return res_json['candidates'][0]['content']['parts'][0]['text'].strip()
    except (KeyError, IndexError) as e:
        raise RuntimeError(f"Lỗi đọc JSON Gemini: {res_json}") from e

def write_report(alert: dict, analysis: str):
    rule_id = alert.get("rule", {}).get("id", "N/A")
    rule_level = alert.get("rule", {}).get("level", 0)
    agent_name = alert.get("agent", {}).get("name", "N/A")
    timestamp = datetime.now(timezone.utc).astimezone().isoformat()

    report = (
        f"\n================================================================================\n"
        f"[WAZUH AI THREAT INSIGHT - GEMINI]\n"
        f"Thời gian  : {timestamp}\n"
        f"Rule ID    : {rule_id} (Level {rule_level})\n"
        f"Agent      : {agent_name}\n"
        f"--------------------------------------------------------------------------------\n"
        f"{analysis}\n"
        f"================================================================================\n"
    )
    with AI_LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(report)

def main() -> int:
    if len(sys.argv) < 2:
        print("[LỖI] Cú pháp: custom-ai-analyst.py <alert_file> [api_key]")
        return 1

    alert_file_path = Path(sys.argv[1])
    api_key = sys.argv[2].strip() if len(sys.argv) > 2 else os.getenv("GEMINI_API_KEY", "").strip()

    if not api_key:
        print("[LỖI] Thiếu API Key!")
        return 1

    try:
        with alert_file_path.open("r", encoding="utf-8") as f:
            alert = json.load(f)
    except Exception as e:
        print(f"[LỖI] Không đọc được file alert JSON: {e}")
        return 1

    try:
        analysis = analyze_with_gemini(api_key, alert)
        write_report(alert, analysis)
        print("[THÀNH CÔNG] Gemini đã phân tích xong! Đã ghi log vào /var/ossec/logs/ai_insights.log")
        return 0
    except Exception as e:
        print(f"[THẤT BẠI] Lỗi: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main()) 
