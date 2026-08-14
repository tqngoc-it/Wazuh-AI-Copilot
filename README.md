# Wazuh AI Copilot: Automated Threat Triage and Detection Engineering System

## Tóm tắt dự án (Abstract)

Dự án phát triển một hệ thống tích hợp tự động hóa quy trình phân tích và phản ứng sự cố an ninh mạng (Incident Triage & Response) trong trung tâm điều hành an ninh mạng (SOC). Giải pháp kết hợp nền tảng giám sát an ninh Wazuh SIEM, quy chuẩn phát hiện xâm nhập Sigma Rule, khung tham chiếu chiến thuật MITRE ATT&CK và mô hình ngôn ngữ lớn Google Gemini. 

Hệ thống giải quyết bài toán quá tải cảnh báo (Alert Fatigue) của các chuyên viên phân tích L1/L2 bằng cách tự động làm giàu ngữ cảnh (Alert Enrichment), khử dữ liệu nhạy cảm (Data Redaction) và đưa ra đánh giá rủi ro cùng khuyến nghị xử lý tức thì theo tiêu chuẩn Senior SOC Analyst L3.

---

## Kiến trúc hệ thống và Luồng dữ liệu (System Architecture)

Luồng xử lý sự cố an ninh diễn ra theo quy trình khép kín:

```text
+-----------------------+
|  Host Logs & Telemetry|
+-----------+-----------+
            |
            v
+-----------+-----------+       +-------------------------+
|      Wazuh Agent      | ----> |      Wazuh Manager      |
+-----------------------+       |   (Engine & Analysis)   |
                                +------------+------------+
                                             |
                                             v (Khớp local_rules.xml / Alert Level >= 12)
                                +------------+------------+
                                |  custom-ai-analyst.py   |
                                | (Sensitive Redaction)   |
                                +------------+------------+
                                             |
                                             v (REST API / HTTPS)
                                +------------+------------+
                                |   Google Gemini API     |
                                |  (Threat Intelligence)  |
                                +------------+------------+
                                             |
                                             v (Structured Report)
                                +------------+------------+
                                |     ai_insights.log     |
                                +-------------------------+