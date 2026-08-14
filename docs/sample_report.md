================================================================================
[WAZUH AI THREAT INSIGHT - GEMINI]
Thời gian  : 2026-07-28T14:09:35.656516+07:00
Rule ID    : 100107 (Level 14)
Agent      : ip-172-31-40-184
--------------------------------------------------------------------------------
## 1. Tóm tắt hành vi
Cảnh báo mức độ cao ghi nhận hành vi bất thường trên máy chủ `ip-172-31-40-184`. Hệ thống phát hiện nỗ lực thực thi câu lệnh có nguy cơ xâm nhập hoặc sửa đổi trái phép tệp hệ thống quan trọng từ một tiến trình không xác định.

## 2. Đánh giá rủi ro
- Severity: High
- Confidence: High

## 3. Top 2 việc SOC Analyst cần làm ngay
1. Rà soát danh sách tiến trình đang chạy (`ps aux`) và các kết nối mạng active (`ss -tulpn`) trên Agent `ip-172-31-40-184`.
2. Truy vết file log thực thi gốc trong Wazuh (`alerts.json`) để xác định chính xác User ID và Parent Process ID tạo ra sự kiện này.
================================================================================