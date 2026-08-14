# Bộ Sigma Rules – Nhóm 10

Các tệp trong thư mục này mô tả logic phát hiện cho chuỗi tấn công:
1. Upload webshell PHP
2. Thực thi lệnh qua webshell
3. Leo thang đặc quyền bằng sudo + find (GTFOBins)
4. Persistence bằng Cron
5. Tạo tài khoản local UID 0
6. Nén dữ liệu nhạy cảm
7. Xóa/chỉnh sửa log

Lưu ý:
- Sigma là định dạng detection trung lập SIEM; Wazuh không thực thi trực tiếp các tệp .yml.
- Các field như syscheck.path, url, user_agent, command_line và file_path cần được ánh xạ đúng với JSON event thực tế trong Wazuh.
- Hãy kiểm tra từng rule bằng Sigma CLI/pySigma và dùng log thật của nhóm để tinh chỉnh field mapping.
