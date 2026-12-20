# Thông tin nguồn gốc mã nguồn

## 1. Dự án gốc

DockSec được kế thừa từ dự án mã nguồn mở:

- **Tác giả:** CarterPerez-dev
- **Repository:** https://github.com/CarterPerez-dev/Cybersecurity-Projects
- **Thư mục mã nguồn:** `PROJECTS/intermediate/docker-security-audit`
- **Upstream commit:** `f34a6c17ac84bca8cb515e979d7080bc8851e565`
- **Ngày commit upstream:** 12/11/2026
- **Go module:** `github.com/CarterPerez-dev/docksec`

## 2. Baseline của đồ án

Mã nguồn ban đầu được trích xuất trực tiếp từ upstream commit nêu trên, không chỉnh sửa nội dung.

- **Repository đồ án:** `docksec-thesis`
- **Baseline commit:** `9abaedcb9b665dbf2f86e0669f5d95bf362b80e6`
- **Commit message:** `baseline: import original DockSec source`
- **Số lượng file:** 61

Commit này được sử dụng làm mốc đối chiếu để xác định những thay đổi do đồ án thực hiện.

## 3. Giấy phép và bản quyền

Mã nguồn kế thừa được phân phối theo GNU Affero General Public License v3.0 (AGPL-3.0).

File `LICENSE` được giữ nguyên từ dự án gốc. Các thông báo bản quyền và ghi nhận tác giả gốc trong mã nguồn được bảo toàn.

Các phần mã nguồn được sửa đổi hoặc bổ sung trong quá trình thực hiện đồ án sẽ được ghi nhận thông qua lịch sử commit và thông báo sửa đổi phù hợp với giấy phép.

## 4. Phạm vi phát triển

Đồ án tập trung nghiên cứu, đánh giá và cải tiến công cụ DockSec, bao gồm:

- Khảo sát và đánh giá chức năng của phiên bản gốc.
- Bổ sung khả năng kiểm tra cấu hình bảo mật Docker.
- Nghiên cứu và bổ sung các kiểm tra liên quan đến Docker Authorization Plugin.
- Bổ sung khả năng nhận diện các điều kiện phiên bản có khả năng bị ảnh hưởng bởi một số lỗ hổng bảo mật Docker.
- Kiểm thử và đánh giá kết quả trước và sau khi cải tiến.

Các thay đổi cụ thể được thể hiện trong lịch sử commit của repository.
