# Nguồn đối chiếu log iOS

| Nguồn gốc | Dùng cho | Không suy diễn |
| --- | --- | --- |
| [Apple: lấy crash report và log thiết bị](https://developer.apple.com/documentation/xcode/diagnosing-issues-using-crash-reports-and-device-logs) | Báo cáo do thiết bị xuất, TestFlight, Xcode | Không phải mọi lần app thoát đều là kernel panic |
| [Apple: định dạng JSON .ips](https://developer.apple.com/documentation/xcode/interpreting-the-json-format-of-a-crash-report) · [Các trường trong crash report](https://developer.apple.com/documentation/xcode/examining-the-fields-in-a-crash-report) | Header, tiến trình, ngoại lệ, lý do kết thúc | Địa chỉ bộ nhớ và danh sách driver không tự chỉ ra linh kiện |
| [Apple: nguyên nhân crash thường gặp](https://developer.apple.com/documentation/xcode/identifying-the-cause-of-common-crashes) · [Watchdog](https://developer.apple.com/documentation/xcode/addressing-watchdog-terminations) · [EXC_RESOURCE](https://developer.apple.com/documentation/xcode/exc_resource) | Phân biệt app treo, tài nguyên và crash ứng dụng | Không gán cho bo mạch nếu chỉ có bằng chứng ở cấp ứng dụng |
| [Apple: JetsamEvent](https://developer.apple.com/documentation/xcode/identifying-high-memory-use-with-jetsam-event-reports) | Dùng trường `processes[].reason` để tìm tiến trình bị dừng; đối chiếu ngưỡng riêng, thiếu trang, giới hạn vnode, highwater và cache | `largestProcess` không chứng minh tiến trình đó bị dừng hoặc gây thiếu RAM |
| [Apple Open Source: XNU zone allocator (revision cố định)](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/zalloc.c#L4150-L4265) | Đối chiếu câu panic chính xác và phiên bản hệ điều hành | Đây là dấu vết bộ cấp phát kernel, không phải kiểm chứng RAM/NAND |
| [Apple: khởi động cưỡng bức](https://support.apple.com/guide/iphone/force-restart-iphone-iph8903c3ee6/ios) · [Apple: lịch sử linh kiện](https://support.apple.com/en-us/102658) | Đối chiếu thao tác qua nút và tình trạng hiển thị trong Cài đặt | Tài liệu không định nghĩa mã nội bộ `btn_rst`; nguồn xác nhận mẫu là chữ ký log đã quan sát. Thiếu dữ liệu không xác nhận linh kiện zin |
| [Apple: Profiles and Logs](https://developer.apple.com/feedback-assistant/profiles-and-logs/?platform=ios) · [MetricKit](https://developer.apple.com/documentation/metrickit) | Thêm đầu vào hiệu năng và sysdiagnose có chọn lọc; MetricKit cho chẩn đoán của app | Không dùng MetricKit như nguồn dump linh kiện hoặc log của toàn máy |

Giữ log thiết bị nguyên bản ở nơi riêng. Khi thêm luật, lưu kiểu báo cáo, chữ ký tối thiểu đã bỏ định danh, nguồn có thể kiểm tra, phiên bản/phạm vi áp dụng và bài thử dương/âm. Không đưa serial, mã sự cố thật, đường dẫn riêng, dữ liệu sysdiagnose hoặc log thô lên GitHub. Chỉ kết luận hỏng linh kiện nếu có bằng chứng độc lập đủ mạnh.

## Chi tiết chẩn đoán crash ứng dụng

- [Apple: thiếu framework](https://developer.apple.com/documentation/xcode/addressing-missing-framework-crashes) và [TN2435: nhúng framework](https://developer.apple.com/library/archive/technotes/tn2435/_index.html): chỉ dùng thông tin kết thúc của DYLD để phân biệt thiếu thư viện, sai kiến trúc và lỗi nạp khác.
- [Apple: quyền truy cập dữ liệu nhạy cảm](https://developer.apple.com/documentation/uikit/requesting-access-to-protected-resources): chỉ gắn lỗi thiếu mô tả quyền khi TCC ghi rõ thiếu mô tả; người dùng từ chối quyền không phải cùng lỗi.
- [Apple: EXC_GUARD](https://developer.apple.com/documentation/xcode/exc_guard) và [truy cập bộ nhớ](https://developer.apple.com/documentation/xcode/investigating-memory-access-crashes): phân biệt vi phạm tài nguyên tệp và các kiểu truy cập bộ nhớ; không suy ra hỏng phần cứng.
- [Apple: SIGKILL](https://developer.apple.com/documentation/xcode/sigkill) và [watchdog](https://developer.apple.com/documentation/xcode/addressing-watchdog-terminations): giải thích khóa tài nguyên khi chạy nền, nhiệt và app phản hồi quá chậm; phải đối chiếu namespace của báo cáo.
- [Apple: trường trạng thái của báo cáo .ips](https://developer.apple.com/documentation/xcode/interpreting-the-json-format-of-a-crash-report) và [Exception Note](https://developer.apple.com/documentation/xcode/examining-the-fields-in-a-crash-report): `isNonFatal` cho biết tiến trình không bị dừng; `isSimulated` không phải crash, dù iOS có thể yêu cầu thoát sau đó. Không tính hai loại này vào bộ lọc crash. Nếu đồng thời có dữ liệu kết thúc mâu thuẫn, giữ lại cả hai dấu hiệu và không kết luận app đã crash.

## Xác thực pin

- [Apple: pin iPhone và trạng thái không thể xác minh](https://support.apple.com/vi-vn/103269) và [Lịch sử linh kiện và dịch vụ](https://support.apple.com/vi-vn/102658): một lỗi liên lạc trong dữ liệu xác thực không xác nhận pin không chính hãng. Hiển thị mã lỗi riêng với cờ xác thực và thông tin sê-ri. Chỉ đối chiếu các mục mà Cài đặt cung cấp cho mẫu máy đó.
