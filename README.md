# ShopLQ - Shop bán tài khoản Liên Quân

Chức năng: đăng ký/đăng nhập, ví nạp tiền (10.000đ - 5.000.000đ), mua acc tự chọn (có ảnh demo) và acc random theo gói, lịch sử mua (xem tài khoản/mật khẩu), trang admin (người dùng, tài khoản, duyệt nạp tiền).

## 1. Yêu cầu
- Một VPS Linux (Ubuntu) hoặc hosting hỗ trợ Node.js, có tên miền (nên bật HTTPS).
- Node.js từ bản 20.6 trở lên.

## 2. Cài đặt
```bash
unzip shoplq.zip && cd shoplq
npm install
cp .env.example .env
nano .env
```
Trong `.env` cần điền:
- `JWT_SECRET` và `ENC_KEY`: mỗi cái là chuỗi ngẫu nhiên dài. Tạo bằng lệnh
  `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
  **Sao lưu `ENC_KEY` cẩn thận: mất khóa này là không đọc lại được mật khẩu game trong database.**
- `ADMIN_USER`, `ADMIN_PASS` (từ 8 ký tự): tài khoản admin tạo ở lần chạy đầu.
- `BANK_NAME`, `BANK_NUMBER`, `BANK_HOLDER`: thông tin ngân hàng hiện cho khách.

## 3. Chạy
```bash
npm run dev   # chạy trên máy, đọc cấu hình từ file .env
npm start     # chạy trên server (Render, VPS), đọc biến môi trường có sẵn
```
Mở `http://localhost:3000` (shop) và `http://localhost:3000/admin` (quản trị).

Để chạy lâu dài trên VPS, dùng PM2 và Nginx:
```bash
npm i -g pm2
pm2 start npm --name shoplq -- start
pm2 save && pm2 startup
```
Nginx làm reverse proxy về cổng 3000 và bật HTTPS bằng certbot. Đặt `NODE_ENV=production` (cookie đăng nhập chỉ gửi qua HTTPS).

## 4. Tự động cộng tiền (SePay)
1. Đăng ký SePay, liên kết tài khoản ngân hàng nhận tiền.
2. Tạo webhook: URL `https://tenmiencuaban.com/api/webhook/sepay`, kiểu xác thực **API Key**, đặt cùng giá trị với `SEPAY_API_KEY` trong `.env`.
3. Khách chuyển khoản với nội dung chứa mã `NAP<số>` (trang nạp tiền hiển thị sẵn). Khi SePay báo có tiền, hệ thống tự cộng đúng số tiền thực nhận.
4. Không dùng SePay thì vào admin, mục **Nạp tiền** để duyệt tay sau khi kiểm tra tiền đã về.

Hãy đối chiếu định dạng webhook với tài liệu SePay mới nhất, vì nhà cung cấp có thể đổi.

## 5. Sao lưu
Định kỳ sao lưu thư mục `data/` (database), `uploads/` (ảnh demo) và file `.env`.

## 6. Cấu trúc
- `server.js`: toàn bộ backend (API, SQLite, xác thực, mua hàng, webhook, admin).
- `public/index.html`: trang shop. `public/admin.html`: trang quản trị.
- Gói random và giá nằm trong bảng `tiers` của database (4 gói mặc định, tạo tự động).

## Lưu ý an toàn
- Mật khẩu người dùng băm bằng bcrypt; mật khẩu game mã hóa AES-256-GCM trong database.
- Mua hàng chạy trong một giao dịch database: trừ tiền, đánh dấu đã bán và tạo đơn cùng lúc, tránh bán trùng hay mua khi không đủ tiền.
- Bản này chưa có: quên mật khẩu, 2FA cho admin, chặn spam đăng ký theo thiết bị. Nên chạy sau HTTPS và dùng mật khẩu admin thật dài.
- Nhiều nhà phát hành game cấm mua bán tài khoản. Bạn tự chịu trách nhiệm về điều khoản và pháp lý.

## Chạy thử trên Render (miễn phí, chỉ để trải nghiệm)
Repo đã có `render.yaml`. Trên Render chọn New > Blueprint, trỏ tới repo GitHub, điền `ADMIN_PASS` và thông tin ngân hàng khi được hỏi.
Gói miễn phí không lưu dữ liệu lâu dài: database và ảnh bị xóa khi dịch vụ ngủ, khởi động lại hoặc deploy lại. Chỉ dùng để xem thử.
