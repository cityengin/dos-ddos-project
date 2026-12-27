# Hướng dẫn Demo DoS/DDoS — Bố cục 2 màn hình

Demo bằng **2 dashboard mở cạnh nhau**:

- **Màn trái — Victim Defense Console (`http://localhost:3000`)**: xem phát hiện theo thời gian thực.
- **Màn phải — Traffic Generator Console (`http://localhost:4000`)**: bấm nút phát tấn công.

Bấm nút bên phải → bên trái banner đổi màu, đồ thị vọt lên. Người xem thấy rõ nhân–quả.

---

## 0. Cần cài sẵn (chỉ 1 lần, máy mới)

Các công cụ tấn công (`hping3`, `ab`, `python3`, `scapy`) nằm **trong container** nên không phải cài trên máy. Chỉ cần:

```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-plugin nodejs npm
```

Thêm tài khoản vào nhóm `docker` (rồi **đăng xuất / đăng nhập lại** một lần):

```bash
sudo usermod -aG docker $USER
```

Cài thư viện cho dashboard (`express`, `ws`) — `attacker_dashboard` dùng chung `node_modules` này:

```bash
cd dashboard && npm install
```

Dựng lab lần đầu (tự build image có sẵn hping3/ab/python3/scapy):

```bash
sg docker -c 'docker compose up -d --build'
```

> Nếu gõ `docker ...` chạy được mà không báo lỗi quyền, thì bỏ phần `sg docker -c '...'`, gõ thẳng lệnh bên trong.

> **Model ML đã có sẵn trong repo** (`detection/window_model.joblib`), nên lệnh detector có cờ `--ml` chạy được ngay sau khi clone. Nếu vì lý do gì file này thiếu, cứ **bỏ cờ `--ml`** — detector vẫn chạy đầy đủ bằng luật, chỉ không có ô "Máy học".

---

## 1. Chuẩn bị trước buổi (khoảng 3 phút)

Mở **3 terminal** tại thư mục dự án.

**Terminal A — bật lab + xóa cờ chặn cũ:**

```bash
sg docker -c 'docker compose up -d'
```

```bash
sg docker -c 'docker exec detector rm -f /tmp/detector_block'
```

**Terminal B — Dashboard VICTIM (cổng 3000) kèm detector:**

```bash
sg docker -c "docker exec detector python3 -u /app/detector.py --stream --pps 40 --syn 25 --victim 172.30.0.10 --engine ebpf --ml /app/window_model.joblib | node dashboard/server.js --no-spawn"
```

> Lần đầu chạy, detector biên dịch chương trình eBPF mất ~5–10 giây mới có số liệu — bình thường.

**Terminal C — Dashboard ATTACKER (cổng 4000):**

```bash
cd attacker_dashboard && sg docker -c 'node server.js --port 4000'
```

Mở trình duyệt **2 tab, đặt cạnh nhau**:

- Trái: `http://localhost:3000`
- Phải: `http://localhost:4000`

Kiểm tra: màn trái hiện **detector Active**, web **UP 200**, trạng thái **BENIGN** (xanh).

---

## 2. Lúc demo (chỉ bấm nút)

1. **Baseline** — chỉ vào màn trái: xanh **BENIGN**, pps ≈ 0. "Đây là trạng thái bình thường."
2. Bên phải, để **Cường độ = Max**. Bấm lần lượt từng nút, quan sát màn trái, rồi **bấm Dừng (hoặc bấm lại nút đó)** trước khi sang nút tiếp theo:

   | Bấm nút (màn phải) | Màn trái hiện |
   |---|---|
   | **SYN DoS — 1 nguồn** | Cam `DoS · SYN Flood`, H(src)=0 (một nguồn áp đảo) |
   | **UDP DoS — 1 nguồn** | Cam `DoS · UDP Flood` |
   | **HTTP L7 DDoS — 6 nguồn** | Đỏ `DDoS · HTTP Flood`, nhiều nguồn, ack ≫ syn |
   | **DNS Amplification** | Cam `DoS · DNS Amplification`, traffic khuếch đại lớn |

3. **Nhấn mạnh:** ô trạng thái hiện **2 dòng** — `Luật ngưỡng` và `Máy học (Random Forest)` + độ tự tin. "Hai phương pháp độc lập cùng kết luận."
4. **Phòng thủ (để cuối, phần ấn tượng):** trên màn trái gạt công tắc **Phòng thủ eBPF/XDP → BẬT**, rồi bên phải bấm lại **HTTP L7 DDoS**. Traffic tấn công **sụp xuống**, web victim **vẫn UP 200**. "Phát hiện xong chặn được, mà không chặn vĩnh viễn (TTL tự hết)."

### DDoS giả mạo nguồn (ấn tượng nhất, nhưng cần lưu ý)

Ba nút **SYN spoof / UDP spoof / ICMP spoof** (6 nguồn) giả mạo hàng nghìn IP → `H(src)` cao, DDoS rõ nhất.

> ⚠️ **Chỉ bấm 3 nút này khi đã NGẮT INTERNET của máy.** Vì gói trả lời (SYN-ACK, ICMP) tới các IP giả có thể rò ra ngoài. Nếu không tiện ngắt mạng, dùng **HTTP L7 DDoS** làm đại diện DDoS — đã an toàn và vẫn ra kết quả DDoS chuẩn.

---

## 3. Dừng & dọn

- **Dừng tấn công ngay:** nút **Dừng tất cả** (góc trên màn phải).
- **Tắt demo:** `Ctrl+C` ở Terminal B và C, rồi:

```bash
sg docker -c 'docker compose down'
```

---

## 4. Ghi chú nhanh (phòng khi bị hỏi / gặp sự cố)

- **Không cần `sudo` lúc demo** — mọi thứ chạy qua nhóm `docker` (hoặc `sg docker -c`).
- **Máy học đôi khi báo lệch** (ví dụ SYN DoS → ML nói DDoS) vì có mô phỏng người dùng thật chạy nền làm số nguồn tăng. **Banner kết luận theo LUẬT luôn đúng**, và `H(src) = 0` cho thấy thực chất chỉ một nguồn. Muốn DoS hiện đúng 1 nguồn thì tắt "Users" (mô phỏng benign) trên màn trái.
- **Muốn lịch sử tấn công sạch** trước khi demo: `rm -f dashboard/data/attack_history.json` rồi mới bật Terminal B.
- **Live trục trặc:** mở `slides/slide.pdf` và ảnh trong `results/final/` làm dự phòng.
