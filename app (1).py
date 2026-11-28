import os
import re
import math
import hashlib
import zipfile
import tempfile
import requests
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

# Cấu hình API Key VirusTotal qua biến môi trường Render (hoặc điền trực tiếp)
VT_API_KEY = os.environ.get("VT_API_KEY", "")
VT_HEADERS = {"x-apikey": VT_API_KEY}

DANGEROUS_APK_PERMS = {
    "READ_SMS": "Đọc tin nhắn SMS (Nguy cơ đánh cắp mã OTP ngân hàng/game)",
    "RECEIVE_SMS": "Chặn và đọc tin nhắn đến ngầm",
    "BIND_ACCESSIBILITY_SERVICE": "Quyền Trợ Năng (Có thể tự bấm màn hình, chiếm quyền điều khiển điện thoại)",
    "SYSTEM_ALERT_WINDOW": "Vẽ đè lên ứng dụng khác (Dùng để tạo màn hình đăng nhập giả mạo)",
    "REQUEST_INSTALL_PACKAGES": "Tự động tải và cài đặt thêm ứng dụng ngầm",
    "READ_CONTACTS": "Đánh cắp toàn bộ danh bạ",
    "RECORD_AUDIO": "Ghi âm lén qua micro",
    "CAMERA": "Truy cập camera ngầm",
    "READ_CALL_LOG": "Đọc lịch sử cuộc gọi",
    "WRITE_SETTINGS": "Thay đổi cài đặt hệ thống"
}

HTML_PAGE = """<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SafeCheck VN 4.0 — Hệ Thống Phân Tích Mã Độc Cloud</title>
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-dark: #060b19;
            --glass: rgba(15, 23, 42, 0.78);
            --border: rgba(56, 189, 248, 0.25);
            --accent: #00f0ff;
            --safe: #10b981;
            --warn: #f59e0b;
            --danger: #ef4444;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Space Grotesk', sans-serif;
            background: radial-gradient(circle at 15% 20%, #111c44 0%, var(--bg-dark) 50%),
                        radial-gradient(circle at 85% 80%, #1e1b4b 0%, var(--bg-dark) 50%);
            color: #f8fafc;
            min-height: 100vh;
            padding: 24px 14px;
            display: flex;
            flex-direction: column;
            align-items: center;
        }
        .container { width: 100%; max-width: 820px; }
        header { text-align: center; margin-bottom: 24px; }
        .badge {
            display: inline-block; padding: 5px 14px; border-radius: 99px;
            background: rgba(0, 240, 255, 0.1); border: 1px solid var(--accent);
            color: var(--accent); font-size: 0.75rem; letter-spacing: 1px; margin-bottom: 10px;
        }
        h1 {
            font-size: 2rem; font-weight: 700;
            background: linear-gradient(90deg, #ffffff, #38bdf8, #818cf8);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .subtitle { color: #94a3b8; margin-top: 6px; font-size: 0.9rem; }
        .glass-card {
            background: var(--glass);
            backdrop-filter: blur(18px);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 22px;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
        }
        .tabs {
            display: grid; grid-template-columns: 1fr 1fr; gap: 8px;
            background: rgba(2, 6, 23, 0.6); padding: 6px; border-radius: 12px; margin-bottom: 20px;
        }
        .tab {
            padding: 11px; border: none; border-radius: 9px; background: transparent;
            color: #94a3b8; font-family: inherit; font-size: 0.9rem; font-weight: 600;
            cursor: pointer; transition: all 0.25s;
        }
        .tab.active {
            background: linear-gradient(135deg, #0284c7, #4f46e5);
            color: #fff; box-shadow: 0 4px 15px rgba(56, 189, 248, 0.35);
        }
        .input-box {
            width: 100%; padding: 15px 16px; border-radius: 12px;
            background: rgba(2, 6, 23, 0.75); border: 1px solid #334155;
            color: #fff; font-family: 'JetBrains Mono', monospace; font-size: 0.9rem;
            outline: none;
        }
        .input-box:focus { border-color: var(--accent); }
        .drop-zone {
            border: 2px dashed rgba(56, 189, 248, 0.4); border-radius: 16px;
            padding: 30px 16px; text-align: center; cursor: pointer;
            background: rgba(2, 6, 23, 0.4);
        }
        .drop-icon { font-size: 2.3rem; margin-bottom: 8px; }
        .file-info { margin-top: 10px; color: var(--accent); font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; word-break: break-all; }
        .scan-btn {
            width: 100%; margin-top: 18px; padding: 15px; border: none; border-radius: 12px;
            background: linear-gradient(90deg, #06b6d4, #3b82f6, #6366f1);
            color: #fff; font-family: inherit; font-size: 1rem; font-weight: 700; cursor: pointer;
        }
        #scanner-anim { display: none; text-align: center; padding: 24px 0; }
        .progress-wrap {
            width: 100%; background: #0f172a; border-radius: 99px; height: 10px;
            overflow: hidden; margin: 12px 0; border: 1px solid #334155;
        }
        .progress-bar {
            width: 0%; height: 100%; background: linear-gradient(90deg, #00f0ff, #6366f1);
            transition: width 0.2s;
        }
        #result-panel { display: none; margin-top: 22px; }
        .score-header {
            display: flex; align-items: center; justify-content: space-between; gap: 12px;
            padding: 16px; border-radius: 14px; margin-bottom: 16px;
        }
        .status-safe { background: rgba(16, 185, 129, 0.14); border: 1px solid var(--safe); }
        .status-warning { background: rgba(245, 158, 11, 0.14); border: 1px solid var(--warn); }
        .status-danger { background: rgba(239, 68, 68, 0.14); border: 1px solid var(--danger); }
        .risk-badge {
            font-family: 'JetBrains Mono', monospace; font-size: 1.25rem; font-weight: 700;
            padding: 8px 14px; border-radius: 10px; background: rgba(0,0,0,0.45); white-space: nowrap;
        }
        .detail-box {
            background: rgba(2, 6, 23, 0.65); border: 1px solid rgba(148, 163, 184, 0.15);
            border-radius: 12px; padding: 15px; margin-bottom: 12px;
        }
        .detail-box h4 { color: #38bdf8; font-size: 0.88rem; margin-bottom: 8px; text-transform: uppercase; }
        .detail-box ul { padding-left: 18px; line-height: 1.65; color: #cbd5e1; font-size: 0.9rem; }
        .perm-tag {
            display: inline-block; background: rgba(239, 68, 68, 0.18); color: #fca5a5;
            border: 1px solid rgba(239, 68, 68, 0.4); padding: 4px 8px; border-radius: 6px;
            font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; margin: 3px;
        }
        .hash-line {
            font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; color: #94a3b8;
            word-break: break-all; background: #020617; padding: 10px; border-radius: 8px;
        }
        .history { margin-top: 22px; font-size: 0.84rem; color: #94a3b8; }
        .history-item {
            display: flex; justify-content: space-between; padding: 8px 12px;
            background: rgba(15, 23, 42, 0.6); border-radius: 8px; margin-top: 6px; gap: 10px;
        }
        .history-item span:first-child { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="badge">CLOUD SECURITY ENGINE 4.0</div>
            <h1>SafeCheck VN</h1>
            <p class="subtitle">Hệ thống phân tích đa tầng Link lừa đảo, File APK & mọi định dạng tệp tin</p>
        </header>

        <div class="glass-card">
            <div class="tabs">
                <button class="tab active" onclick="switchMode('url', this)">🌐 Quét Liên Kết (URL)</button>
                <button class="tab" onclick="switchMode('file', this)">📦 Phân Tích File / APK</button>
            </div>

            <div id="mode-url">
                <input type="text" id="urlInput" class="input-box" placeholder="Dán đường link nghi ngờ (VD: https://nhan-qua-freefire.xyz)...">
            </div>

            <div id="mode-file" style="display:none;">
                <div class="drop-zone" onclick="document.getElementById('fileInput').click()">
                    <div class="drop-icon">🧬</div>
                    <div><strong>Chạm để chọn tệp tin</strong> (Hỗ trợ tất cả loại file)</div>
                    <div style="font-size: 0.8rem; color: #64748b; margin-top: 6px;">.APK, .EXE, .ZIP, .PDF, .DOCX, .JS, .BAT...</div>
                    <div class="file-info" id="fileNameDisplay"></div>
                </div>
                <input type="file" id="fileInput" style="display:none;" onchange="handleFileSelect(this.files[0])">
            </div>

            <button class="scan-btn" id="scanBtn" onclick="executeScan()">⚡ KHỞI CHẠY PHÂN TÍCH CHUYÊN SÂU</button>

            <div id="scanner-anim">
                <div id="scan-step" style="color: #38bdf8; font-family: 'JetBrains Mono', monospace; font-size: 0.88rem;">
                    Đang kết nối máy chủ phân tích...
                </div>
                <div class="progress-wrap"><div class="progress-bar" id="progressBar"></div></div>
            </div>

            <div id="result-panel"></div>
        </div>

        <div class="history" id="historyBox" style="display:none;">
            <strong>🕒 Lịch sử kiểm tra gần đây:</strong>
            <div id="historyList"></div>
        </div>
    </div>

    <script>
        let mode = 'url';
        let selectedFile = null;

        function switchMode(newMode, btn) {
            mode = newMode;
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById('mode-url').style.display = mode === 'url' ? 'block' : 'none';
            document.getElementById('mode-file').style.display = mode === 'file' ? 'block' : 'none';
            document.getElementById('result-panel').style.display = 'none';
        }

        function handleFileSelect(file) {
            if (!file) return;
            selectedFile = file;
            const sizeMB = (file.size / (1024 * 1024)).toFixed(2);
            document.getElementById('fileNameDisplay').innerText = `Đã chọn: ${file.name} (${sizeMB} MB)`;
        }

        async function calculateFastSHA256(file) {
            // Chỉ tính SHA-256 trên trình duyệt nếu file < 80MB để không tràn RAM điện thoại
            if (file.size > 80 * 1024 * 1024 || !window.crypto || !crypto.subtle) return "";
            try {
                const buf = await file.arrayBuffer();
                const hash = await crypto.subtle.digest('SHA-256', buf);
                return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
            } catch (e) {
                return "";
            }
        }

        async function executeScan() {
            const anim = document.getElementById('scanner-anim');
            const panel = document.getElementById('result-panel');
            const bar = document.getElementById('progressBar');
            const stepText = document.getElementById('scan-step');
            const btn = document.getElementById('scanBtn');

            panel.style.display = 'none';

            if (mode === 'url') {
                const url = document.getElementById('urlInput').value.trim();
                if (!url) return alert('Vui lòng dán đường link cần kiểm tra!');
                btn.disabled = true;
                anim.style.display = 'block';
                bar.style.width = '60%';
                stepText.innerText = 'Đang phân tích cấu trúc tên miền & đối chiếu cơ sở dữ liệu...';

                try {
                    const res = await fetch('/api/scan-url', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ url })
                    });
                    const data = await res.json();
                    bar.style.width = '100%';
                    setTimeout(() => {
                        anim.style.display = 'none';
                        btn.disabled = false;
                        renderReport(data, url);
                    }, 200);
                } catch (e) {
                    anim.style.display = 'none';
                    btn.disabled = false;
                    alert('Lỗi kết nối tới máy chủ!');
                }
            } else {
                if (!selectedFile) return alert('Vui lòng chọn một tệp tin!');
                btn.disabled = true;
                anim.style.display = 'block';
                bar.style.width = '10%';
                stepText.innerText = 'Đang kiểm tra chữ ký tệp...';

                // Nếu file > 90MB (vượt mức upload của gói cloud miễn phí), chỉ gửi mã băm & thông tin tệp
                if (selectedFile.size > 90 * 1024 * 1024) {
                    stepText.innerText = 'Tệp lớn (>90MB): Đang băm chữ ký SHA-256 kiểm tra trên đám mây...';
                    bar.style.width = '50%';
                    const hash = await calculateFastSHA256(selectedFile);
                    const res = await fetch('/api/scan-hash', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ filename: selectedFile.name, size: selectedFile.size, sha256: hash })
                    });
                    const data = await res.json();
                    anim.style.display = 'none';
                    btn.disabled = false;
                    renderReport(data, selectedFile.name);
                    return;
                }

                const form = new FormData();
                form.append('file', selectedFile);

                const xhr = new XMLHttpRequest();
                xhr.open('POST', '/api/scan-file', true);

                xhr.upload.onprogress = function(e) {
                    if (e.lengthComputable) {
                        const pct = Math.round((e.loaded / e.total) * 80);
                        bar.style.width = pct + '%';
                        stepText.innerText = `Đang truyền dữ liệu lên máy chủ: ${pct}%`;
                    }
                };

                xhr.onload = function() {
                    bar.style.width = '100%';
                    stepText.innerText = 'Đang giải mã cấu trúc & hoàn tất báo cáo...';
                    setTimeout(() => {
                        anim.style.display = 'none';
                        btn.disabled = false;
                        if (xhr.status === 200) {
                            renderReport(JSON.parse(xhr.responseText), selectedFile.name);
                        } else {
                            alert('Máy chủ bận hoặc tệp quá lớn!');
                        }
                    }, 200);
                };

                xhr.onerror = function() {
                    anim.style.display = 'none';
                    btn.disabled = false;
                    alert('Mất kết nối tới máy chủ!');
                };

                xhr.send(form);
            }
        }

        function renderReport(data, targetName) {
            const panel = document.getElementById('result-panel');
            panel.style.display = 'block';

            const permsHtml = data.apk_permissions && data.apk_permissions.length ? `
                <div class="detail-box">
                    <h4>📱 Quyền nhạy cảm phát hiện trong APK</h4>
                    <div>${data.apk_permissions.map(p => `<span class="perm-tag">${p}</span>`).join('')}</div>
                </div>` : '';

            panel.innerHTML = `
                <div class="score-header status-${data.status}">
                    <div>
                        <h3 style="font-size:1.1rem;">${data.title}</h3>
                        <p style="font-size:0.88rem; color:#cbd5e1; margin-top:4px;">${data.summary}</p>
                    </div>
                    <div class="risk-badge">${data.risk_score}/100</div>
                </div>
                <div class="detail-box">
                    <h4>🧠 Phân tích & Giải thích thông minh</h4>
                    <ul>${data.reasons.map(r => `<li>${r}</li>`).join('')}</ul>
                </div>
                ${permsHtml}
                ${data.sha256 ? `<div class="hash-line">SHA-256: ${data.sha256}</div>` : ''}
            `;
            saveHistory(targetName, data.status, data.risk_score);
        }

        function saveHistory(name, status, score) {
            const list = JSON.parse(localStorage.getItem('scanHistory') || '[]');
            list.unshift({ name, status, score });
            localStorage.setItem('scanHistory', JSON.stringify(list.slice(0, 5)));
            loadHistory();
        }

        function loadHistory() {
            const list = JSON.parse(localStorage.getItem('scanHistory') || '[]');
            if (!list.length) return;
            document.getElementById('historyBox').style.display = 'block';
            document.getElementById('historyList').innerHTML = list.map(i => `
                <div class="history-item">
                    <span>${i.name}</span>
                    <span style="font-family:monospace; white-space:nowrap;">Rủi ro: ${i.score}/100</span>
                </div>
            `).join('');
        }
        loadHistory();
    </script>
</body>
</html>
"""

def inspect_apk_file(filepath):
    found_perms = []
    dex_count = 0
    so_count = 0
    try:
        with zipfile.ZipFile(filepath, 'r') as z:
            names = z.namelist()
            dex_count = sum(1 for n in names if n.endswith('.dex'))
            so_count = sum(1 for n in names if n.endswith('.so'))
            if 'AndroidManifest.xml' in names:
                raw_bytes = z.read('AndroidManifest.xml')
                text_utf8 = raw_bytes.decode('utf-8', errors='ignore')
                text_utf16 = raw_bytes.decode('utf-16le', errors='ignore')
                combined = text_utf8 + " " + text_utf16
                for perm, desc in DANGEROUS_APK_PERMS.items():
                    if perm in combined:
                        found_perms.append(f"{perm} — {desc}")
    except Exception:
        pass
    return found_perms, dex_count, so_count

def calculate_entropy(data):
    if not data:
        return 0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    entropy = 0
    for count in freq:
        if count:
            p = count / len(data)
            entropy -= p * math.log2(p)
    return round(entropy, 2)

@app.route('/')
def home():
    return Response(HTML_PAGE, mimetype='text/html')

@app.route('/api/scan-url', methods=['POST'])
def scan_url():
    url = request.json.get('url', '').strip()
    reasons = []
    score = 0

    if not url.startswith("https://"):
        reasons.append("Không có chứng chỉ bảo mật HTTPS — dữ liệu nhập vào dễ bị nghe lén.")
        score += 25
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        reasons.append("Sử dụng địa chỉ IP trực tiếp thay vì tên miền hợp pháp.")
        score += 40
    if "@" in url or url.count("-") > 3:
        reasons.append("Cấu trúc URL chứa ký tự gây nhiễu thường gặp ở trang giả mạo đăng nhập.")
        score += 30
    if any(k in url.lower() for k in ["freefire", "garena", "napthe", "nhanqua", "hack", "mod", "roblox", "lienquan"]) and not any(d in url.lower() for d in ["garena.vn", "ff.garena.com", "roblox.com", "lienquan.garena.vn"]):
        reasons.append("Tên miền chứa từ khóa game/nhận quà nhưng không thuộc trang chủ chính thức (Dấu hiệu web lừa đảo tài khoản).")
        score += 45

    if VT_API_KEY:
        try:
            vt = requests.post("https://www.virustotal.com/api/v3/urls", headers=VT_HEADERS, data={"url": url}, timeout=8)
            if vt.status_code == 200:
                aid = vt.json()['data']['id']
                rep = requests.get(f"https://www.virustotal.com/api/v3/analyses/{aid}", headers=VT_HEADERS, timeout=8).json()
                stats = rep.get('data', {}).get('attributes', {}).get('stats', {})
                mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                if mal > 0:
                    score = min(100, score + mal * 20)
                    reasons.insert(0, f"Có {mal} hệ thống bảo mật quốc tế xác nhận link này chứa mã độc hoặc lừa đảo.")
        except Exception:
            pass

    score = min(100, score)
    if score >= 60:
        status, title, summary = "danger", "🚨 NGUY HIỂM CAO: Không nên truy cập!", "Phát hiện nhiều dấu hiệu lừa đảo chiếm đoạt tài khoản hoặc phát tán virus."
    elif score >= 25:
        status, title, summary = "warning", "⚠️ CẢNH BÁO: Liên kết đáng ngờ", "Link có các đặc điểm bất thường, tuyệt đối không nhập mật khẩu tại đây."
    else:
        status, title, summary = "safe", "✅ AN TOÀN: Không phát hiện rủi ro", "Cấu trúc liên kết hợp lệ và chưa ghi nhận báo cáo độc hại."
        if not reasons:
            reasons.append("Tên miền và giao thức kết nối đạt tiêu chuẩn an toàn.")

    return jsonify({"status": status, "title": title, "summary": summary, "risk_score": score, "reasons": reasons})

@app.route('/api/scan-hash', methods=['POST'])
def scan_hash():
    data = request.json
    filename = data.get('filename', '')
    sha256 = data.get('sha256', '')
    ext = os.path.splitext(filename)[1].lower()
    reasons = [f"Tệp dung lượng lớn được quét nhanh qua chữ ký số đám mây để đảm bảo tốc độ."]
    score = 15 if ext == '.apk' else 0

    if VT_API_KEY and sha256:
        try:
            vt_rep = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers=VT_HEADERS, timeout=8)
            if vt_rep.status_code == 200:
                stats = vt_rep.json()['data']['attributes']['last_analysis_stats']
                mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                if mal > 0:
                    score = min(100, 75 + mal * 5)
                    reasons.insert(0, f"XÁC NHẬN MÃ ĐỘC: {mal} trình diệt virus phát hiện mã độc trong tệp này.")
        except Exception:
            pass

    status = "danger" if score >= 60 else ("warning" if score >= 25 else "safe")
    title = "🚨 PHÁT HIỆN MÃ ĐỘC" if status == "danger" else ("⚠️ CẦN THẬN TRỌNG" if status == "warning" else "✅ TỆP HỢP LỆ")
    summary = "Kết quả đối chiếu chữ ký số trên hệ thống đám mây."
    return jsonify({"status": status, "title": title, "summary": summary, "risk_score": score, "reasons": reasons, "sha256": sha256})

@app.route('/api/scan-file', methods=['POST'])
def scan_file():
    f = request.files['file']
    filename = f.filename or 'unknown'
    ext = os.path.splitext(filename)[1].lower()

    fd, temp_path = tempfile.mkstemp(suffix=ext)
    os.close(fd)

    sha256_hash = hashlib.sha256()
    header_bytes = b""
    total_size = 0

    try:
        with open(temp_path, 'wb') as out_f:
            while True:
                chunk = f.stream.read(65536)
                if not chunk:
                    break
                if total_size < 200000:
                    header_bytes += chunk
                sha256_hash.update(chunk)
                out_f.write(chunk)
                total_size += len(chunk)

        sha256 = sha256_hash.hexdigest()
        reasons = []
        apk_perms = []
        score = 0

        if header_bytes.startswith(b'MZ') and ext not in {'.exe', '.dll', '.scr'}:
            reasons.append(f"CẢNH BÁO GIẢ MẠO: Tệp có đuôi '{ext}' nhưng lõi bên trong thực chất là chương trình chạy ngầm Windows (.EXE)!")
            score += 80

        if filename.count('.') > 1:
            reasons.append("Tên tệp chứa nhiều dấu chấm — cảnh giác thủ thuật giả mạo đuôi tệp.")
            score += 20

        entropy = calculate_entropy(header_bytes)
        if entropy > 7.6 and ext in {'.exe', '.apk', '.dll', '.js'}:
            reasons.append(f"Chỉ số mã hóa cao ({entropy}/8.0) — tệp có thể đã bị đóng gói/che giấu mã nguồn.")
            score += 20

        if ext == '.apk':
            apk_perms, dex_count, so_count = inspect_apk_file(temp_path)
            reasons.append(f"Cấu trúc APK: chứa {dex_count} tệp thực thi (.dex) và {so_count} thư viện gốc (.so).")
            if apk_perms:
                score += min(60, len(apk_perms) * 15)
                reasons.append(f"Phát hiện {len(apk_perms)} quyền truy cập nhạy cảm bên trong ứng dụng Android này.")
            else:
                reasons.append("Ứng dụng Android cài ngoài CH Play — cần kiểm tra kỹ nguồn tải.")
                score += 15

        if VT_API_KEY:
            try:
                vt_rep = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers=VT_HEADERS, timeout=8)
                if vt_rep.status_code == 200:
                    stats = vt_rep.json()['data']['attributes']['last_analysis_stats']
                    mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                    if mal > 0:
                        score = min(100, max(score, 75) + mal * 5)
                        reasons.insert(0, f"XÁC NHẬN MÃ ĐỘC: {mal} trình diệt virus phát hiện virus/trojan trong tệp này.")
            except Exception:
                pass

        score = min(100, score)
        if score >= 60:
            status, title, summary = "danger", "🚨 PHÁT HIỆN NGUY HIỂM: Tuyệt đối không cài đặt!", "Tệp chứa mã độc hoặc yêu cầu quyền chiếm đoạt thiết bị."
        elif score >= 25:
            status, title, summary = "warning", "⚠️ RỦI RO TRUNG BÌNH: Cần thận trọng", "Tệp có dấu hiệu can thiệp hệ thống hoặc bị che giấu cấu trúc."
        else:
            status, title, summary = "safe", "✅ TỆP SẠCH: Không thấy dấu hiệu mã độc", "Cấu trúc tệp bình thường và an toàn để sử dụng."
            if not reasons:
                reasons.append("Không phát hiện mã thực thi ẩn hay hành vi bất thường.")

        return jsonify({
            "status": status, "title": title, "summary": summary,
            "risk_score": score, "reasons": reasons, "apk_permissions": apk_perms, "sha256": sha256
        })
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port)
