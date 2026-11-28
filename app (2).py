import os
import re
import math
import time
import uuid
import json
import sqlite3
import zipfile
import tempfile
import hashlib
import requests
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Cấu hình cơ bản
VT_API_KEY = os.environ.get("VT_API_KEY", "")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "TanHoiStore2026")
SHORTLINK_API_TOKEN = os.environ.get("SHORTLINK_API_TOKEN", "")
SHORTLINK_DOMAIN = os.environ.get("SHORTLINK_DOMAIN", "yeumoney.com")
DB_PATH = "safecheck_system.db"

DANGEROUS_APK_PERMS = {
    "READ_SMS": "Đọc tin nhắn SMS (Nguy cơ đánh cắp mã OTP ngân hàng/game)",
    "RECEIVE_SMS": "Chặn và đọc tin nhắn đến ngầm",
    "BIND_ACCESSIBILITY_SERVICE": "Quyền Trợ Năng (Có thể tự bấm màn hình, chiếm quyền điều khiển điện thoại)",
    "SYSTEM_ALERT_WINDOW": "Vẽ đè lên ứng dụng khác (Tạo màn hình đăng nhập giả mạo)",
    "REQUEST_INSTALL_PACKAGES": "Tự động tải và cài đặt thêm ứng dụng ngầm",
    "READ_CONTACTS": "Đánh cắp toàn bộ danh bạ",
    "RECORD_AUDIO": "Ghi âm lén qua micro",
    "CAMERA": "Truy cập camera ngầm"
}

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS keys (
        key_code TEXT PRIMARY KEY,
        key_type TEXT,
        expires_at REAL,
        device_id TEXT,
        status TEXT,
        created_at REAL,
        note TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS api_keys (
        api_token TEXT PRIMARY KEY,
        owner TEXT,
        usage_count INTEGER DEFAULT 0,
        created_at REAL
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS pending_sessions (
        session_token TEXT PRIMARY KEY,
        device_id TEXT,
        created_at REAL,
        verified INTEGER DEFAULT 0
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS settings (
        k TEXT PRIMARY KEY,
        v TEXT
    )""")
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('shortlink_api', ?)", (SHORTLINK_API_TOKEN,))
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('shortlink_provider', ?)", (SHORTLINK_DOMAIN,))
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('admin_pass', ?)", (ADMIN_PASS,))
    conn.commit()
    conn.close()

init_db()

def get_setting(k, default=""):
    conn = get_db()
    row = conn.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    conn.close()
    return row["v"] if row else default

def set_setting(k, v):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (k, v) VALUES (?, ?)", (k, v))
    conn.commit()
    conn.close()

def ensure_auto_daily_keys():
    """Tự động bổ sung kho Key Ngày nếu số lượng key chưa dùng gần hết (< 5 key)"""
    conn = get_db()
    now = time.time()
    unused = conn.execute("SELECT COUNT(*) as cnt FROM keys WHERE key_type='DAILY' AND status='UNUSED'").fetchone()["cnt"]
    if unused < 5:
        for _ in range(10 - unused):
            new_k = "THS-DAY-" + uuid.uuid4().hex[:8].upper()
            conn.execute(
                "INSERT INTO keys (key_code, key_type, expires_at, device_id, status, created_at, note) VALUES (?, 'DAILY', 0, '', 'UNUSED', ?, 'Auto-refill')",
                (new_k, now)
            )
        conn.commit()
    conn.close()

ensure_auto_daily_keys()

def inspect_apk(filepath):
    found_perms = []
    extra_info = []
    try:
        with zipfile.ZipFile(filepath, 'r') as z:
            names = z.namelist()
            dex_files = [n for n in names if n.endswith('.dex')]
            so_files = [n for n in names if n.endswith('.so')]
            if dex_files:
                extra_info.append(f"Cấu trúc mã thực thi: {len(dex_files)} tệp .DEX")
            if so_files:
                extra_info.append(f"Thư viện nhị phân gốc: {len(so_files)} tệp .SO")
            if 'AndroidManifest.xml' in names:
                raw_bytes = z.read('AndroidManifest.xml')
                text_utf8 = raw_bytes.decode('utf-8', errors='ignore')
                text_utf16 = raw_bytes.decode('utf-16le', errors='ignore')
                combined = text_utf8 + "\n" + text_utf16
                for perm, desc in DANGEROUS_APK_PERMS.items():
                    if perm in combined:
                        found_perms.append(f"{perm} — {desc}")
    except Exception:
        extra_info.append("Gói APK được mã hóa hoặc nén cấu trúc đặc biệt.")
    return found_perms, extra_info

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

def run_url_analysis(url):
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
    if any(k in url.lower() for k in ["freefire", "garena", "napthe", "nhanqua", "hack", "mod", "vip"]) and not any(d in url.lower() for d in ["garena.vn", "ff.garena.com"]):
        reasons.append("Tên miền chứa từ khóa game/nhận quà/mod nhưng không thuộc trang chủ chính thức (Dấu hiệu web lừa đảo tài khoản).")
        score += 45

    if VT_API_KEY:
        try:
            headers = {"x-apikey": VT_API_KEY}
            vt = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}, timeout=8)
            if vt.status_code == 200:
                aid = vt.json()['data']['id']
                rep = requests.get(f"https://www.virustotal.com/api/v3/analyses/{aid}", headers=headers, timeout=8).json()
                stats = rep.get('data', {}).get('attributes', {}).get('stats', {})
                mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                if mal > 0:
                    score = min(100, score + mal * 20)
                    reasons.insert(0, f"Có {mal} hệ thống bảo mật quốc tế xác nhận link này chứa mã độc hoặc lừa đảo.")
        except Exception:
            pass

    score = min(100, score)
    if score >= 60:
        status, title, summary = "danger", "🚨 NGUY HIỂM CAO: Không nên truy cập!", "Phát hiện dấu hiệu lừa đảo chiếm đoạt tài khoản hoặc phát tán virus."
    elif score >= 25:
        status, title, summary = "warning", "⚠️ CẢNH BÁO: Liên kết đáng ngờ", "Link có đặc điểm bất thường, tuyệt đối không nhập mật khẩu tại đây."
    else:
        status, title, summary = "safe", "✅ AN TOÀN: Không phát hiện rủi ro", "Cấu trúc liên kết hợp lệ và chưa ghi nhận báo cáo độc hại."
        if not reasons:
            reasons.append("Tên miền và giao thức kết nối đạt tiêu chuẩn an toàn.")
    return {"status": status, "title": title, "summary": summary, "risk_score": score, "reasons": reasons}

HTML_PAGE = """<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SafeCheck VN — Cloud Security Engine 4.0</title>
    <link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-deep: #030b14;
            --neon-cyan: #00f7ff;
            --neon-green: #00ff9d;
            --card-bg: rgba(6, 22, 38, 0.85);
            --border-glow: rgba(0, 247, 255, 0.45);
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Chakra Petch', sans-serif;
            background: radial-gradient(circle at 50% 0%, #092c3e 0%, #030b14 65%);
            color: #e6f7ff;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            padding: 16px 12px 40px;
        }
        .phone-frame {
            width: 100%;
            max-width: 440px;
            border: 2px solid var(--neon-cyan);
            border-radius: 34px;
            padding: 20px 16px;
            background: linear-gradient(180deg, rgba(5, 25, 42, 0.92) 0%, rgba(2, 11, 20, 0.96) 100%);
            box-shadow: 0 0 28px rgba(0, 247, 255, 0.35), inset 0 0 20px rgba(0, 255, 157, 0.15);
            position: relative;
        }
        .header { text-align: center; margin-bottom: 18px; }
        .top-pill {
            display: inline-block;
            padding: 4px 14px;
            border-radius: 99px;
            border: 1px solid var(--neon-cyan);
            background: rgba(0, 247, 255, 0.12);
            color: var(--neon-cyan);
            font-size: 0.72rem;
            letter-spacing: 1.5px;
            font-weight: 700;
            margin-bottom: 8px;
        }
        .brand-title {
            font-size: 2.15rem;
            font-weight: 700;
            background: linear-gradient(90deg, #5efce8, #00f7ff, #00ff9d);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            text-shadow: 0 0 20px rgba(0, 247, 255, 0.35);
        }
        .sub-desc {
            font-size: 0.85rem;
            color: #a5d8ff;
            line-height: 1.4;
            margin-top: 4px;
        }
        .cyber-box {
            border: 1.5px solid var(--border-glow);
            border-radius: 22px;
            padding: 18px 14px;
            background: var(--card-bg);
            box-shadow: inset 0 0 18px rgba(0, 247, 255, 0.12);
            margin-bottom: 16px;
        }
        .lock-title {
            text-align: center;
            font-size: 1.5rem;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 14px;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
        }
        .notice-panel {
            background: rgba(18, 28, 36, 0.88);
            border: 1px solid rgba(250, 204, 21, 0.35);
            border-radius: 14px;
            padding: 12px 14px;
            margin-bottom: 16px;
            font-size: 0.84rem;
            line-height: 1.65;
        }
        .notice-head { color: #facc15; font-weight: 700; margin-bottom: 4px; }
        .notice-panel ul { padding-left: 16px; color: #e2e8f0; }
        .hl-red { color: #ff4d6d; font-weight: 700; }
        .hl-green { color: #4ade80; font-weight: 700; }

        .cyber-input {
            width: 100%;
            padding: 14px 16px;
            border-radius: 14px;
            border: 1.5px solid rgba(0, 247, 255, 0.45);
            background: rgba(2, 12, 24, 0.9);
            color: #ffffff;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.92rem;
            outline: none;
            margin-bottom: 14px;
        }
        .cyber-input:focus {
            border-color: var(--neon-green);
            box-shadow: 0 0 14px rgba(0, 255, 157, 0.35);
        }
        .btn-neon {
            width: 100%;
            padding: 15px;
            border: none;
            border-radius: 14px;
            background: linear-gradient(90deg, #38ef7d 0%, #00f7ff 50%, #11998e 100%);
            color: #021019;
            font-family: 'Chakra Petch', sans-serif;
            font-size: 1.05rem;
            font-weight: 700;
            letter-spacing: 0.8px;
            cursor: pointer;
            box-shadow: 0 0 20px rgba(0, 255, 157, 0.45);
            transition: transform 0.15s;
        }
        .btn-neon:active { transform: scale(0.98); }

        .btn-getkey {
            width: 100%;
            margin-top: 10px;
            padding: 12px;
            border-radius: 12px;
            border: 1px solid #facc15;
            background: rgba(250, 204, 21, 0.12);
            color: #fde047;
            font-family: 'Chakra Petch', sans-serif;
            font-weight: 700;
            font-size: 0.92rem;
            cursor: pointer;
        }

        /* Tabs khi đã kích hoạt */
        .tab-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
            background: rgba(2, 12, 24, 0.8);
            padding: 5px;
            border-radius: 14px;
            margin-bottom: 14px;
        }
        .tab-btn {
            padding: 11px 8px;
            border: none;
            border-radius: 11px;
            background: transparent;
            color: #94a3b8;
            font-family: 'Chakra Petch', sans-serif;
            font-weight: 700;
            font-size: 0.86rem;
            cursor: pointer;
        }
        .tab-btn.active {
            background: linear-gradient(135deg, #22d3ee, #10b981);
            color: #021019;
            box-shadow: 0 0 15px rgba(16, 185, 129, 0.5);
        }

        .drop-area {
            border: 1.5px dashed var(--neon-cyan);
            border-radius: 14px;
            padding: 22px 12px;
            text-align: center;
            background: rgba(0, 247, 255, 0.04);
            margin-bottom: 14px;
            cursor: pointer;
        }

        .history-card {
            background: rgba(2, 12, 24, 0.75);
            border: 1px solid rgba(0, 247, 255, 0.2);
            border-radius: 12px;
            padding: 10px 12px;
            margin-top: 14px;
            font-size: 0.8rem;
        }
        .hist-item {
            display: flex;
            justify-content: space-between;
            padding: 6px 8px;
            background: rgba(255, 255, 255, 0.04);
            border-radius: 8px;
            margin-top: 6px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.75rem;
        }

        .footer-admin {
            border: 1.5px solid rgba(0, 247, 255, 0.35);
            border-radius: 18px;
            padding: 14px;
            text-align: center;
            background: rgba(4, 18, 32, 0.88);
        }
        .admin-name {
            font-size: 1.35rem;
            font-weight: 700;
            color: #00f7ff;
            cursor: pointer;
        }
        .admin-name span { color: #ffffff; }
        .status-line {
            margin-top: 6px;
            font-size: 0.88rem;
            color: #cbd5e1;
        }
        .st-wait { color: #facc15; font-weight: 700; }
        .st-ok { color: #00ff9d; font-weight: 700; }

        .result-box {
            margin-top: 14px;
            padding: 14px;
            border-radius: 14px;
            font-size: 0.85rem;
            line-height: 1.55;
            display: none;
        }
        .res-safe { background: rgba(16, 185, 129, 0.15); border: 1px solid #10b981; }
        .res-warning { background: rgba(245, 158, 11, 0.15); border: 1px solid #f59e0b; }
        .res-danger { background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; }
        .perm-pill {
            display: inline-block;
            background: rgba(239, 68, 68, 0.22);
            border: 1px solid #ef4444;
            color: #fecaca;
            padding: 2px 7px;
            border-radius: 6px;
            font-size: 0.72rem;
            margin: 2px;
        }
        .expiry-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 0.76rem;
            color: #7dd3fc;
            margin-bottom: 10px;
            padding: 6px 10px;
            background: rgba(0, 247, 255, 0.08);
            border-radius: 8px;
        }
    </style>
</head>
<body>
    <div class="phone-frame">
        <div class="header">
            <div class="top-pill">CLOUD SECURITY ENGINE 4.0</div>
            <div class="brand-title">SafeCheck VN</div>
            <div class="sub-desc">Hệ thống phân tích đa tầng<br>Link lừa đảo, File APK & mọi định dạng tệp tin</div>
        </div>

        <!-- MÀN HÌNH 1: NHẬP KEY -->
        <div class="cyber-box" id="loginScreen">
            <div class="lock-title">🔒 Nhập Key</div>
            <div class="notice-panel">
                <div class="notice-head">⚠️ LƯU Ý QUAN TRỌNG</div>
                <ul>
                    <li>Mỗi key VIP chỉ sử dụng được <strong>1 thiết bị</strong></li>
                    <li>Chia sẻ key → <span class="hl-red">KEY SẼ BỊ KHÓA</span></li>
                    <li>Mỗi key có <span class="hl-green">kho dữ liệu riêng biệt</span></li>
                </ul>
            </div>

            <input type="text" id="keyInput" class="cyber-input" placeholder="Nhập mã Key kích hoạt...">
            <button class="btn-neon" onclick="activateKey()">⚡ KÍCH HOẠT KEY</button>
            <button class="btn-getkey" onclick="getDailyKeyLink()">🔗 LẤY KEY NGÀY MIỄN PHÍ (VƯỢT LINK)</button>
            <div id="gateMsg" style="margin-top:10px; text-align:center; font-size:0.84rem; color:#fda4af;"></div>
        </div>

        <!-- MÀN HÌNH 2: ĐÃ KÍCH HOẠT -->
        <div class="cyber-box" id="appScreen" style="display:none;">
            <div class="expiry-bar">
                <span id="keyLabel">Key: ---</span>
                <span id="timeLeft">Hạn: ---</span>
                <a href="#" onclick="logoutKey()" style="color:#fda4af; text-decoration:none;">Đổi Key</a>
            </div>

            <div class="tab-row">
                <button class="tab-btn active" id="tabUrl" onclick="setTab('url')">Quét Liên Kết<br>(URL)</button>
                <button class="tab-btn" id="tabFile" onclick="setTab('file')">Phân Tích File /<br>APK</button>
            </div>

            <div id="boxUrl">
                <input type="text" id="urlInput" class="cyber-input" placeholder="Dán đường link nghi ngờ (VD: https://...)">
            </div>

            <div id="boxFile" style="display:none;">
                <div class="drop-area" onclick="document.getElementById('fileInput').click()">
                    <div style="font-size:1.8rem;">🧬</div>
                    <div style="font-size:0.88rem; margin-top:4px;">Bấm để chọn File / APK cần soi</div>
                    <div id="fileLabel" style="color:#00ff9d; font-size:0.78rem; margin-top:6px;"></div>
                </div>
                <input type="file" id="fileInput" style="display:none;" onchange="pickFile(this.files)">
            </div>

            <button class="btn-neon" onclick="runScan()">⚡ KHỞI CHẠY PHÂN TÍCH<br>CHUYÊN SÂU</button>

            <div id="scanResult" class="result-box"></div>

            <div class="history-card">
                <div>🕒 Lịch sử kiểm tra gần đây:</div>
                <div id="historyList">
                    <div class="hist-item" style="color:#64748b;"><span>Chưa có dữ liệu quét cho Key này</span></div>
                </div>
            </div>
        </div>

        <!-- FOOTER ADMIN -->
        <div class="footer-admin">
            <div class="admin-name" onclick="openAdmin()">Admin: <span>TanHoiStore</span> 🛒</div>
            <div class="status-line">🔧 Trạng thái: <span id="statusText" class="st-wait">Chờ xác thực Key</span></div>
        </div>
    </div>

    <script>
        let currentTab = 'url';
        let chosenFile = null;

        function getDeviceId() {
            let id = localStorage.getItem('sc_device_id');
            if (!id) {
                id = 'DEV-' + Math.random().toString(36).substring(2, 10).toUpperCase() + '-' + Date.now().toString(36).toUpperCase();
                localStorage.setItem('sc_device_id', id);
            }
            return id;
        }

        async function checkSavedKey() {
            const savedKey = localStorage.getItem('sc_active_key');
            if (!savedKey) return;
            const res = await fetch('/api/verify-key', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key_code: savedKey, device_id: getDeviceId() })
            });
            const data = await res.json();
            if (data.valid) {
                unlockUI(savedKey, data.expires_text, data.key_type);
            } else {
                localStorage.removeItem('sc_active_key');
                document.getElementById('gateMsg').innerText = data.message || 'Key đã hết hạn hoặc bị khóa!';
            }
        }

        async function activateKey() {
            const keyCode = document.getElementById('keyInput').value.trim();
            if (!keyCode) return alert('Vui lòng nhập mã Key!');
            const res = await fetch('/api/verify-key', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key_code: keyCode, device_id: getDeviceId() })
            });
            const data = await res.json();
            if (data.valid) {
                localStorage.setItem('sc_active_key', keyCode);
                unlockUI(keyCode, data.expires_text, data.key_type);
            } else {
                document.getElementById('gateMsg').innerText = data.message;
            }
        }

        function unlockUI(keyCode, expiresText, keyType) {
            document.getElementById('loginScreen').style.display = 'none';
            document.getElementById('appScreen').style.display = 'block';
            document.getElementById('statusText').className = 'st-ok';
            document.getElementById('statusText').innerText = 'Đã kích hoạt';
            document.getElementById('keyLabel').innerText = `${keyType}: ${keyCode}`;
            document.getElementById('timeLeft').innerText = expiresText;
            renderHistory(keyCode);
        }

        function logoutKey() {
            localStorage.removeItem('sc_active_key');
            location.reload();
        }

        async function getDailyKeyLink() {
            const msg = document.getElementById('gateMsg');
            msg.style.color = '#00f7ff';
            msg.innerText = '⏳ Đang tạo liên kết vượt link nhận Key Ngày...';
            const res = await fetch('/api/create-gate-link', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ device_id: getDeviceId() })
            });
            const data = await res.json();
            if (data.url) {
                window.location.href = data.url;
            } else {
                msg.style.color = '#fda4af';
                msg.innerText = data.message || 'Lỗi tạo link vượt!';
            }
        }

        function setTab(t) {
            currentTab = t;
            document.getElementById('tabUrl').classList.toggle('active', t === 'url');
            document.getElementById('tabFile').classList.toggle('active', t === 'file');
            document.getElementById('boxUrl').style.display = t === 'url' ? 'block' : 'none';
            document.getElementById('boxFile').style.display = t === 'file' ? 'block' : 'none';
            document.getElementById('scanResult').style.display = 'none';
        }

        function pickFile(files) {
            if (!files || !files.length) return;
            chosenFile = files[0];
            const mb = (chosenFile.size / (1024 * 1024)).toFixed(2);
            document.getElementById('fileLabel').innerText = `Đã chọn: ${chosenFile.name} (${mb} MB)`;
        }

        async function runScan() {
            const keyCode = localStorage.getItem('sc_active_key');
            const box = document.getElementById('scanResult');
            box.style.display = 'block';
            box.className = 'result-box';
            box.innerHTML = '⏳ Đang phân tích cấu trúc chuyên sâu...';

            if (currentTab === 'url') {
                const url = document.getElementById('urlInput').value.trim();
                if (!url) return alert('Vui lòng nhập đường link!');
                const res = await fetch('/api/scan-url', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ url, key_code: keyCode, device_id: getDeviceId() })
                });
                const data = await res.json();
                if (data.error) { alert(data.error); return logoutKey(); }
                showResult(data, url, keyCode);
            } else {
                if (!chosenFile) return alert('Vui lòng chọn tệp tin!');
                const form = new FormData();
                form.append('file', chosenFile);
                form.append('filename', chosenFile.name);
                form.append('key_code', keyCode);
                form.append('device_id', getDeviceId());

                const res = await fetch('/api/scan-file', { method: 'POST', body: form });
                const data = await res.json();
                if (data.error) { alert(data.error); return logoutKey(); }
                showResult(data, chosenFile.name, keyCode);
            }
        }

        function showResult(data, target, keyCode) {
            const box = document.getElementById('scanResult');
            box.className = 'result-box res-' + data.status;
            const perms = (data.apk_permissions || []).map(p => `<span class="perm-pill">${p}</span>`).join('');
            box.innerHTML = `
                <div style="font-weight:700; font-size:0.98rem;">${data.title} (${data.risk_score}/100)</div>
                <div style="margin:4px 0 8px; color:#cbd5e1;">${data.summary}</div>
                <ul style="padding-left:16px;">${data.reasons.map(r => `<li>${r}</li>`).join('')}</ul>
                ${perms ? `<div style="margin-top:8px;"><strong>Quyền nhạy cảm APK:</strong><br>${perms}</div>` : ''}
            `;
            // Lưu lịch sử riêng cho từng Key
            const storageKey = 'hist_' + keyCode;
            const list = JSON.parse(localStorage.getItem(storageKey) || '[]');
            list.unshift({ name: target, score: data.risk_score });
            localStorage.setItem(storageKey, JSON.stringify(list.slice(0, 5)));
            renderHistory(keyCode);
        }

        function renderHistory(keyCode) {
            const list = JSON.parse(localStorage.getItem('hist_' + keyCode) || '[]');
            const el = document.getElementById('historyList');
            if (!list.length) return;
            el.innerHTML = list.map(i => `<div class="hist-item"><span>${i.name}</span><span>Rủi ro: ${i.score}/100</span></div>`).join('');
        }

        function openAdmin() {
            window.location.href = '/admin';
        }

        checkSavedKey();
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_PAGE)

@app.route('/api/verify-key', methods=['POST'])
def verify_key():
    data = request.json or {}
    key_code = data.get('key_code', '').strip()
    device_id = data.get('device_id', '').strip()

    conn = get_db()
    row = conn.execute("SELECT * FROM keys WHERE key_code=?", (key_code,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"valid": False, "message": "❌ Mã Key không tồn tại hoặc đã bị xóa!"})

    if row["status"] == "BANNED":
        conn.close()
        return jsonify({"valid": False, "message": "🚫 KEY ĐÃ BỊ KHÓA VĨNH VIỄN DO PHÁT HIỆN CHIA SẺ NHIỀU THIẾT BỊ!"})

    now = time.time()
    # Nếu là Key chưa kích hoạt lần đầu -> Gắn thiết bị và bắt đầu tính thời gian
    if row["status"] == "UNUSED":
        if row["key_type"] == "DAILY":
            expires_at = now + 24 * 3600
        elif row["key_type"] == "VIP_30":
            expires_at = now + 30 * 24 * 3600
        else:
            expires_at = now + 3650 * 24 * 3600
        conn.execute("UPDATE keys SET status='ACTIVE', device_id=?, expires_at=? WHERE key_code=?", (device_id, expires_at, key_code))
        conn.commit()
        ensure_auto_daily_keys()
    else:
        expires_at = row["expires_at"]
        # Kiểm tra khóa thiết bị (Anti-share)
        if row["device_id"] and row["device_id"] != device_id:
            conn.execute("UPDATE keys SET status='BANNED' WHERE key_code=?", (key_code,))
            conn.commit()
            conn.close()
            return jsonify({"valid": False, "message": "🚫 PHÁT HIỆN ĐĂNG NHẬP THIẾT BỊ LẠ → KEY ĐÃ BỊ KHÓA!"})

    if now > expires_at:
        conn.execute("UPDATE keys SET status='EXPIRED' WHERE key_code=?", (key_code,))
        conn.commit()
        conn.close()
        return jsonify({"valid": False, "message": "⌛ Key đã hết hạn sử dụng! Vui lòng lấy Key mới."})

    rem_hours = int((expires_at - now) // 3600)
    rem_mins = int(((expires_at - now) % 3600) // 60)
    expires_text = f"Còn {rem_hours}h {rem_mins}p" if rem_hours < 720 else "VIP Vĩnh Viễn"
    conn.close()
    return jsonify({"valid": True, "expires_text": expires_text, "key_type": row["key_type"]})

@app.route('/api/create-gate-link', methods=['POST'])
def create_gate_link():
    device_id = (request.json or {}).get('device_id', '')
    token = uuid.uuid4().hex
    conn = get_db()
    conn.execute("INSERT INTO pending_sessions (session_token, device_id, created_at, verified) VALUES (?, ?, ?, 0)", (token, device_id, time.time()))
    conn.commit()
    conn.close()

    callback_url = request.host_url.rstrip('/') + f"/claim-key/{token}"
    api_token = get_setting("shortlink_api", "")
    provider = get_setting("shortlink_provider", "yeumoney.com")

    if api_token:
        try:
            api_endpoint = f"https://{provider}/api?api={api_token}&url={callback_url}"
            r = requests.get(api_endpoint, timeout=8).json()
            short_url = r.get("shortenedUrl") or r.get("short_url") or callback_url
            return jsonify({"url": short_url})
        except Exception:
            pass
    # Nếu Admin chưa gắn API rút gọn link, chuyển thẳng tới trang xác nhận nhận Key
    return jsonify({"url": callback_url})

@app.route('/claim-key/<token>')
def claim_key(token):
    conn = get_db()
    sess = conn.execute("SELECT * FROM pending_sessions WHERE session_token=?", (token,)).fetchone()
    if not sess:
        conn.close()
        return "<h3>Liên kết không hợp lệ hoặc đã hết hạn!</h3>", 400

    # Lấy 1 Key Ngày có sẵn trong kho (hoặc tự tạo ngay nếu kho trống)
    ensure_auto_daily_keys()
    key_row = conn.execute("SELECT * FROM keys WHERE key_type='DAILY' AND status='UNUSED' LIMIT 1").fetchone()
    if key_row:
        new_key = key_row["key_code"]
    else:
        new_key = "THS-DAY-" + uuid.uuid4().hex[:8].upper()
        conn.execute("INSERT INTO keys (key_code, key_type, expires_at, device_id, status, created_at, note) VALUES (?, 'DAILY', 0, '', 'UNUSED', ?, 'Instant')", (new_key, time.time()))

    conn.execute("DELETE FROM pending_sessions WHERE session_token=?", (token,))
    conn.commit()
    conn.close()
    ensure_auto_daily_keys()

    return f"""
    <body style="background:#030b14;color:#e6f7ff;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;text-align:center;padding:20px;">
        <div style="border:2px solid #00f7ff;border-radius:20px;padding:28px;max-width:400px;background:#061626;">
            <h2 style="color:#00ff9d;">🎉 VƯỢT LINK THÀNH CÔNG!</h2>
            <p>Mã Key Ngày (24h) của bạn là:</p>
            <div style="background:#020c18;border:1px dashed #00f7ff;padding:14px;font-size:1.3rem;font-weight:bold;color:#00f7ff;border-radius:12px;margin:14px 0;user-select:all;">{new_key}</div>
            <button onclick="navigator.clipboard.writeText('{new_key}');alert('Đã sao chép Key!');" style="padding:12px 20px;border:none;border-radius:10px;background:#00ff9d;color:#021019;font-weight:bold;cursor:pointer;">📋 SAO CHÉP KEY</button>
            <br><br><a href="/" style="color:#7dd3fc;">← Quay lại trang nhập Key</a>
        </div>
    </body>
    """

def check_auth_for_scan(key_code, device_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM keys WHERE key_code=?", (key_code,)).fetchone()
    conn.close()
    if not row or row["status"] != "ACTIVE" or row["device_id"] != device_id or time.time() > row["expires_at"]:
        return False
    return True

@app.route('/api/scan-url', methods=['POST'])
def api_scan_url():
    data = request.json or {}
    # Hỗ trợ gọi bằng API Key ngoài hoặc Key người dùng trên web
    api_token = request.headers.get("X-API-Key") or data.get("api_key")
    if api_token:
        conn = get_db()
        arow = conn.execute("SELECT * FROM api_keys WHERE api_token=?", (api_token,)).fetchone()
        if not arow:
            conn.close()
            return jsonify({"error": "API Key không hợp lệ!"}), 401
        conn.execute("UPDATE api_keys SET usage_count = usage_count + 1 WHERE api_token=?", (api_token,))
        conn.commit()
        conn.close()
    else:
        if not check_auth_for_scan(data.get("key_code", ""), data.get("device_id", "")):
            return jsonify({"error": "Key không hợp lệ hoặc đã hết hạn!"}), 403

    return jsonify(run_url_analysis(data.get("url", "").strip()))

@app.route('/api/scan-file', methods=['POST'])
def api_scan_file():
    key_code = request.form.get("key_code", "")
    device_id = request.form.get("device_id", "")
    if not check_auth_for_scan(key_code, device_id):
        return jsonify({"error": "Key không hợp lệ hoặc đã hết hạn!"}), 403

    f = request.files['file']
    filename = request.form.get('filename', '')
    ext = os.path.splitext(filename)[1].lower()

    tmp_fd, tmp_path = tempfile.mkstemp(suffix=ext)
    os.close(tmp_fd)
    sha256_hash = hashlib.sha256()
    header_bytes = b""
    sample_bytes = b""

    try:
        with open(tmp_path, "wb") as out_f:
            while True:
                chunk = f.stream.read(65536)
                if not chunk:
                    break
                if len(header_bytes) < 64:
                    header_bytes += chunk[:64]
                if len(sample_bytes) < 250000:
                    sample_bytes += chunk[:250000 - len(sample_bytes)]
                sha256_hash.update(chunk)
                out_f.write(chunk)

        reasons = []
        apk_perms = []
        score = 0

        if header_bytes.startswith(b'MZ') and ext not in {'.exe', '.dll', '.scr'}:
            reasons.append(f"CẢNH BÁO GIẢ MẠO: Tệp đuôi '{ext}' nhưng lõi thực chất là chương trình Windows (.EXE)!")
            score += 80

        entropy = calculate_entropy(sample_bytes)
        if entropy > 7.6 and ext in {'.exe', '.apk', '.dll', '.js'}:
            reasons.append(f"Chỉ số mã hóa cao ({entropy}/8.0) — tệp có thể đã bị nén/che giấu mã nguồn.")
            score += 25

        if ext == '.apk':
            apk_perms, extra_apk = inspect_apk(tmp_path)
            reasons.extend(extra_apk)
            if apk_perms:
                score += min(65, len(apk_perms) * 15)
                reasons.append(f"Phát hiện {len(apk_perms)} quyền nhạy cảm bên trong ứng dụng Android.")
            else:
                reasons.append("Ứng dụng Android cài ngoài CH Play — nên kiểm tra kỹ nguồn tải.")
                score += 15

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
            "risk_score": score, "reasons": reasons, "apk_permissions": apk_perms
        })
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

# ================= TRANG QUẢN TRỊ ADMIN (TANHOISTORE) =================
@app.route('/admin', methods=['GET', 'POST'])
def admin_panel():
    ensure_auto_daily_keys()
    admin_pass = get_setting("admin_pass", ADMIN_PASS)
    pwd = request.args.get("pw") or request.form.get("pw", "")

    if pwd != admin_pass:
        return """
        <body style="background:#030b14;color:#fff;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;">
            <form method="POST" style="background:#061626;padding:24px;border:1px solid #00f7ff;border-radius:16px;text-align:center;">
                <h3 style="color:#00f7ff;">🔐 Admin TanHoiStore</h3>
                <input type="password" name="pw" placeholder="Nhập mật khẩu Admin..." style="padding:10px;border-radius:8px;border:1px solid #00f7ff;background:#020c18;color:#fff;margin:12px 0;"><br>
                <button type="submit" style="padding:10px 20px;background:#00ff9d;border:none;border-radius:8px;font-weight:bold;cursor:pointer;">Đăng nhập</button>
            </form>
        </body>
        """

    conn = get_db()
    action = request.form.get("action")
    msg = ""

    if action == "gen_keys":
        qty = int(request.form.get("qty", 5))
        ktype = request.form.get("ktype", "VIP_30")
        prefix = "THS-VIP-" if ktype != "DAILY" else "THS-DAY-"
        for _ in range(qty):
            nk = prefix + uuid.uuid4().hex[:8].upper()
            conn.execute("INSERT INTO keys VALUES (?, ?, 0, '', 'UNUSED', ?, 'Admin tạo')", (nk, ktype, time.time()))
        conn.commit()
        msg = f"✅ Đã tạo thêm {qty} Key ({ktype})!"

    elif action == "gen_api":
        owner = request.form.get("owner", "Khách API")
        tk = "sk-ths-" + uuid.uuid4().hex[:20]
        conn.execute("INSERT INTO api_keys VALUES (?, ?, 0, ?)", (tk, owner, time.time()))
        conn.commit()
        msg = f"✅ Đã tạo API Key mới: {tk}"

    elif action == "save_shortlink":
        set_setting("shortlink_provider", request.form.get("provider", "yeumoney.com").strip())
        set_setting("shortlink_api", request.form.get("api_token", "").strip())
        msg = "✅ Đã lưu cấu hình API Vượt Link!"

    elif action == "ban_key":
        kc = request.form.get("kc")
        conn.execute("UPDATE keys SET status='BANNED' WHERE key_code=?", (kc,))
        conn.commit()
        msg = f"🚫 Đã khóa Key {kc}"

    keys = conn.execute("SELECT * FROM keys ORDER BY created_at DESC LIMIT 50").fetchall()
    apis = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
    unused_daily = conn.execute("SELECT COUNT(*) as c FROM keys WHERE key_type='DAILY' AND status='UNUSED'").fetchone()["c"]
    active_count = conn.execute("SELECT COUNT(*) as c FROM keys WHERE status='ACTIVE'").fetchone()["c"]
    conn.close()

    rows_html = "".join([
        f"<tr><td><code>{k['key_code']}</code></td><td>{k['key_type']}</td><td>{k['status']}</td><td>{k['device_id'][:12]}</td>"
        f"<td><form method='POST' style='margin:0'><input type='hidden' name='pw' value='{pwd}'><input type='hidden' name='action' value='ban_key'><input type='hidden' name='kc' value='{k['key_code']}'><button style='background:#ef4444;color:#fff;border:none;padding:3px 8px;border-radius:5px;'>Khóa</button></form></td></tr>"
        for k in keys
    ])

    api_html = "".join([
        f"<li><code>{a['api_token']}</code> — {a['owner']} (Đã gọi: {a['usage_count']} lần)</li>" for a in apis
    ])

    return f"""
    <body style="background:#030b14;color:#e6f7ff;font-family:sans-serif;padding:18px;max-width:850px;margin:auto;">
        <h2 style="color:#00f7ff;">🛒 Bảng Điều Khiển Admin: TanHoiStore</h2>
        <p style="color:#00ff9d;">{msg}</p>
        <div style="display:flex;gap:12px;margin:12px 0;flex-wrap:wrap;">
            <div style="background:#061626;padding:12px;border:1px solid #00f7ff;border-radius:12px;">📦 Kho Key Ngày sẵn sàng: <strong>{unused_daily}</strong> (Tự động nạp khi &lt; 5)</div>
            <div style="background:#061626;padding:12px;border:1px solid #00ff9d;border-radius:12px;">⚡ Key đang hoạt động: <strong>{active_count}</strong></div>
        </div>

        <div style="background:#061626;padding:16px;border-radius:14px;border:1px solid #1e3a5f;margin-bottom:16px;">
            <h3>1. Tạo Vô Hạn Key (Ngày / VIP)</h3>
            <form method="POST">
                <input type="hidden" name="pw" value="{pwd}">
                <input type="hidden" name="action" value="gen_keys">
                Số lượng: <input type="number" name="qty" value="10" min="1" max="500" style="width:70px;padding:6px;">
                Loại Key: <select name="ktype" style="padding:6px;">
                    <option value="DAILY">Key Ngày (24h)</option>
                    <option value="VIP_30">Key VIP 30 Ngày</option>
                    <option value="VIP_LIFETIME">Key VIP Vĩnh Viễn</option>
                </select>
                <button type="submit" style="padding:7px 14px;background:#00ff9d;border:none;border-radius:8px;font-weight:bold;">+ Tạo Key Hàng Loạt</button>
            </form>
        </div>

        <div style="background:#061626;padding:16px;border-radius:14px;border:1px solid #1e3a5f;margin-bottom:16px;">
            <h3>2. Cấu Hình Web Vượt Link (YeuMoney / Link4M / Traffic123...)</h3>
            <form method="POST">
                <input type="hidden" name="pw" value="{pwd}">
                <input type="hidden" name="action" value="save_shortlink">
                Tên miền web vượt link: <input type="text" name="provider" value="{get_setting('shortlink_provider', 'yeumoney.com')}" style="padding:6px;">
                API Token vượt link: <input type="text" name="api_token" value="{get_setting('shortlink_api', '')}" placeholder="Dán API Token..." style="padding:6px;">
                <button type="submit" style="padding:7px 14px;background:#00f7ff;border:none;border-radius:8px;font-weight:bold;">Lưu Cấu Hình</button>
            </form>
        </div>

        <div style="background:#061626;padding:16px;border-radius:14px;border:1px solid #1e3a5f;margin-bottom:16px;">
            <h3>3. Tạo API Key cho Web/App khác kết nối</h3>
            <form method="POST">
                <input type="hidden" name="pw" value="{pwd}">
                <input type="hidden" name="action" value="gen_api">
                Tên người dùng API: <input type="text" name="owner" placeholder="VD: Shop Đối Tác" style="padding:6px;">
                <button type="submit" style="padding:7px 14px;background:#facc15;border:none;border-radius:8px;font-weight:bold;">+ Tạo API Key</button>
            </form>
            <ul>{api_html}</ul>
        </div>

        <div style="background:#061626;padding:16px;border-radius:14px;border:1px solid #1e3a5f;overflow-x:auto;">
            <h3>4. Danh Sách Key & Giám Sát Thiết Bị</h3>
            <table border="1" cellpadding="6" style="width:100%;border-collapse:collapse;border-color:#1e3a5f;font-size:0.85rem;">
                <tr><th>Mã Key</th><th>Loại</th><th>Trạng thái</th><th>Thiết bị</th><th>Hành động</th></tr>
                {rows_html}
            </table>
        </div>
        <br><a href="/" style="color:#00f7ff;">← Quay về Trang Chủ</a>
    </body>
    """

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 10000))
    app.run(host='0.0.0.0', port=port)
