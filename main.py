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
import urllib.parse
import requests
from flask import Flask, request, jsonify, render_template_string, redirect

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = None

# Cấu hình cơ bản
VT_API_KEY = os.environ.get("VT_API_KEY", "")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "TanHoiStore2026")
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
    c.execute("""CREATE TABLE IF NOT EXISTS pending_claims (
        session_token TEXT PRIMARY KEY,
        device_id TEXT,
        created_at REAL,
        claimed INTEGER DEFAULT 0
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_code TEXT,
        target TEXT,
        risk_score INTEGER,
        status TEXT,
        created_at REAL
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS settings (
        k TEXT PRIMARY KEY,
        v TEXT
    )""")
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('shortlink_domain', 'yeumoney.com')")
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('shortlink_token', '')")
    c.execute("INSERT OR IGNORE INTO settings (k, v) VALUES ('shortlink_api_tpl', 'https://yeumoney.com/QL_api.php?token={token}&format=json&url={url}')")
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
    """Tự động bổ sung kho Key Ngày nếu số lượng chưa dùng dưới 5"""
    conn = get_db()
    now = time.time()
    unused = conn.execute("SELECT COUNT(*) as cnt FROM keys WHERE key_type='DAILY' AND status='UNUSED'").fetchone()["cnt"]
    if unused < 5:
        for _ in range(10 - unused):
            new_k = "THS-DAY-" + uuid.uuid4().hex[:8].upper()
            conn.execute(
                "INSERT INTO keys (key_code, key_type, expires_at, device_id, status, created_at, note) VALUES (?, 'DAILY', 0, '', 'UNUSED', ?, 'Auto Refill')",
                (new_k, now)
            )
    conn.commit()
    conn.close()

ensure_auto_daily_keys()

def inspect_apk(file_path):
    found_perms = []
    extra_info = []
    try:
        with zipfile.ZipFile(file_path, 'r') as z:
            names = z.namelist()
            dex_count = sum(1 for n in names if n.endswith('.dex'))
            so_count = sum(1 for n in names if n.endswith('.so'))
            extra_info.append(f"Cấu trúc gói APK: {dex_count} tệp mã thực thi (.dex), {so_count} thư viện gốc (.so).")
            if 'AndroidManifest.xml' in names:
                raw_bytes = z.read('AndroidManifest.xml')
                text_utf8 = raw_bytes.decode('utf-8', errors='ignore')
                text_utf16 = raw_bytes.decode('utf-16le', errors='ignore')
                combined = text_utf8 + "\n" + text_utf16
                for perm, desc in DANGEROUS_APK_PERMS.items():
                    if perm in combined:
                        found_perms.append(f"{perm} — {desc}")
    except Exception:
        extra_info.append("Gói APK được mã hóa hoặc nén đặc biệt.")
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
        reasons.append("Không có chứng chỉ bảo mật HTTPS — dữ liệu dễ bị đánh cắp.")
        score += 25
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        reasons.append("Sử dụng địa chỉ IP trực tiếp thay vì tên miền hợp pháp.")
        score += 40
    if "@" in url or url.count("-") > 3:
        reasons.append("Cấu trúc URL chứa ký tự gây nhiễu thường gặp ở trang giả mạo.")
        score += 30
    if any(k in url.lower() for k in ["freefire", "garena", "napthe", "nhanqua", "hack", "mod"]) and not any(d in url.lower() for d in ["garena.vn", "ff.garena.com"]):
        reasons.append("Tên miền chứa từ khóa game/nhận quà nhưng không thuộc trang chủ chính thức (Dấu hiệu web lừa đảo tài khoản).")
        score += 45

    if VT_API_KEY:
        try:
            vt = requests.post("https://www.virustotal.com/api/v3/urls", headers={"x-apikey": VT_API_KEY}, data={"url": url}, timeout=8)
            if vt.status_code == 200:
                aid = vt.json()['data']['id']
                rep = requests.get(f"https://www.virustotal.com/api/v3/analyses/{aid}", headers={"x-apikey": VT_API_KEY}, timeout=8).json()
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
    return {"status": status, "title": title, "summary": summary, "risk_score": score, "reasons": reasons, "apk_permissions": []}

HTML_MAIN = """<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SafeCheck VN — Cloud Security Engine 4.0</title>
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;700&family=JetBrains+Mono:wght@500;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #070d14;
            --card: #0c141d;
            --neon: #00f5a0;
            --cyan: #00d9f5;
            --danger: #ff4757;
            --warn: #ffa502;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Space Grotesk', sans-serif;
            background: var(--bg);
            color: #e2e8f0;
            min-height: 100vh;
            padding: 20px 14px 50px;
            display: flex;
            flex-direction: column;
            align-items: center;
        }
        .wrap { width: 100%; max-width: 520px; }
        .neon-card {
            background: var(--card);
            border: 1.5px solid var(--neon);
            border-radius: 18px;
            padding: 22px 18px;
            box-shadow: 0 0 22px rgba(0, 245, 160, 0.18), inset 0 0 12px rgba(0, 245, 160, 0.05);
            margin-bottom: 18px;
        }
        .badge-top {
            display: block; width: fit-content; margin: 0 auto 12px;
            padding: 5px 16px; border-radius: 99px;
            border: 1px solid var(--cyan); background: rgba(0, 217, 245, 0.08);
            color: var(--cyan); font-family: 'JetBrains Mono', monospace;
            font-size: 0.72rem; letter-spacing: 1px;
        }
        h1 {
            text-align: center; font-size: 1.9rem; font-weight: 700;
            background: linear-gradient(90deg, #00f5a0, #00d9f5);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .sub { text-align: center; color: #94a3b8; font-size: 0.86rem; margin-top: 6px; line-height: 1.4; }
        .status-row {
            display: flex; align-items: center; justify-content: center; gap: 8px;
            margin-top: 14px; font-size: 0.85rem;
        }
        .pill-wait {
            background: rgba(255, 165, 2, 0.15); border: 1px solid var(--warn);
            color: #ffd32a; padding: 3px 12px; border-radius: 99px; font-weight: 700; font-size: 0.78rem;
        }
        .pill-ok {
            background: rgba(0, 245, 160, 0.15); border: 1px solid var(--neon);
            color: var(--neon); padding: 3px 12px; border-radius: 99px; font-weight: 700; font-size: 0.78rem;
        }
        .input-key {
            width: 100%; margin-top: 16px; padding: 14px;
            background: #060a0f; border: 1px solid #1e293b; border-radius: 12px;
            color: var(--neon); font-family: 'JetBrains Mono', monospace;
            font-size: 0.9rem; text-align: center; outline: none;
        }
        .input-key:focus { border-color: var(--neon); box-shadow: 0 0 12px rgba(0,245,160,0.2); }
        .btn-main {
            width: 100%; margin-top: 12px; padding: 14px; border: none; border-radius: 12px;
            background: linear-gradient(90deg, #00f5a0, #00d9f5);
            color: #041014; font-family: inherit; font-weight: 700; font-size: 0.95rem;
            cursor: pointer; transition: 0.2s;
        }
        .btn-main:active { transform: scale(0.98); }
        .btn-getkey {
            width: 100%; margin-top: 10px; padding: 12px; border-radius: 12px;
            background: rgba(0, 217, 245, 0.08); border: 1px solid var(--cyan);
            color: var(--cyan); font-family: inherit; font-weight: 700; font-size: 0.85rem;
            cursor: pointer;
        }
        .divider { height: 1px; background: rgba(255,255,255,0.08); margin: 18px 0 14px; }
        .admin-link {
            display: block; text-align: center; color: #f8fafc; text-decoration: none;
            font-weight: 700; font-size: 0.95rem;
        }
        .notice-title { color: #ff6b81; font-weight: 700; font-size: 0.92rem; margin-bottom: 10px; }
        .notice-list { list-style: none; font-size: 0.85rem; color: #cbd5e1; line-height: 1.65; }
        .notice-list li { margin-bottom: 6px; padding-left: 14px; position: relative; }
        .notice-list li::before { content: "•"; color: var(--neon); position: absolute; left: 0; font-weight: bold; }
        .hl-red { color: #ff4757; font-weight: 700; }
        .hl-cyan { color: var(--cyan); font-weight: 700; }

        /* Scanner Panel */
        #scanner-area { display: none; }
        .tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 14px; }
        .tab {
            padding: 10px; border-radius: 10px; border: 1px solid #1e293b;
            background: #060a0f; color: #94a3b8; font-weight: 700; cursor: pointer;
        }
        .tab.active { border-color: var(--neon); color: var(--neon); background: rgba(0,245,160,0.08); }
        .drop-box {
            border: 1.5px dashed var(--cyan); border-radius: 12px; padding: 24px 12px;
            text-align: center; background: #060a0f; cursor: pointer; font-size: 0.88rem;
        }
        .res-box { margin-top: 16px; padding: 14px; border-radius: 12px; background: #060a0f; border: 1px solid #334155; font-size: 0.86rem; line-height: 1.55; }
        .perm-tag { display: inline-block; background: rgba(255,71,87,0.15); border: 1px solid #ff4757; color: #ff6b81; padding: 2px 8px; border-radius: 6px; font-size: 0.75rem; margin: 3px 2px; font-family: 'JetBrains Mono', monospace; }
        .hist-row { display: flex; justify-content: space-between; padding: 8px 10px; background: #060a0f; border-radius: 8px; margin-top: 6px; font-size: 0.8rem; border: 1px solid #1e293b; }
    </style>
</head>
<body>
    <div class="wrap">
        <!-- KHUNG 1: XÁC THỰC KEY -->
        <div class="neon-card">
            <span class="badge-top">CLOUD SECURITY ENGINE 4.0</span>
            <h1>SafeCheck VN</h1>
            <p class="sub">Hệ thống xác thực Key & Phân tích mã độc đa tầng 24/7</p>

            <div class="status-row">
                <span style="color:#94a3b8;">Trạng thái:</span>
                <span id="statusPill" class="pill-wait">Chờ xác thực Key</span>
            </div>

            <div id="authSection">
                <input type="text" id="keyInput" class="input-key" placeholder="Dán mã Key của bạn vào đây...">
                <button class="btn-main" onclick="activateKey()">⚡ KÍCH HOẠT HỆ THỐNG</button>
                <button class="btn-getkey" onclick="requestDailyKey()">🔗 LẤY KEY NGÀY MIỄN PHÍ (VƯỢT LINK)</button>
            </div>

            <div id="activeKeyInfo" style="display:none; text-align:center; margin-top:14px;">
                <div style="font-family:'JetBrains Mono', monospace; color:var(--neon); font-size:0.88rem;" id="keyMeta"></div>
                <button onclick="logoutKey()" style="margin-top:8px; background:none; border:1px solid #334155; color:#94a3b8; padding:4px 12px; border-radius:8px; font-size:0.75rem; cursor:pointer;">Đổi Key khác</button>
            </div>

            <div class="divider"></div>
            <a href="/admin" class="admin-link">Admin: TanHoiStore 🛒</a>
        </div>

        <!-- KHUNG 2: CÔNG CỤ QUÉT MÃ ĐỘC (MỞ KHI CÓ KEY) -->
        <div class="neon-card" id="scanner-area">
            <div class="tabs">
                <button class="tab active" onclick="setTab('url', this)">🌐 Quét Link (URL)</button>
                <button class="tab" onclick="setTab('file', this)">📦 Quét APK / Mọi File</button>
            </div>

            <div id="tab-url">
                <input type="text" id="urlTarget" class="input-key" style="margin-top:0; text-align:left;" placeholder="Dán link nghi ngờ (VD: https://nhanqua-ff.xyz)...">
            </div>

            <div id="tab-file" style="display:none;">
                <div class="drop-box" onclick="document.getElementById('fileTarget').click()">
                    🧬 <strong>Chạm để chọn File / APK</strong><br>
                    <span style="color:#64748b; font-size:0.78rem;">Hỗ trợ mọi định dạng (Không giới hạn dung lượng)</span>
                    <div id="pickedName" style="color:var(--neon); margin-top:6px; font-family:'JetBrains Mono',monospace;"></div>
                </div>
                <input type="file" id="fileTarget" style="display:none;" onchange="pickFile(this.files[0])">
            </div>

            <button class="btn-main" id="btnScan" onclick="runScan()">🔍 BẮT ĐẦU PHÂN TÍCH MÃ ĐỘC</button>
            <div id="scanOutput"></div>

            <div style="margin-top:16px;">
                <div style="font-size:0.82rem; color:var(--cyan); font-weight:700;">📂 Kho dữ liệu lịch sử riêng của Key này:</div>
                <div id="keyHistoryList"><div style="color:#64748b; font-size:0.78rem; margin-top:4px;">Chưa có dữ liệu quét nào.</div></div>
            </div>
        </div>

        <!-- KHUNG 3: LƯU Ý BẢO MẬT -->
        <div class="neon-card">
            <div class="notice-title">⚠️ Lưu ý bảo mật & Quy định sử dụng:</div>
            <ul class="notice-list">
                <li>Mỗi mã Key chỉ gắn cố định với <span class="hl-cyan">1 thiết bị duy nhất</span>. Nếu cố tình chia sẻ Key cho máy khác, hệ thống sẽ báo <span class="hl-red">"KEY SẼ BỊ KHÓA"</span> và vô hiệu hóa vĩnh viễn.</li>
                <li>Key Ngày có hiệu lực <span class="hl-cyan">24 giờ</span> kể từ lúc vượt link thành công. Kho Key tự động cập nhật liên tục khi gần hết.</li>
                <li>Mỗi Key sở hữu <span class="hl-cyan">kho dữ liệu lịch sử riêng biệt</span>, không trùng lặp với người dùng khác.</li>
            </ul>
        </div>
    </div>

    <script>
        function getDeviceId() {
            let id = localStorage.getItem('ths_device_id');
            if (!id) {
                id = 'DEV-' + Math.random().toString(36).substring(2, 10).toUpperCase();
                localStorage.setItem('ths_device_id', id);
            }
            return id;
        }

        let currentTab = 'url';
        let chosenFile = null;

        function setTab(t, btn) {
            currentTab = t;
            document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
            btn.classList.add('active');
            document.getElementById('tab-url').style.display = t === 'url' ? 'block' : 'none';
            document.getElementById('tab-file').style.display = t === 'file' ? 'block' : 'none';
            document.getElementById('scanOutput').innerHTML = '';
        }

        function pickFile(f) {
            if (!f) return;
            chosenFile = f;
            document.getElementById('pickedName').innerText = f.name + ' (' + (f.size/(1024*1024)).toFixed(2) + ' MB)';
        }

        async function activateKey(autoKey) {
            const k = (autoKey || document.getElementById('keyInput').value).trim();
            if (!k) return alert('Vui lòng nhập mã Key!');
            const res = await fetch('/api/verify-key', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key_code: k, device_id: getDeviceId() })
            });
            const data = await res.json();
            if (!data.ok) {
                alert(data.msg);
                localStorage.removeItem('ths_active_key');
                return;
            }
            localStorage.setItem('ths_active_key', k);
            document.getElementById('statusPill').className = 'pill-ok';
            document.getElementById('statusPill').innerText = 'Đã kích hoạt';
            document.getElementById('authSection').style.display = 'none';
            document.getElementById('activeKeyInfo').style.display = 'block';
            document.getElementById('keyMeta').innerText = `KEY: ${k} | Hạn: ${data.expire_text}`;
            document.getElementById('scanner-area').style.display = 'block';
            renderHistory(data.history || []);
        }

        function logoutKey() {
            localStorage.removeItem('ths_active_key');
            location.reload();
        }

        function requestDailyKey() {
            window.location.href = '/get-daily-key?device_id=' + encodeURIComponent(getDeviceId());
        }

        function renderHistory(list) {
            const box = document.getElementById('keyHistoryList');
            if (!list.length) {
                box.innerHTML = '<div style="color:#64748b; font-size:0.78rem; margin-top:4px;">Chưa có dữ liệu quét nào.</div>';
                return;
            }
            box.innerHTML = list.map(i => `
                <div class="hist-row">
                    <span style="max-width:72%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${i.target}</span>
                    <span style="color:${i.risk_score>=60?'#ff4757':(i.risk_score>=25?'#ffa502':'#00f5a0')}; font-weight:700;">${i.risk_score}/100</span>
                </div>
            `).join('');
        }

        async function calcSHA256(file) {
            const buf = await file.arrayBuffer();
            const hash = await crypto.subtle.digest('SHA-256', buf);
            return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
        }

        async function runScan() {
            const k = localStorage.getItem('ths_active_key');
            const dev = getDeviceId();
            const out = document.getElementById('scanOutput');
            const btn = document.getElementById('btnScan');

            if (currentTab === 'url') {
                const url = document.getElementById('urlTarget').value.trim();
                if (!url) return alert('Vui lòng dán đường link!');
                btn.disabled = true; btn.innerText = '⏳ ĐANG PHÂN TÍCH...';
                const res = await fetch('/api/scan-url', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ key_code: k, device_id: dev, url })
                });
                const d = await res.json();
                btn.disabled = false; btn.innerText = '🔍 BẮT ĐẦU PHÂN TÍCH MÃ ĐỘC';
                if (!d.ok) { alert(d.msg); return logoutKey(); }
                showResult(d.result);
                renderHistory(d.history || []);
            } else {
                if (!chosenFile) return alert('Vui lòng chọn tệp tin!');
                btn.disabled = true; btn.innerText = '⏳ ĐANG QUÉT TỆP...';
                if (chosenFile.size > 85 * 1024 * 1024) {
                    const sha = await calcSHA256(chosenFile);
                    const res = await fetch('/api/scan-hash', {
                        method: 'POST', headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({ key_code: k, device_id: dev, filename: chosenFile.name, size: chosenFile.size, sha256: sha })
                    });
                    const d = await res.json();
                    btn.disabled = false; btn.innerText = '🔍 BẮT ĐẦU PHÂN TÍCH MÃ ĐỘC';
                    if (!d.ok) { alert(d.msg); return logoutKey(); }
                    showResult(d.result);
                    renderHistory(d.history || []);
                } else {
                    const form = new FormData();
                    form.append('key_code', k);
                    form.append('device_id', dev);
                    form.append('file', chosenFile);
                    const res = await fetch('/api/scan-file', { method: 'POST', body: form });
                    const d = await res.json();
                    btn.disabled = false; btn.innerText = '🔍 BẮT ĐẦU PHÂN TÍCH MÃ ĐỘC';
                    if (!d.ok) { alert(d.msg); return logoutKey(); }
                    showResult(d.result);
                    renderHistory(d.history || []);
                }
            }
        }

        function showResult(r) {
            const color = r.status === 'danger' ? '#ff4757' : (r.status === 'warning' ? '#ffa502' : '#00f5a0');
            const perms = (r.apk_permissions && r.apk_permissions.length)
                ? `<div style="margin-top:8px;"><strong>📱 Quyền nhạy cảm trong APK:</strong><br>${r.apk_permissions.map(p=>`<span class="perm-tag">${p}</span>`).join('')}</div>` : '';
            document.getElementById('scanOutput').innerHTML = `
                <div class="res-box" style="border-color:${color};">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <strong style="color:${color}; font-size:0.95rem;">${r.title}</strong>
                        <span style="font-family:'JetBrains Mono',monospace; font-weight:700; color:${color};">${r.risk_score}/100</span>
                    </div>
                    <p style="color:#cbd5e1; margin:6px 0;">${r.summary}</p>
                    <ul style="padding-left:18px; color:#94a3b8;">${r.reasons.map(x=>`<li>${x}</li>`).join('')}</ul>
                    ${perms}
                </div>
            `;
        }

        window.onload = () => {
            const saved = localStorage.getItem('ths_active_key');
            if (saved) activateKey(saved);
        };
    </script>
</body>
</html>
"""

def validate_key_access(key_code, device_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM keys WHERE key_code=?", (key_code,)).fetchone()
    now = time.time()
    if not row:
        conn.close()
        return False, "❌ Mã Key không tồn tại!", None
    if row["status"] == "LOCKED":
        conn.close()
        return False, "🚨 KEY SẼ BỊ KHÓA: Mã Key này đã bị khóa vĩnh viễn do phát hiện chia sẻ sang thiết bị khác!", None
    if row["status"] == "UNUSED":
        exp = now + 86400 if row["key_type"] == "DAILY" else (now + 86400 * 30 if row["key_type"] == "VIP_30D" else 0)
        conn.execute("UPDATE keys SET status='ACTIVE', device_id=?, expires_at=? WHERE key_code=?", (device_id, exp, key_code))
        conn.commit()
        row = conn.execute("SELECT * FROM keys WHERE key_code=?", (key_code,)).fetchone()
    else:
        if row["device_id"] and row["device_id"] != device_id:
            conn.execute("UPDATE keys SET status='LOCKED', note='Vi pham chia se nhieu thiet bi' WHERE key_code=?", (key_code,))
            conn.commit()
            conn.close()
            return False, "🚨 KEY SẼ BỊ KHÓA! Hệ thống phát hiện Key đang dùng trên thiết bị lạ và đã khóa vĩnh viễn.", None
        if row["expires_at"] > 0 and now > row["expires_at"]:
            conn.execute("UPDATE keys SET status='EXPIRED' WHERE key_code=?", (key_code,))
            conn.commit()
            conn.close()
            return False, "⌛ Key Ngày đã hết hạn 24h! Vui lòng vượt link để lấy Key mới.", None
    conn.close()
    ensure_auto_daily_keys()
    return True, "OK", row

@app.route('/')
def index():
    return render_template_string(HTML_MAIN)

@app.route('/get-daily-key')
def get_daily_key():
    device_id = request.args.get('device_id', 'UNKNOWN')
    session_token = uuid.uuid4().hex
    conn = get_db()
    conn.execute("INSERT INTO pending_claims (session_token, device_id, created_at, claimed) VALUES (?, ?, ?, 0)", (session_token, device_id, time.time()))
    conn.commit()
    conn.close()

    base_url = request.host_url.rstrip('/')
    if base_url.startswith("http://") and "onrender.com" in base_url:
        base_url = base_url.replace("http://", "https://", 1)
    claim_url = f"{base_url}/claim?token={session_token}"

    api_token = get_setting("shortlink_token", "").strip()
    api_tpl = get_setting("shortlink_api_tpl", "").strip()

    if not api_token:
        return f"""
        <body style="background:#070d14;color:#ff4757;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;padding:20px;text-align:center;">
            <div style="border:1.5px solid #ff4757;padding:25px;border-radius:16px;max-width:420px;background:#0c141d;">
                <h3>⚠️ CHƯA CẤU HÌNH API VƯỢT LINK</h3>
                <p style="color:#cbd5e1;font-size:0.9rem;margin:12px 0;">Admin chưa dán API Token vượt link vào hệ thống nên chưa thể tạo link vượt.</p>
                <a href="/" style="color:#00d9f5;">← Quay lại trang chủ</a>
            </div>
        </body>"""

    # Gọi API YeuMoney kèm User-Agent trình duyệt thật để không bị chặn IP
    encoded_url = urllib.parse.quote(claim_url, safe='')
    req_url = api_tpl.replace("{token}", api_token).replace("{url}", encoded_url)
    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
        "Accept": "application/json, text/plain, */*"
    }

    try:
        r = requests.get(req_url, headers=headers, timeout=12)
        raw_text = r.text.strip()
        short_url = ""

        # Xử lý cả định dạng JSON lẫn TEXT từ YeuMoney
        try:
            data = json.loads(raw_text)
            short_url = data.get("shortenedUrl") or data.get("short_url") or data.get("url") or ""
            if not short_url and data.get("status") == "error":
                err_msg = data.get("message") or raw_text
                return f"""
                <body style="background:#070d14;color:#ff4757;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;padding:20px;text-align:center;">
                    <div style="border:1.5px solid #ff4757;padding:25px;border-radius:16px;max-width:420px;background:#0c141d;">
                        <h3>❌ LỖI TỪ WEB VƯỢT LINK</h3>
                        <p style="color:#cbd5e1;font-size:0.88rem;margin:12px 0;">Phản hồi hệ thống: <code>{err_msg}</code></p>
                        <a href="/" style="color:#00d9f5;">← Quay lại trang chủ</a>
                    </div>
                </body>"""
        except Exception:
            if raw_text.startswith("http"):
                short_url = raw_text

        if short_url and short_url.startswith("http"):
            return redirect(short_url)

        return f"""
        <body style="background:#070d14;color:#ffa502;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;padding:20px;text-align:center;">
            <div style="border:1.5px solid #ffa502;padding:25px;border-radius:16px;max-width:420px;background:#0c141d;">
                <h3>⚠️ KHÔNG TẠO ĐƯỢC LINK VƯỢT</h3>
                <p style="color:#cbd5e1;font-size:0.85rem;margin:12px 0;">Vui lòng kiểm tra lại API Token trong trang Admin.<br>Chi tiết: <code>{raw_text[:150]}</code></p>
                <a href="/" style="color:#00d9f5;">← Quay lại trang chủ</a>
            </div>
        </body>"""

    except Exception as e:
        return f"""
        <body style="background:#070d14;color:#ff4757;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;padding:20px;text-align:center;">
            <div style="border:1.5px solid #ff4757;padding:25px;border-radius:16px;max-width:420px;background:#0c141d;">
                <h3>❌ LỖI KẾT NỐI MÁY CHỦ VƯỢT LINK</h3>
                <p style="color:#cbd5e1;font-size:0.85rem;margin:12px 0;">{str(e)}</p>
                <a href="/" style="color:#00d9f5;">← Quay lại trang chủ</a>
            </div>
        </body>"""

@app.route('/claim')
def claim_key():
    token = request.args.get('token', '')
    conn = get_db()
    sess = conn.execute("SELECT * FROM pending_claims WHERE session_token=?", (token,)).fetchone()
    if not sess:
        conn.close()
        return "<body style='background:#070d14;color:#ff4757;font-family:sans-serif;text-align:center;padding-top:80px;'><h2>❌ Phiên vượt link không hợp lệ! Vui lòng quay lại trang chủ để lấy link vượt mới.</h2><a href='/' style='color:#00d9f5;'>← Về trang chủ</a></body>"
    if sess["claimed"] == 1:
        conn.close()
        return "<body style='background:#070d14;color:#ffa502;font-family:sans-serif;text-align:center;padding-top:80px;'><h2>⚠️ Link nhận Key này đã được sử dụng! Mỗi lần vượt link chỉ nhận được 1 Key.</h2><a href='/' style='color:#00d9f5;'>← Về trang chủ</a></body>"

    # Đánh dấu phiên đã nhận Key để chống F5 lấy nhiều Key
    conn.execute("UPDATE pending_claims SET claimed=1 WHERE session_token=?", (token,))
    conn.commit()
    conn.close()

    ensure_auto_daily_keys()
    conn = get_db()
    row = conn.execute("SELECT * FROM keys WHERE key_type='DAILY' AND status='UNUSED' LIMIT 1").fetchone()
    if not row:
        new_k = "THS-DAY-" + uuid.uuid4().hex[:8].upper()
        conn.execute("INSERT INTO keys (key_code, key_type, expires_at, device_id, status, created_at, note) VALUES (?, 'DAILY', 0, '', 'UNUSED', ?, 'Instant')", (new_k, time.time()))
        conn.commit()
        key_code = new_k
    else:
        key_code = row["key_code"]
    conn.close()
    ensure_auto_daily_keys()

    return f"""
    <!DOCTYPE html>
    <html lang="vi">
    <head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Nhận Key Ngày</title></head>
    <body style="background:#070d14;color:#fff;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;padding:16px;">
        <div style="background:#0c141d;border:1.5px solid #00f5a0;border-radius:18px;padding:28px;max-width:420px;width:100%;text-align:center;box-shadow:0 0 25px rgba(0,245,160,0.2);">
            <h2 style="color:#00f5a0;margin-bottom:10px;">🎉 VƯỢT LINK THÀNH CÔNG!</h2>
            <p style="color:#94a3b8;font-size:0.9rem;">Mã Key Ngày (24h) của bạn là:</p>
            <div id="kBox" style="background:#060a0f;border:1px solid #00d9f5;padding:14px;border-radius:12px;font-family:monospace;font-size:1.15rem;color:#00d9f5;margin:16px 0;font-weight:bold;">{key_code}</div>
            <button onclick="navigator.clipboard.writeText('{key_code}');alert('Đã sao chép Key!');" style="background:linear-gradient(90deg,#00f5a0,#00d9f5);border:none;padding:12px 24px;border-radius:10px;font-weight:bold;cursor:pointer;color:#041014;">📋 SAO CHÉP KEY</button>
            <div style="margin-top:16px;"><a href="/" style="color:#94a3b8;font-size:0.85rem;">← Quay lại trang nhập Key</a></div>
        </div>
    </body>
    </html>
    """

@app.route('/api/verify-key', methods=['POST'])
def api_verify_key():
    data = request.json or {}
    k = data.get('key_code', '').strip()
    dev = data.get('device_id', '').strip()
    ok, msg, row = validate_key_access(k, dev)
    if not ok:
        return jsonify({"ok": False, "msg": msg})
    exp_text = "Vĩnh viễn" if row["expires_at"] == 0 else time.strftime("%H:%M %d/%m", time.localtime(row["expires_at"]))
    conn = get_db()
    hist = conn.execute("SELECT target, risk_score, status FROM scan_history WHERE key_code=? ORDER BY id DESC LIMIT 10", (k,)).fetchall()
    conn.close()
    return jsonify({"ok": True, "expire_text": exp_text, "history": [dict(h) for h in hist]})

@app.route('/api/scan-url', methods=['POST'])
def api_scan_url():
    data = request.json or {}
    k, dev, url = data.get('key_code', ''), data.get('device_id', ''), data.get('url', '').strip()
    ok, msg, _ = validate_key_access(k, dev)
    if not ok:
        return jsonify({"ok": False, "msg": msg})
    res = run_url_analysis(url)
    conn = get_db()
    conn.execute("INSERT INTO scan_history (key_code, target, risk_score, status, created_at) VALUES (?, ?, ?, ?, ?)", (k, url, res["risk_score"], res["status"], time.time()))
    conn.commit()
    hist = conn.execute("SELECT target, risk_score, status FROM scan_history WHERE key_code=? ORDER BY id DESC LIMIT 10", (k,)).fetchall()
    conn.close()
    return jsonify({"ok": True, "result": res, "history": [dict(h) for h in hist]})

@app.route('/api/scan-hash', methods=['POST'])
def api_scan_hash():
    data = request.json or {}
    k, dev = data.get('key_code', ''), data.get('device_id', '')
    ok, msg, _ = validate_key_access(k, dev)
    if not ok:
        return jsonify({"ok": False, "msg": msg})
    filename = data.get('filename', '')
    sha256 = data.get('sha256', '')
    reasons = ["Tệp dung lượng lớn được băm chữ ký SHA-256 trực tiếp trên thiết bị để bảo toàn tốc độ."]
    score = 15 if filename.lower().endswith('.apk') else 0
    if VT_API_KEY:
        try:
            vt = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": VT_API_KEY}, timeout=8)
            if vt.status_code == 200:
                stats = vt.json()['data']['attributes']['last_analysis_stats']
                mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                if mal > 0:
                    score = min(100, 80 + mal * 4)
                    reasons.insert(0, f"XÁC NHẬN MÃ ĐỘC: {mal} trình diệt virus phát hiện mã độc qua chữ ký SHA-256.")
        except Exception:
            pass
    status = "danger" if score >= 60 else ("warning" if score >= 25 else "safe")
    title = "🚨 PHÁT HIỆN MÃ ĐỘC" if status == "danger" else ("⚠️ CẦN THẬN TRỌNG" if status == "warning" else "✅ CHỮ KÝ TỆP AN TOÀN")
    res = {"status": status, "title": title, "summary": f"SHA-256: {sha256[:24]}...", "risk_score": score, "reasons": reasons, "apk_permissions": []}
    conn = get_db()
    conn.execute("INSERT INTO scan_history (key_code, target, risk_score, status, created_at) VALUES (?, ?, ?, ?, ?)", (k, filename, score, status, time.time()))
    conn.commit()
    hist = conn.execute("SELECT target, risk_score, status FROM scan_history WHERE key_code=? ORDER BY id DESC LIMIT 10", (k,)).fetchall()
    conn.close()
    return jsonify({"ok": True, "result": res, "history": [dict(h) for h in hist]})

@app.route('/api/scan-file', methods=['POST'])
def api_scan_file():
    k = request.form.get('key_code', '')
    dev = request.form.get('device_id', '')
    ok, msg, _ = validate_key_access(k, dev)
    if not ok:
        return jsonify({"ok": False, "msg": msg})
    f = request.files['file']
    filename = f.filename or 'unknown'
    ext = os.path.splitext(filename)[1].lower()

    tmp_fd, tmp_path = tempfile.mkstemp()
    os.close(tmp_fd)
    hasher = hashlib.sha256()
    head_bytes = b""
    sample_bytes = bytearray()
    try:
        with open(tmp_path, 'wb') as out_f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                if not head_bytes:
                    head_bytes = chunk[:64]
                if len(sample_bytes) < 200000:
                    sample_bytes.extend(chunk[:200000 - len(sample_bytes)])
                hasher.update(chunk)
                out_f.write(chunk)
        sha256 = hasher.hexdigest()
        reasons, apk_perms, score = [], [], 0

        if head_bytes.startswith(b'MZ') and ext not in {'.exe', '.dll', '.scr'}:
            reasons.append(f"GIẢ MẠO ĐUÔI TỆP: Đuôi '{ext}' nhưng lõi là chương trình chạy ngầm Windows (.EXE)!")
            score += 80
        entropy = calculate_entropy(sample_bytes)
        if entropy > 7.6 and ext in {'.exe', '.apk', '.dll', '.js'}:
            reasons.append(f"Chỉ số mã hóa cao ({entropy}/8.0) — tệp bị đóng gói che giấu mã nguồn.")
            score += 25
        if ext == '.apk':
            apk_perms, extra = inspect_apk(tmp_path)
            reasons.extend(extra)
            if apk_perms:
                score += min(65, len(apk_perms) * 16)
                reasons.append(f"Phát hiện {len(apk_perms)} quyền nhạy cảm có thể đọc trộm dữ liệu.")
            else:
                score += 10
        if VT_API_KEY:
            try:
                vt = requests.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": VT_API_KEY}, timeout=8)
                if vt.status_code == 200:
                    stats = vt.json()['data']['attributes']['last_analysis_stats']
                    mal = stats.get('malicious', 0) + stats.get('suspicious', 0)
                    if mal > 0:
                        score = min(100, max(score, 80) + mal * 4)
                        reasons.insert(0, f"XÁC NHẬN MÃ ĐỘC: {mal} trình diệt virus cảnh báo tệp nguy hiểm.")
            except Exception:
                pass

        score = min(100, score)
        if score >= 60:
            status, title, summary = "danger", "🚨 NGUY HIỂM: Không nên cài đặt!", "Tệp chứa mã độc hoặc đòi quyền chiếm đoạt thiết bị."
        elif score >= 25:
            status, title, summary = "warning", "⚠️ CẢNH BÁO RỦI RO", "Tệp có dấu hiệu can thiệp hệ thống hoặc bị che giấu cấu trúc."
        else:
            status, title, summary = "safe", "✅ TỆP SẠCH & AN TOÀN", "Không phát hiện mã độc hay hành vi bất thường."
            if not reasons:
                reasons.append("Cấu trúc tệp hợp lệ.")

        res = {"status": status, "title": title, "summary": summary, "risk_score": score, "reasons": reasons, "apk_permissions": apk_perms}
        conn = get_db()
        conn.execute("INSERT INTO scan_history (key_code, target, risk_score, status, created_at) VALUES (?, ?, ?, ?, ?)", (k, filename, score, status, time.time()))
        conn.commit()
        hist = conn.execute("SELECT target, risk_score, status FROM scan_history WHERE key_code=? ORDER BY id DESC LIMIT 10", (k,)).fetchall()
        conn.close()
        return jsonify({"ok": True, "result": res, "history": [dict(h) for h in hist]})
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

# ================= API DÀNH CHO BÊN THỨ 3 =================
@app.route('/api/v1/public-scan', methods=['POST'])
def public_api_scan():
    api_tok = request.headers.get('X-API-KEY', '') or (request.json or {}).get('api_key', '')
    conn = get_db()
    row = conn.execute("SELECT * FROM api_keys WHERE api_token=?", (api_tok,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "API Key không hợp lệ"}), 401
    conn.execute("UPDATE api_keys SET usage_count = usage_count + 1 WHERE api_token=?", (api_tok,))
    conn.commit()
    conn.close()
    url = (request.json or {}).get('url', '')
    return jsonify({"provider": "TanHoiStore SafeCheck API", "result": run_url_analysis(url)})

# ================= TRANG ADMIN TANHOISTORE =================
HTML_ADMIN = """<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Panel — TanHoiStore</title>
    <style>
        body { background:#070d14; color:#e2e8f0; font-family:sans-serif; padding:18px; max-width:850px; margin:auto; }
        .card { background:#0c141d; border:1px solid #00f5a0; border-radius:14px; padding:18px; margin-bottom:16px; }
        h2, h3 { color:#00f5a0; margin-top:0; }
        input, select { padding:10px; border-radius:8px; border:1px solid #334155; background:#060a0f; color:#fff; margin:4px 0; }
        button { padding:10px 16px; border-radius:8px; border:none; font-weight:bold; cursor:pointer; background:#00f5a0; color:#041014; }
        .btn-red { background:#ff4757; color:#fff; padding:5px 10px; font-size:0.78rem; }
        table { width:100%; border-collapse:collapse; font-size:0.82rem; margin-top:10px; }
        th, td { border-bottom:1px solid #1e293b; padding:8px 6px; text-align:left; }
        .badge { padding:3px 8px; border-radius:6px; font-size:0.75rem; font-weight:bold; background:rgba(0,217,245,0.15); color:#00d9f5; }
    </style>
</head>
<body>
    <h2>🛒 Bảng Điều Khiển Admin: TanHoiStore</h2>
    {% if not authed %}
    <form method="POST" class="card">
        <p>Nhập mật khẩu quản trị viên:</p>
        <input type="password" name="password" placeholder="Mật khẩu Admin..." required>
        <button type="submit">Đăng Nhập</button>
    </form>
    {% else %}
    {% if msg %}<div style="color:#00f5a0; margin-bottom:12px; font-weight:bold;">✅ {{ msg }}</div>{% endif %}

    <div class="card">
        <span class="badge">📦 Kho Key Ngày sẵn sàng: {{ unused_daily }} (Tự động nạp khi &lt; 5)</span>
        <span class="badge" style="margin-left:6px;">⚡ Key đang hoạt động: {{ active_cnt }}</span>
    </div>

    <div class="card">
        <h3>1. Tạo Vô Hạn Key (Ngày / VIP)</h3>
        <form method="POST">
            <input type="hidden" name="password" value="{{ pw }}">
            <input type="hidden" name="action" value="gen_keys">
            Số lượng: <input type="number" name="count" value="10" min="1" max="100" style="width:80px;">
            Loại Key:
            <select name="key_type">
                <option value="DAILY">Key Ngày (24h)</option>
                <option value="VIP_30D">Key VIP 30 Ngày</option>
                <option value="VIP_LIFETIME">Key VIP Vĩnh Viễn</option>
            </select>
            <button type="submit">+ Tạo Key Hàng Loạt</button>
        </form>
    </div>

    <div class="card">
        <h3>2. Cấu Hình Web Vượt Link (YeuMoney / Link4M / Traffic123...)</h3>
        <form method="POST">
            <input type="hidden" name="password" value="{{ pw }}">
            <input type="hidden" name="action" value="save_shortlink">
            <div style="margin-bottom:8px;">
                <label style="font-size:0.82rem;color:#94a3b8;">API Token vượt link:</label><br>
                <input type="text" name="shortlink_token" value="{{ sl_token }}" placeholder="Dán API Token của YeuMoney vào đây" style="width:100%;max-width:460px;">
            </div>
            <div style="margin-bottom:8px;">
                <label style="font-size:0.82rem;color:#94a3b8;">Link API rút gọn (Giữ nguyên nếu dùng YeuMoney):</label><br>
                <input type="text" name="shortlink_api_tpl" value="{{ sl_tpl }}" style="width:100%;max-width:460px;">
            </div>
            <button type="submit">💾 Lưu Cấu Hình Vượt Link</button>
        </form>
    </div>

    <div class="card">
        <h3>3. Tạo API Key cho Web/App khác kết nối</h3>
        <form method="POST">
            <input type="hidden" name="password" value="{{ pw }}">
            <input type="hidden" name="action" value="gen_api">
            <input type="text" name="owner" placeholder="Tên người dùng API (VD: Shop Đối Tác)" required>
            <button type="submit" style="background:#00d9f5;">+ Tạo API Key</button>
        </form>
        <table>
            <tr><th>API Key</th><th>Chủ sở hữu</th><th>Lượt gọi</th></tr>
            {% for a in api_list %}
            <tr><td style="font-family:monospace;color:#00d9f5;">{{ a['api_token'] }}</td><td>{{ a['owner'] }}</td><td>{{ a['usage_count'] }}</td></tr>
            {% endfor %}
        </table>
    </div>

    <div class="card">
        <h3>4. Danh Sách Key & Giám Sát Thiết Bị</h3>
        <table>
            <tr><th>Mã Key</th><th>Loại</th><th>Trạng thái</th><th>Thiết bị</th><th>Hành động</th></tr>
            {% for k in keys_list %}
            <tr>
                <td style="font-family:monospace;color:#00f5a0;">{{ k['key_code'] }}</td>
                <td>{{ k['key_type'] }}</td>
                <td>{{ k['status'] }}</td>
                <td style="font-size:0.75rem;">{{ k['device_id'] or '-' }}</td>
                <td>
                    <form method="POST" style="display:inline;">
                        <input type="hidden" name="password" value="{{ pw }}">
                        <input type="hidden" name="action" value="lock_key">
                        <input type="hidden" name="target_key" value="{{ k['key_code'] }}">
                        <button type="submit" class="btn-red">Khóa</button>
                    </form>
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>
    <a href="/" style="color:#00d9f5;">← Quay về Trang Chủ</a>
    {% endif %}
</body>
</html>
"""

@app.route('/admin', methods=['GET', 'POST'])
def admin_panel():
    pw = request.form.get('password', '')
    if pw != ADMIN_PASS:
        return render_template_string(HTML_ADMIN, authed=False)

    msg = ""
    action = request.form.get('action', '')
    conn = get_db()
    now = time.time()

    if action == 'gen_keys':
        cnt = int(request.form.get('count', 10))
        ktype = request.form.get('key_type', 'DAILY')
        prefix = "THS-DAY-" if ktype == "DAILY" else "THS-VIP-"
        for _ in range(cnt):
            nk = prefix + uuid.uuid4().hex[:8].upper()
            conn.execute("INSERT INTO keys (key_code, key_type, expires_at, device_id, status, created_at, note) VALUES (?, ?, 0, '', 'UNUSED', ?, 'Admin Gen')", (nk, ktype, now))
        conn.commit()
        msg = f"Đã tạo thành công {cnt} Key mới!"
    elif action == 'save_shortlink':
        set_setting("shortlink_token", request.form.get('shortlink_token', '').strip())
        set_setting("shortlink_api_tpl", request.form.get('shortlink_api_tpl', '').strip())
        msg = "Đã lưu cấu hình API Vượt Link!"
    elif action == 'gen_api':
        owner = request.form.get('owner', 'Client')
        tok = "sk-ths-" + uuid.uuid4().hex[:20]
        conn.execute("INSERT INTO api_keys (api_token, owner, usage_count, created_at) VALUES (?, ?, 0, ?)", (tok, owner, now))
        conn.commit()
        msg = f"Đã cấp API Key: {tok}"
    elif action == 'lock_key':
        tk = request.form.get('target_key', '')
        conn.execute("UPDATE keys SET status='LOCKED' WHERE key_code=?", (tk,))
        conn.commit()
        msg = f"Đã khóa Key {tk}"

    ensure_auto_daily_keys()
    unused_daily = conn.execute("SELECT COUNT(*) as c FROM keys WHERE key_type='DAILY' AND status='UNUSED'").fetchone()["c"]
    active_cnt = conn.execute("SELECT COUNT(*) as c FROM keys WHERE status='ACTIVE'").fetchone()["c"]
    keys_list = conn.execute("SELECT * FROM keys ORDER BY created_at DESC LIMIT 30").fetchall()
    api_list = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
    conn.close()

    return render_template_string(
        HTML_ADMIN, authed=True, pw=pw, msg=msg,
        unused_daily=unused_daily, active_cnt=active_cnt,
        sl_token=get_setting("shortlink_token"), sl_tpl=get_setting("shortlink_api_tpl"),
        keys_list=keys_list, api_list=api_list
    )

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 10000))
    app.run(host='0.0.0.0', port=port)
