import subprocess
import platform
import secrets
from flask import Flask, render_template, request, redirect, session,send_file
import sqlite3
from flask_bcrypt import Bcrypt
import os
import psutil
import time
import random
import socket
import datetime
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
# =========================
# 🔹 ENCRYPTION
# =========================
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from nacl.secret import SecretBox
from nacl.utils import random as nacl_random
import requests
import io
import base64
import mimetypes
from rl_agent import (
    get_state,
    choose_action,
    calculate_reward,
    update_q_table
)
app = Flask(__name__)
from dotenv import load_dotenv
load_dotenv()
app.secret_key = os.environ["FLASK_SECRET_KEY"]
bcrypt = Bcrypt(app)

# ================= DB =================
def get_db():
    return sqlite3.connect("users.db")

def init_db():
    conn = get_db()
    conn.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        mobile TEXT,
        role TEXT,
        password TEXT,
        key_low BLOB,
        key_medium BLOB,
        key_high BLOB
    )
    """)
    conn.execute("""
    CREATE TABLE IF NOT EXISTS file_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        filename TEXT,
        cid TEXT,
        level TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)
    conn.commit()
    conn.close()


# =========================
# 🔹 INITIAL DATASET
# =========================
X = [
    [1, 3, 1, 50, 3],
    [2, 1, 3, 150, 1],
    [3, 2, 2, 80, 2],
    [1, 3, 1, 120, 3],
    [2, 2, 2, 70, 2],
    [3, 1, 3, 180, 1]
]

y = [2, 0, 1, 2, 1, 0]

model = DecisionTreeClassifier()
model.fit(X, y)

LABEL_MAP = {0: "LOW", 1: "MEDIUM", 2: "HIGH"}

# =========================
# 🔹 THREAT FUNCTIONS
# =========================
def threat_from_failed_attempts(failed_attempts):
    return 3 if failed_attempts > 5 else 2 if failed_attempts > 2 else 1

def get_ip():
    return socket.gethostbyname(socket.gethostname())

def threat_from_ip(ip):
    return 1 if ip.startswith(("127.", "192.168")) else 2

def threat_from_cpu():
    cpu = psutil.cpu_percent()
    return 3 if cpu > 85 else 2 if cpu > 60 else 1

def threat_from_file(file_path):
    if file_path.endswith(('.exe', '.bat', '.sh')):
        return 3
    elif file_path.endswith(('.zip', '.rar')):
        return 2
    return 1

def threat_from_time():
    hour = datetime.datetime.now().hour
    return 2 if 0 <= hour <= 5 else 1

def get_threat_level(file_path, failed_attempts):
    scores = [
        threat_from_failed_attempts(failed_attempts),
        threat_from_cpu(),
        threat_from_file(file_path),
        threat_from_time(),
        threat_from_ip(get_ip())
    ]
    avg = sum(scores) / len(scores)
    return 3 if avg >= 2.5 else 2 if avg >= 1.5 else 1

# =========================
# 🔹 FEATURE EXTRACTION
# =========================
def get_user_role():
    return random.randint(1, 3)

def get_data_sensitivity(file_path):
    name = file_path.lower()
    if "medical" in name or "bank" in name:
        return 3
    elif "doc" in name:
        return 2
    return 1

def get_file_size(file_path):
    return os.path.getsize(file_path) // 1024

def normalize_file_size(size):
    if size < 1000:
        return 1
    elif size < 50000:
        return 2
    return 3

def get_latency():
    flag = "-n" if platform.system() == "Windows" else "-c"
    start = time.perf_counter()

    try:
        result = subprocess.run(
            ["ping", flag, "1", "google.com"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5
        )

        if result.returncode != 0:
            return 5000

        return int((time.perf_counter() - start) * 1000)

    except (OSError, subprocess.TimeoutExpired):
        return 5000

# =========================
# 🔹 DATASET STORAGE
# =========================
def save_to_dataset(features, label):
    """Append one observed upload and its final selected encryption label."""
    dataset_file = "dataset.csv"
    columns = ["role", "sensitivity", "file_size", "latency", "threat", "encryption"]
    row = pd.DataFrame([list(features) + [label]], columns=columns)
    row.to_csv(dataset_file, mode="a", header=not os.path.exists(dataset_file), index=False)


def retrain_model():
    """Retrain the global Decision Tree from recorded uploads after 10 rows."""
    global model
    dataset_file = "dataset.csv"
    if not os.path.exists(dataset_file):
        return False

    df = pd.read_csv(dataset_file)
    required = ["role", "sensitivity", "file_size", "latency", "threat", "encryption"]
    if not set(required).issubset(df.columns):
        print("Model retraining skipped: dataset.csv has unexpected columns")
        return False

    df = df[required].dropna()
    df = df[df["encryption"].isin(["LOW", "MEDIUM", "HIGH"])]
    if len(df) < 10 or df["encryption"].nunique() < 2:
        print(f"Model retraining deferred: {len(df)} valid rows; at least 10 rows and 2 labels are required")
        return False

    feature_columns = ["role", "sensitivity", "file_size", "latency", "threat"]
    candidate = DecisionTreeClassifier(random_state=42, class_weight="balanced")
    candidate.fit(df[feature_columns], df["encryption"].map({"LOW": 0, "MEDIUM": 1, "HIGH": 2}))
    model = candidate
    print(f"Decision Tree retrained successfully using {len(df)} recorded uploads")
    return True


def save_performance_metrics(metrics):
    """Append measured per-upload performance data to performance_metrics.csv."""
    path = "performance_metrics.csv"
    pd.DataFrame([metrics]).to_csv(path, mode="a", header=not os.path.exists(path), index=False)


def encrypt_aes(data):
    key = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_EAX)
    ct, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce + tag + ct

def encrypt_aes_gcm(data):
    key = get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(data)
    return key, cipher.nonce + tag + ct

def encrypt_xchacha(data):
    key = nacl_random(SecretBox.KEY_SIZE)
    box = SecretBox(key)
    return key, box.encrypt(data)

def decrypt_aes(key, enc):
    nonce, tag, ct = enc[:16], enc[16:32], enc[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

def decrypt_aes_gcm(key, enc):
    nonce, tag, ct = enc[:16], enc[16:32], enc[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

def decrypt_xchacha(key, enc):
    return SecretBox(key).decrypt(enc)

def apply_encryption(file_path, level, user_id):
    data = open(file_path, "rb").read()

    # 🔑 Get key from DB
    key = get_user_key(user_id, level)

    if not key:
        raise Exception("Key not found")

    key = bytes(key)  # 🔥 fix sqlite blob

    if level == "LOW":
        cipher = AES.new(key, AES.MODE_EAX)
        ct, tag = cipher.encrypt_and_digest(data)
        return key, cipher.nonce + tag + ct

    elif level == "MEDIUM":
        cipher = AES.new(key, AES.MODE_GCM)
        ct, tag = cipher.encrypt_and_digest(data)
        return key, cipher.nonce + tag + ct

    elif level == "HIGH":
        box = SecretBox(key)
        return key, box.encrypt(data)

    else:
        raise Exception("Invalid encryption level")



def upload_to_ipfs(file_path):
    url = os.environ["IPFS_API_URL"].rstrip("/") + "/api/v0/add"
    
    with open(file_path, "rb") as f:
        files = {"file": f}
        response = requests.post(url, files=files)

    cid = response.json()["Hash"]
    return cid

import requests

def get_from_ipfs(cid):
    url = os.environ["IPFS_GATEWAY_URL"].rstrip("/") + f"/ipfs/{cid}"

    response = requests.get(url)

    if response.status_code == 200:
        return response.content
    else:
        raise Exception("Failed to fetch file from IPFS")

def save_file_history(user_id, filename, cid, level):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    import datetime

    created_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO file_history (user_id, filename, cid, level, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (user_id, filename, cid, level, created_at))

    conn.commit()
    conn.close()
# ================= KEYS =================
def generate_keys():
    return (
        get_random_bytes(16),
        get_random_bytes(32),
        nacl_random(SecretBox.KEY_SIZE)
    )
def get_cpu_usage():
    return psutil.cpu_percent(interval=1)
def benchmark_all_levels(file_path, user_id, repeats=5):
    """Compare LOW/MEDIUM/HIGH on the same file without uploading or changing history."""
    import statistics

    with open(file_path, "rb") as source:
        original = source.read()
    rows = []

    for level in ("LOW", "MEDIUM", "HIGH"):
        encryption_times = []
        decryption_times = []
        encrypted_size = None

        for _ in range(max(1, int(repeats))):
            start = time.perf_counter()
            key, encrypted = apply_encryption(file_path, level, user_id)
            encryption_times.append(time.perf_counter() - start)
            encrypted_size = len(encrypted)

            start = time.perf_counter()
            restored = decrypt_file(encrypted, key, level)
            decryption_times.append(time.perf_counter() - start)
            if restored != original:
                raise RuntimeError(f"Integrity verification failed for {level}")

        avg_enc = statistics.mean(encryption_times)
        avg_dec = statistics.mean(decryption_times)
        original_size = len(original)
        overhead_bytes = encrypted_size - original_size
        row = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "filename": os.path.basename(file_path),
            "level": level,
            "repeats": max(1, int(repeats)),
            "original_size_bytes": original_size,
            "encrypted_size_bytes": encrypted_size,
            "overhead_bytes": overhead_bytes,
            "overhead_percent": round((overhead_bytes / original_size * 100.0) if original_size else 0.0, 6),
            "avg_encryption_seconds": round(avg_enc, 8),
            "avg_decryption_seconds": round(avg_dec, 8),
            "encryption_throughput_mib_per_sec": round(((original_size / (1024 * 1024)) / avg_enc) if avg_enc > 0 else 0.0, 6),
            "integrity_passed": True,
        }
        rows.append(row)

    out = "benchmark_comparison.csv"
    pd.DataFrame(rows).to_csv(out, index=False)
    print(pd.DataFrame(rows).to_string(index=False))
    print(f"Comparison saved to {out}")
    return rows


def process_and_store(file_path, failed_attempts, user_id):
    """Extract features, select one final level, encrypt once, store and measure."""
    process_start = time.perf_counter()

    # Feature extraction
    user_role = get_user_role()  # Existing prototype behaviour; replace with DB/session role when available.
    data_sensitivity = get_data_sensitivity(file_path)
    raw_size = os.path.getsize(file_path)
    file_size = normalize_file_size(raw_size)
    latency = get_latency()
    cpu_usage = get_cpu_usage()
    threat_level = get_threat_level(file_path, failed_attempts)
    features = [user_role, data_sensitivity, file_size, latency, threat_level]

    # Decision Tree prediction is retained for reporting; Q-learning makes the final choice.
    dt_pred = model.predict([features])[0]
    dt_level = LABEL_MAP[int(dt_pred)]
    state = get_state(data_sensitivity, file_size, latency, cpu_usage, threat_level)
    level = choose_action(state)
    print("Decision Tree level:", dt_level)
    print("Final RL-selected encryption level:", level)

    # Encrypt only once. The exact ciphertext measured here is the one uploaded to IPFS.
    encryption_start = time.perf_counter()
    key, encrypted_data = apply_encryption(file_path, level, user_id)
    encryption_seconds = time.perf_counter() - encryption_start

    # Measure decryption/verification time locally; this is a benchmark, not the download route.
    decrypt_start = time.perf_counter()
    recovered = decrypt_file(encrypted_data, key, level)
    decryption_seconds = time.perf_counter() - decrypt_start
    if recovered != open(file_path, "rb").read():
        raise RuntimeError("Integrity verification failed: decrypted bytes differ from original")

    # Write and upload the same ciphertext that corresponds to the reported level.
    temp_path = "temp.enc"
    try:
        with open(temp_path, "wb") as encrypted_file:
            encrypted_file.write(encrypted_data)
        upload_start = time.perf_counter()
        cid = upload_to_ipfs(temp_path)
        ipfs_upload_seconds = time.perf_counter() - upload_start
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

    filename = os.path.basename(file_path)
    save_file_history(user_id, filename, cid, level)

    # Train on the final selected level actually used for this stored file.
    save_to_dataset(features, level)
    retrained = retrain_model()

    reward = calculate_reward(level, encryption_seconds, data_sensitivity, threat_level)
    update_q_table(state, level, reward)

    encrypted_size = len(encrypted_data)
    overhead_bytes = encrypted_size - raw_size
    overhead_percent = (overhead_bytes / raw_size * 100.0) if raw_size else 0.0
    throughput_mbps = ((raw_size / (1024 * 1024)) / encryption_seconds) if encryption_seconds > 0 else 0.0
    total_seconds = time.perf_counter() - process_start

    metrics = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "filename": filename,
        "level": level,
        "decision_tree_level": dt_level,
        "original_size_bytes": raw_size,
        "encrypted_size_bytes": encrypted_size,
        "overhead_bytes": overhead_bytes,
        "overhead_percent": round(overhead_percent, 6),
        "latency_ms": latency,
        "encryption_seconds": round(encryption_seconds, 8),
        "decryption_seconds": round(decryption_seconds, 8),
        "encryption_throughput_mib_per_sec": round(throughput_mbps, 6),
        "ipfs_upload_seconds": round(ipfs_upload_seconds, 8),
        "total_processing_seconds": round(total_seconds, 8),
        "cpu_percent": cpu_usage,
        "threat_level": threat_level,
        "reward": round(reward, 6),
        "model_retrained": retrained,
    }
    save_performance_metrics(metrics)

    print("RL reward:", round(reward, 4))
    print("Encryption time:", round(encryption_seconds, 6), "seconds")
    print("Decryption verification time:", round(decryption_seconds, 6), "seconds")
    print("Encryption throughput:", round(throughput_mbps, 4), "MiB/s")
    print("Ciphertext overhead:", overhead_bytes, "bytes (", round(overhead_percent, 6), "%)")
    print("IPFS upload time:", round(ipfs_upload_seconds, 6), "seconds")
    print("Performance metrics saved to performance_metrics.csv")

    return {
        "level": level,
        "cid": cid,
        "features": {
            "user_role": user_role,
            "sensitivity": data_sensitivity,
            "raw_size": raw_size,
            "normalized_size": file_size,
            "latency": latency,
            "cpu": cpu_usage,
            "threat": threat_level,
        },
        "performance": metrics,
        "decision_tree_level": dt_level,
        "model_retrained": retrained,
    }


def decrypt_file(data, key, level):

    if level == "LOW":
        # AES EAX
        nonce = data[:16]
        tag = data[16:32]
        ciphertext = data[32:]

        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    elif level == "MEDIUM":
        # AES GCM
        nonce = data[:16]
        tag = data[16:32]
        ciphertext = data[32:]

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    elif level == "HIGH":
        # XChaCha20 (PyNaCl)
        box = SecretBox(key)
        return box.decrypt(data)

    else:
        raise Exception("Invalid encryption level")

def get_user_history(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT filename, cid, level, created_at
        FROM file_history
        WHERE user_id=?
        ORDER BY created_at DESC
    """, (user_id,))

    rows = cursor.fetchall()
    conn.close()
    return rows

def get_failed_attempts(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("SELECT attempts FROM failed_logins WHERE user_id=?", (user_id,))
    row = cursor.fetchone()

    conn.close()

    return row[0] if row else 0


def increment_failed_attempts(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM failed_logins WHERE user_id=?", (user_id,))
    exists = cursor.fetchone()

    if exists:
        cursor.execute("""
            UPDATE failed_logins 
            SET attempts = attempts + 1 
            WHERE user_id=?
        """, (user_id,))
    else:
        cursor.execute("""
            INSERT INTO failed_logins (user_id, attempts)
            VALUES (?, 1)
        """, (user_id,))

    conn.commit()
    conn.close()


def reset_failed_attempts(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("UPDATE failed_logins SET attempts=0 WHERE user_id=?", (user_id,))

    conn.commit()
    conn.close()

def get_all_users():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("SELECT id, name FROM users")
    users = cursor.fetchall()

    conn.close()
    return users
# ---------- REGISTER ----------
@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name')
        mobile = request.form.get('mobile')
        role = request.form.get('role')
        password = request.form.get('password')
        email = request.form.get('email')

        # Hash password
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')

        # Generate keys
        k1, k2, k3 = generate_keys()

        conn = get_db()
        cursor = conn.cursor()

        # ✅ Check if email already exists
        cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
        existing_user = cursor.fetchone()

        if existing_user:
            conn.close()
            return "❌ Email already registered!"

        # ✅ Insert user
        cursor.execute("""
        INSERT INTO users (name, mobile, role, password, key_low, key_medium, key_high, email)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (name, mobile, role, hashed_pw, k1, k2, k3, email))

        conn.commit()
        conn.close()

        return redirect('/login')

    return render_template('register.html')
import smtplib
from email.mime.text import MIMEText

def send_alert_mail(to_email):
    sender_email = os.environ["MAIL_USERNAME"]
    app_password = os.environ["MAIL_PASSWORD"]

    subject = "🚨 Suspicious Login Attempt Detected"
    body = f"""
    Hello,

    We detected multiple failed login attempts on your account.

    If this was not you, please reset your password immediately.

    🔒 Your account has been temporarily locked.

    Regards,
    Security Team
    """

    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = sender_email
    msg['To'] = to_email

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(sender_email, app_password)
        server.send_message(msg)
        server.quit()

        print("✅ Alert mail sent")

    except Exception as e:
        print("❌ Mail error:", e)
import random
from email.mime.text import MIMEText
import smtplib

def send_otp_mail(to_email, otp):
    sender = os.environ["MAIL_USERNAME"]
    password = os.environ["MAIL_PASSWORD"]

    msg = MIMEText(f"Your OTP is: {otp}")
    msg['Subject'] = "🔐 Login OTP Verification"
    msg['From'] = sender
    msg['To'] = to_email

    server = smtplib.SMTP("smtp.gmail.com", 587)
    server.starttls()
    server.login(sender, password)
    server.send_message(msg)
    server.quit()
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM users WHERE email=?", (email,))
        user = cursor.fetchone()

        if not user:
            conn.close()
            return render_template("login.html", error="User not found")

        user_id = user[0]

        failed_attempts = get_failed_attempts(user_id)

        if failed_attempts >= 5:
            send_alert_mail(user[8])
            conn.close()
            return render_template("login.html", error="Account locked. Alert mail sent.")

        if bcrypt.check_password_hash(user[4], password):

            reset_failed_attempts(user_id)

            # 🔥 Generate OTP
            otp = str(secrets.randbelow(900000) + 100000)

            # ✅ Store OTP in session
            session['otp'] = otp
            session['temp_user'] = {
                "id": user[0],
                "name": user[1],
                "role": user[3],
                "email": user[8]
            }

            # 📧 Send OTP
            send_otp_mail(user[8], otp)

            conn.close()

            return redirect('/verify_otp')

        else:
            increment_failed_attempts(user_id)
            remaining = 5 - (failed_attempts + 1)

            if remaining == 0:
                send_alert_mail(user[8])

            conn.close()

            return render_template(
                "login.html",
                error=f"Invalid password. Attempts left: {remaining}"
            )

    return render_template('login.html')

@app.route('/verify_otp', methods=['GET', 'POST'])
def verify_otp():

    if 'otp' not in session:
        return redirect('/login')

    if request.method == 'POST':
        user_otp = request.form['otp']

        if user_otp == session['otp']:

            # ✅ Final login
            user = session['temp_user']

            session.clear()
            session['user_id'] = user['id']
            session['name'] = user['name']
            session['role'] = user['role']

            return redirect('/dashboard')

        else:
            return render_template("verify_otp.html", error="Invalid OTP")

    return render_template("verify_otp.html")
def get_file_stats(user_id, role):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    if role == "admin":
        # ALL DATA
        cursor.execute("SELECT COUNT(*) FROM file_history")
        total_files = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE level='LOW'")
        total_low = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE level='MEDIUM'")
        total_medium = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE level='HIGH'")
        total_high = cursor.fetchone()[0]

    else:
        # USER DATA ONLY
        cursor.execute("SELECT COUNT(*) FROM file_history WHERE user_id=?", (user_id,))
        total_files = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE user_id=? AND level='LOW'", (user_id,))
        total_low = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE user_id=? AND level='MEDIUM'", (user_id,))
        total_medium = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM file_history WHERE user_id=? AND level='HIGH'", (user_id,))
        total_high = cursor.fetchone()[0]

    conn.close()
    return total_files, total_low, total_medium, total_high

def get_user_history(user_id, role):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    if role == "admin":
        cursor.execute("""
            SELECT filename, cid, level, created_at
            FROM file_history
            ORDER BY created_at DESC
        """)
    else:
        cursor.execute("""
            SELECT filename, cid, level, created_at
            FROM file_history
            WHERE user_id=?
            ORDER BY created_at DESC
        """, (user_id,))

    rows = cursor.fetchall()
    conn.close()
    return rows

def get_total_users(role):
    if role != "admin":
        return None  # hide for non-admin

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    conn.close()
    return total_users

@app.route('/dashboard')
def dashboard():
    if "user_id" not in session:
        return redirect("/login")

    user_id = session["user_id"]
    role = session.get("role", "user")

    history = get_user_history(user_id, role)

    total_files, total_low, total_medium, total_high = get_file_stats(user_id, role)
    total_users = get_total_users(role)

    return render_template(
        "dashboard.html",
        name=session.get("name", "User"),
        role=role,
        history=history,
        total_files=total_files,
        total_low=total_low,
        total_medium=total_medium,
        total_high=total_high,
        total_users=total_users
    )

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if "user_id" not in session:
        return redirect("/login")

    role = session.get("role", "user")
    session_user_id = session["user_id"]

    if request.method == 'POST':
        file = request.files['file']

        if not file or file.filename == "":
            return render_template(
                "upload.html",
                error="No file selected",
                users=get_all_users() if role == "admin" else None,
                role=role
            )

        # 🔥 ADMIN: select user
        if role == "admin":
            user_id = int(request.form.get("user_id"))
        else:
            user_id = session_user_id

        # 🔥 Failed attempts from DB
        failed_attempts = get_failed_attempts(user_id)

        # Save file
        os.makedirs("uploads", exist_ok=True)
        path = os.path.join("uploads", file.filename)
        file.save(path)

        # 🔐 PROCESS (returns full data)
        result = process_and_store(path, failed_attempts, user_id)
        

        return render_template(
            "upload.html",
            result=result,
            users=get_all_users() if role == "admin" else None,
            role=role
        )

    return render_template(
        "upload.html",
        users=get_all_users() if role == "admin" else None,
        role=role
    )
def get_file_meta(cid):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT filename, level, user_id
        FROM file_history
        WHERE cid=?
    """, (cid,))

    row = cursor.fetchone()
    conn.close()

    return row  # filename, level, user_id
def get_user_key(user_id, level):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT key_low, key_medium, key_high
        FROM users
        WHERE id=?
    """, (user_id,))

    row = cursor.fetchone()
    conn.close()

    if not row:
        return None

    key_low, key_medium, key_high = row

    if level == "LOW":
        return key_low
    elif level == "MEDIUM":
        return key_medium
    else:
        return key_high
def get_file_meta(cid):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT filename, level, user_id
        FROM file_history
        WHERE cid=?
    """, (cid,))

    row = cursor.fetchone()
    conn.close()

    return row  # filename, level, user_id
@app.route('/history')
def history():
    if "user_id" not in session:
        return redirect("/login")

    user_id = session["user_id"]
    role = session.get("role", "user")
    history = get_user_history(user_id,role)

    return render_template(
        "history.html",
        name=session.get("name", "User"),
        role=session.get("role", "User"),
        history=history
    )

@app.route('/view_encrypted/<cid>')
def view_encrypted(cid):
    if "user_id" not in session:
        return redirect("/login")


    meta = get_file_meta(cid)
    if not meta:
        return "File not found"

    filename, level, user_id = meta
    if user_id != session["user_id"]:
        return "Access denied", 403

    encrypted_data = get_from_ipfs(cid)

    # ✅ ALWAYS DOWNLOAD encrypted file
    return send_file(
        io.BytesIO(encrypted_data),
        download_name="encrypted_" + filename,
        as_attachment=True
    )


@app.route('/decrypt/<cid>')
def decrypt(cid):
    if "user_id" not in session:
        return redirect("/login")

    

    meta = get_file_meta(cid)
    if not meta:
        return "File not found"

    filename, level, user_id = meta
    if user_id != session["user_id"]:
        return "Access denied", 403

    key = get_user_key(user_id, level)
    if not key:
        return "Encryption key not found"

    key = bytes(key)

    encrypted_data = get_from_ipfs(cid)

    try:
        decrypted = decrypt_file(encrypted_data, key, level)
    except Exception as e:
        return f"Decryption failed: {str(e)}"

    # 🔍 detect file type
    mime, _ = mimetypes.guess_type(filename)
    if request.args.get("download"):
        return send_file(
            io.BytesIO(decrypted),
            download_name=filename,
            as_attachment=True
        )
    # 👉 TEXT FILE
    if mime and "text" in mime:
        content = decrypted.decode(errors="ignore")
        return render_template("view_file.html", type="text", content=content, filename=filename)

    # 👉 IMAGE
    elif mime and "image" in mime:
        b64 = base64.b64encode(decrypted).decode()
        return render_template("view_file.html", type="image", content=b64, filename=filename)

    # 👉 PDF
    elif mime == "application/pdf":
        b64 = base64.b64encode(decrypted).decode()
        return render_template("view_file.html", type="pdf", content=b64, filename=filename)
   
    # 👉 OTHER FILE → fallback download
    return send_file(
        io.BytesIO(decrypted),
        download_name=filename,
        as_attachment=True
    )

def get_file_doctors(file_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        SELECT u.id, u.name
        FROM file_access fa
        JOIN users u ON fa.doctor_id = u.id
        WHERE fa.file_id=?
    """, (file_id,))

    doctors = cursor.fetchall()
    conn.close()
    return doctors

@app.route('/add_access/<int:file_id>', methods=['POST'])
def add_access(file_id):
    doctor_id = request.form.get("doctor_id")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO file_access (file_id, doctor_id)
        VALUES (?, ?)
    """, (file_id, doctor_id))

    conn.commit()
    conn.close()

    return redirect('/history')

@app.route('/remove_access/<int:file_id>/<int:doctor_id>')
def remove_access(file_id, doctor_id):

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM file_access
        WHERE file_id=? AND doctor_id=?
    """, (file_id, doctor_id))

    conn.commit()
    conn.close()

    return redirect('/history')
# ---------- DASHBOARD ----------
@app.route('/')
def home():
    return render_template(
        'home.html'
    )

def delete_all_local_files():
    folder = "uploads"

    if not os.path.exists(folder):
        return

    for file in os.listdir(folder):
        path = os.path.join(folder, file)

        if os.path.isfile(path):
            try:
                os.remove(path)
                print(f"Deleted: {file}")
            except Exception as e:
                print("Delete error:", e)
# ---------- LOGOUT ----------
@app.route('/logout')
def logout():

    # Global file deletion disabled

    session.clear()
    return redirect('/login')
# ================= RUN =================
if __name__ == "__main__":
    init_db()
    app.run(debug=False)