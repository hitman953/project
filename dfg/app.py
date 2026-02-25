from flask import Flask, render_template, request, redirect, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import ipaddress

app = Flask(__name__)
app.secret_key = "supersecretkey"

# =============================
# إنشاء قاعدة البيانات
# =============================
def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT,
        active INTEGER DEFAULT 1
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        ip TEXT,
        ip_type TEXT,
        action TEXT,
        time TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS access_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        ip TEXT,
        approved INTEGER DEFAULT 0,
        time TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS banned_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT UNIQUE,
        time TEXT
    )""")

    c.execute("""CREATE TABLE IF NOT EXISTS settings (
        id INTEGER PRIMARY KEY,
        internal_network TEXT
    )""")

    # إعداد شبكة افتراضية
    c.execute("SELECT * FROM settings WHERE id=1")
    if not c.fetchone():
        c.execute("INSERT INTO settings VALUES (1,'192.168.1.0/24')")

    # إنشاء الأدمن الافتراضي
    c.execute("SELECT * FROM users WHERE username='mohammed'")
    if not c.fetchone():
        c.execute("INSERT INTO users (username,password,role) VALUES (?,?,?)",
                  ("mohammed",
                   generate_password_hash("mohammed123"),
                   "admin"))

    conn.commit()
    conn.close()

init_db()

# =============================
# أدوات مساعدة
# =============================
def get_internal_network():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT internal_network FROM settings WHERE id=1")
    net = c.fetchone()[0]
    conn.close()
    return net

def get_ip_type(ip):
    try:
        if ipaddress.ip_address(ip) in ipaddress.ip_network(get_internal_network()):
            return "داخلي"
        return "خارجي"
    except:
        return "غير معروف"

def is_banned(ip):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT * FROM banned_ips WHERE ip=?", (ip,))
    result = c.fetchone()
    conn.close()
    return result is not None

def log_action(username, action, ip):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("""INSERT INTO logs (username,ip,ip_type,action,time)
                 VALUES (?,?,?,?,?)""",
              (username, ip, get_ip_type(ip),
               action, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    conn.commit()
    conn.close()

# =============================
# تسجيل الدخول
# =============================
@app.route("/", methods=["GET","POST"])
def login():
    ip = request.remote_addr

    if is_banned(ip):
        return "🚫 هذا الـ IP محظور"

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username=?", (username,))
        user = c.fetchone()

        if not user or not check_password_hash(user[2], password):
            flash("بيانات غير صحيحة")
            return redirect("/")

        if user[4] == 0:
            flash("الحساب معطل")
            return redirect("/")

        ip_type = get_ip_type(ip)

        if user[3] == "admin":
            session["user"] = username
            session["role"] = "admin"
            log_action(username,"دخول أدمن",ip)
            conn.close()
            return redirect("/dashboard")

        if ip_type == "خارجي":
            c.execute("""INSERT INTO access_requests
                         (username,ip,time)
                         VALUES (?,?,?)""",
                      (username, ip,
                       datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()
            session["pending_user"] = username
            session["pending_ip"] = ip
            conn.close()
            return redirect("/waiting")

        session["user"] = username
        session["role"] = user[3]
        log_action(username,"دخول داخلي",ip)
        conn.close()
        return redirect("/dashboard")

    return render_template("login.html")

# =============================
# انتظار الموافقة
# =============================
@app.route("/waiting")
def waiting():
    if "pending_user" not in session:
        return redirect("/")
    return render_template("waiting.html")

@app.route("/check_approval")
def check_approval():
    username = session.get("pending_user")
    ip = session.get("pending_ip")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT approved,id FROM access_requests WHERE username=? AND ip=?",
              (username, ip))
    req = c.fetchone()

    if req and req[0] == 1:
        session["user"] = username
        session["role"] = "user"
        session.pop("pending_user")
        session.pop("pending_ip")
        log_action(username,"دخول بعد موافقة",ip)
        c.execute("DELETE FROM access_requests WHERE id=?", (req[1],))
        conn.commit()
        conn.close()
        return redirect("/dashboard")

    conn.close()
    return redirect("/waiting")

# =============================
# لوحة التحكم
# =============================
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT * FROM logs ORDER BY id DESC")
    logs = c.fetchall()
    conn.close()

    return render_template("dashboard.html", logs=logs)

# =============================
# إدارة المستخدمين
# =============================
@app.route("/users")
def users():
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT * FROM users")
    users = c.fetchall()
    conn.close()

    return render_template("users.html", users=users)

@app.route("/add_user", methods=["POST"])
def add_user():
    if session.get("role") != "admin":
        return redirect("/")

    username = request.form["username"]
    password = generate_password_hash(request.form["password"])
    role = request.form["role"]

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("INSERT INTO users (username,password,role) VALUES (?,?,?)",
              (username, password, role))
    conn.commit()
    conn.close()

    return redirect("/users")

@app.route("/edit_user/<int:user_id>", methods=["GET","POST"])
def edit_user(user_id):
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    if request.method == "POST":
        role = request.form["role"]
        active = request.form["active"]
        password = request.form["password"]

        if password:
            new_pass = generate_password_hash(password)
            c.execute("UPDATE users SET role=?, active=?, password=? WHERE id=?",
                      (role, active, new_pass, user_id))
        else:
            c.execute("UPDATE users SET role=?, active=? WHERE id=?",
                      (role, active, user_id))

        conn.commit()
        conn.close()
        return redirect("/users")

    c.execute("SELECT * FROM users WHERE id=?", (user_id,))
    user = c.fetchone()
    conn.close()

    return render_template("edit_user.html", user=user)

@app.route("/delete_user/<int:user_id>")
def delete_user(user_id):
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()

    return redirect("/users")

# =============================
# إعدادات الشبكة
# =============================
@app.route("/settings", methods=["GET","POST"])
def settings():
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    if request.method == "POST":
        new_net = request.form["network"]
        c.execute("UPDATE settings SET internal_network=? WHERE id=1",
                  (new_net,))
        conn.commit()

    c.execute("SELECT internal_network FROM settings WHERE id=1")
    network = c.fetchone()[0]
    conn.close()

    return render_template("settings.html", network=network)

# =============================
# طلبات الدخول + الحظر
# =============================
@app.route("/access_requests")
def access_requests():
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT * FROM access_requests WHERE approved=0")
    requests = c.fetchall()
    conn.close()

    return render_template("access_requests.html", requests=requests)

@app.route("/approve/<int:req_id>")
def approve(req_id):
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("UPDATE access_requests SET approved=1 WHERE id=?", (req_id,))
    conn.commit()
    conn.close()
    return redirect("/access_requests")

@app.route("/ban/<int:req_id>")
def ban(req_id):
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT ip FROM access_requests WHERE id=?", (req_id,))
    data = c.fetchone()

    if data:
        ip = data[0]
        c.execute("INSERT OR IGNORE INTO banned_ips (ip,time) VALUES (?,?)",
                  (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        c.execute("DELETE FROM access_requests WHERE id=?", (req_id,))
        conn.commit()

    conn.close()
    return redirect("/access_requests")

@app.route("/banned_ips")
def banned_ips():
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("SELECT * FROM banned_ips")
    banned = c.fetchall()
    conn.close()

    return render_template("banned_ips.html", banned=banned)

@app.route("/unban/<int:ban_id>")
def unban(ban_id):
    if session.get("role") != "admin":
        return redirect("/")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute("DELETE FROM banned_ips WHERE id=?", (ban_id,))
    conn.commit()
    conn.close()

    return redirect("/banned_ips")

# =============================
# تسجيل خروج
# =============================
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(debug=True)