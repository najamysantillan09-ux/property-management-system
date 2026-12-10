from functools import wraps
import os
from urllib.parse import urlparse
from flask import Flask, jsonify, render_template, request, session
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "pms-secret-key-change-in-production")

IS_HTTPS = os.environ.get("HTTPS_ENABLED", "false").lower() == "true"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_HTTPS

CORS(app, supports_credentials=True)

MAX_ADMINS = 2


def _build_db_config():
    explicit_host = (
        os.environ.get("MYSQL_HOST")
        or os.environ.get("MYSQLHOST")
        or ""
    ).strip()
    explicit_db = (
        os.environ.get("MYSQL_DATABASE")
        or os.environ.get("MYSQLDATABASE")
        or ""
    ).strip()

    raw_url = (os.environ.get("MYSQL_URL") or os.environ.get("DATABASE_URL") or "").strip()
    if raw_url and not explicit_host:
        parsed = urlparse(raw_url)
        if parsed.hostname:
            url_db = (parsed.path or "").lstrip("/")
            return {
                "host": parsed.hostname,
                "port": int(
                    os.environ.get("MYSQL_PORT")
                    or os.environ.get("MYSQLPORT")
                    or parsed.port
                    or 3306
                ),
                "user": (
                    os.environ.get("MYSQL_USER")
                    or os.environ.get("MYSQLUSER")
                    or parsed.username
                    or "root"
                ),
                "password": (
                    os.environ.get("MYSQL_PASSWORD")
                    or os.environ.get("MYSQLPASSWORD")
                    or os.environ.get("MYSQL_ROOT_PASSWORD")
                    or parsed.password
                    or ""
                ),
                "database": explicit_db or url_db or "property_management_db",
            }

    host = (
        explicit_host
        or (os.environ.get("RAILWAY_PRIVATE_DOMAIN") or "").strip()
        or "127.0.0.1"
    )
    port = int(
        os.environ.get("MYSQL_PORT")
        or os.environ.get("MYSQLPORT")
        or "3306"
    )
    user = (
        os.environ.get("MYSQL_USER")
        or os.environ.get("MYSQLUSER")
        or "root"
    )
    password = (
        os.environ.get("MYSQL_PASSWORD")
        or os.environ.get("MYSQLPASSWORD")
        or os.environ.get("MYSQL_ROOT_PASSWORD")
        or ""
    )
    database = explicit_db or "property_management_db"

    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "database": database,
    }


DB_CONFIG = _build_db_config()

TABLE_CONFIG = {
    "users": ("user_id", ["user_role", "phone_number", "email", "password"]),
    "role": ("role_id", ["user_id", "complete_name", "emergency_contact", "phone_number", "property_name"]),
    "rooms": ("room_id", ["user_id", "room_number", "floor_number", "capacity", "monthly_rate", "status"]),
    "lease_contract": ("contract_id", ["user_id", "room_id", "security_deposit", "start_date", "end_date", "status"]),
    "payment": ("payment_id", ["contract_id", "payment_date", "payment_type", "payment_method", "amount_paid", "status"]),
    "utility_bill": ("utility_id", ["room_id", "billing_month", "due_date", "water_bill_amount", "electricity_bill_amount", "total_utility_amount", "status"]),
    "maintenance_request": ("request_id", ["room_id", "user_id", "tenant_id", "description", "repair_cost", "status"]),
}

TENANT_READABLE_TABLES = [
    "users",
    "role",
    "rooms",
    "lease_contract",
    "payment",
    "utility_bill",
    "maintenance_request",
]

TENANT_CREATABLE_TABLES = {"payment", "maintenance_request"}


def get_conn():
    return mysql.connector.connect(**DB_CONFIG)


def close_db(conn=None, *cursors):
    for cur in cursors:
        if cur is not None:
            try:
                cur.close()
            except Error:
                pass
    if conn is not None:
        try:
            if conn.is_connected():
                conn.close()
        except Error:
            pass


def is_hashed_password(pw: str) -> bool:
    return isinstance(pw, str) and pw.startswith(("scrypt:", "pbkdf2:"))


def hash_if_needed(pw: str | None) -> str | None:
    if not pw:
        return None
    if is_hashed_password(pw):
        return pw
    return generate_password_hash(pw)


def normalize_role(role_val: str | None) -> str:
    cleaned = (role_val or "").strip().lower()
    if cleaned == "admin":
        return "Admin"
    return "Tenant"


def can_assign_admin(cur, exclude_user_id: int | None = None) -> bool:
    if exclude_user_id is not None:
        cur.execute(
            "SELECT COUNT(*) AS cnt FROM users WHERE LOWER(TRIM(user_role)) = 'admin' AND user_id != %s",
            (exclude_user_id,),
        )
    else:
        cur.execute("SELECT COUNT(*) AS cnt FROM users WHERE LOWER(TRIM(user_role)) = 'admin'")
    row = cur.fetchone()
    admin_count = row["cnt"] if isinstance(row, dict) else row[0]
    return admin_count < MAX_ADMINS


def current_user():
    return session.get("user")


def is_admin(user: dict | None = None) -> bool:
    u = user if user is not None else current_user()
    return bool(u and str(u.get("role", "")).strip().lower() == "admin")


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return jsonify({"message": "Authentication required."}), 401
        return fn(*args, **kwargs)
    return wrapper


def get_tenant_contract_ids(cur, user_id: int) -> list[int]:
    cur.execute("SELECT contract_id FROM lease_contract WHERE user_id = %s", (user_id,))
    return [row["contract_id"] for row in cur.fetchall()]


def get_tenant_room_ids(cur, user_id: int) -> list[int]:
    room_ids = set()
    cur.execute("SELECT room_id FROM lease_contract WHERE user_id = %s AND room_id IS NOT NULL", (user_id,))
    for r in cur.fetchall():
        room_ids.add(r["room_id"])
    cur.execute("SELECT room_id FROM rooms WHERE user_id = %s AND room_id IS NOT NULL", (user_id,))
    for r in cur.fetchall():
        room_ids.add(r["room_id"])
    return list(room_ids)


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/signup", methods=["POST"])
def api_signup():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    phone_number = (data.get("phone_number") or "").strip() or None
    user_role = "Tenant"

    if not email or not password:
        return jsonify({"message": "Email and password are required."}), 400
    if len(password) < 6:
        return jsonify({"message": "Password must be at least 6 characters."}), 400

    pw_hash = generate_password_hash(password)
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)

        cur.execute("SELECT user_id FROM users WHERE LOWER(email) = %s", (email,))
        if cur.fetchone():
            return jsonify({"message": "An account with that email already exists."}), 409

        cur.execute(
            "INSERT INTO users (user_role, phone_number, email, password) VALUES (%s, %s, %s, %s)",
            (user_role, phone_number, email, pw_hash),
        )
        conn.commit()
        new_user_id = cur.lastrowid

        user_info = {
            "user_id": new_user_id,
            "email": email,
            "role": user_role,
        }
        session["user"] = user_info
        return jsonify({
            "message": "Account created successfully.",
            "user": user_info,
            "allowed_tables": TENANT_READABLE_TABLES,
            "creatable_tables": sorted(TENANT_CREATABLE_TABLES),
        }), 201
    except Error as e:
        if conn:
            conn.rollback()
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or data.get("email") or "").strip()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"message": "Email/phone number and password are required."}), 400

    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT user_id, user_role, phone_number, email, password FROM users WHERE LOWER(email) = %s OR phone_number = %s LIMIT 1",
            (identifier.lower(), identifier),
        )
        user = cur.fetchone()

        if not user:
            return jsonify({"message": "Invalid email/phone or password."}), 401

        stored_pw = user.get("password") or ""
        valid = False

        if is_hashed_password(stored_pw):
            valid = check_password_hash(stored_pw, password)
        else:
            valid = bool(stored_pw) and stored_pw == password
            if valid:
                cur.execute(
                    "UPDATE users SET password = %s WHERE user_id = %s",
                    (generate_password_hash(password), user["user_id"]),
                )
                conn.commit()

        if not valid:
            return jsonify({"message": "Invalid email/phone or password."}), 401

        role_name = normalize_role(user.get("user_role"))
        user_info = {
            "user_id": user["user_id"],
            "email": user.get("email") or "",
            "role": role_name,
        }
        session["user"] = user_info

        admin_flag = is_admin(user_info)
        return jsonify({
            "message": "Logged in successfully.",
            "user": user_info,
            "allowed_tables": list(TABLE_CONFIG.keys()) if admin_flag else TENANT_READABLE_TABLES,
            "creatable_tables": list(TABLE_CONFIG.keys()) if admin_flag else sorted(TENANT_CREATABLE_TABLES),
        })
    except Error as e:
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.pop("user", None)
    return jsonify({"message": "Logged out."})


@app.route("/api/me", methods=["GET"])
def api_me():
    user = current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None}), 401
    admin_flag = is_admin(user)
    return jsonify({
        "authenticated": True,
        "user": user,
        "allowed_tables": list(TABLE_CONFIG.keys()) if admin_flag else TENANT_READABLE_TABLES,
        "creatable_tables": list(TABLE_CONFIG.keys()) if admin_flag else sorted(TENANT_CREATABLE_TABLES),
    })


@app.route("/api/stats")
@login_required
def api_stats():
    user = current_user()
    uid = user["user_id"]
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)

        if is_admin(user):
            cur.execute("SELECT COUNT(*) AS cnt FROM users")
            total_users = cur.fetchone()["cnt"]

            cur.execute("SELECT COUNT(*) AS cnt FROM rooms WHERE status = 'Available'")
            available_rooms = cur.fetchone()["cnt"]

            cur.execute("SELECT COUNT(*) AS cnt FROM lease_contract WHERE status = 'Active'")
            active_contracts = cur.fetchone()["cnt"]

            cur.execute("SELECT COALESCE(SUM(amount_paid), 0) AS total FROM payment WHERE status = 'Paid'")
            total_revenue = float(cur.fetchone()["total"])

            cur.execute("SELECT COUNT(*) AS cnt FROM utility_bill WHERE status = 'Unpaid'")
            unpaid_bills = cur.fetchone()["cnt"]
        else:
            total_users = 1

            cur.execute("SELECT COUNT(*) AS cnt FROM rooms WHERE status = 'Available'")
            available_rooms = cur.fetchone()["cnt"]

            cur.execute("SELECT COUNT(*) AS cnt FROM lease_contract WHERE user_id = %s AND status = 'Active'", (uid,))
            active_contracts = cur.fetchone()["cnt"]

            contract_ids = get_tenant_contract_ids(cur, uid)
            if contract_ids:
                placeholders = ", ".join(["%s"] * len(contract_ids))
                cur.execute(
                    f"SELECT COALESCE(SUM(amount_paid), 0) AS total FROM payment WHERE contract_id IN ({placeholders}) AND status = 'Paid'",
                    contract_ids,
                )
                total_revenue = float(cur.fetchone()["total"])
            else:
                total_revenue = 0.0

            room_ids = get_tenant_room_ids(cur, uid)
            if room_ids:
                placeholders = ", ".join(["%s"] * len(room_ids))
                cur.execute(
                    f"SELECT COUNT(*) AS cnt FROM utility_bill WHERE room_id IN ({placeholders}) AND status = 'Unpaid'",
                    room_ids,
                )
                unpaid_bills = cur.fetchone()["cnt"]
            else:
                unpaid_bills = 0

        return jsonify({
            "total_users": total_users,
            "available_rooms": available_rooms,
            "active_contracts": active_contracts,
            "total_revenue": total_revenue,
            "unpaid_bills": unpaid_bills,
        })
    except Error as e:
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/<table_name>", methods=["GET"])
@login_required
def list_records(table_name):
    if table_name not in TABLE_CONFIG:
        return jsonify({"message": "Invalid table"}), 404

    user = current_user()
    uid = user["user_id"]
    admin_flag = is_admin(user)

    if not admin_flag and table_name not in TENANT_READABLE_TABLES:
        return jsonify({"message": "Access denied for this table."}), 403

    pk, cols = TABLE_CONFIG[table_name]
    col_sql = ", ".join([pk] + cols)
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)

        if admin_flag:
            cur.execute(f"SELECT {col_sql} FROM {table_name} ORDER BY {pk} DESC")
            rows = cur.fetchall()
        else:
            if table_name == "users":
                cur.execute(f"SELECT {col_sql} FROM users WHERE user_id = %s ORDER BY {pk} DESC", (uid,))
                rows = cur.fetchall()
            elif table_name == "role":
                cur.execute(f"SELECT {col_sql} FROM role WHERE user_id = %s ORDER BY {pk} DESC", (uid,))
                rows = cur.fetchall()
            elif table_name == "lease_contract":
                cur.execute(f"SELECT {col_sql} FROM lease_contract WHERE user_id = %s ORDER BY {pk} DESC", (uid,))
                rows = cur.fetchall()
            elif table_name == "payment":
                contract_ids = get_tenant_contract_ids(cur, uid)
                if contract_ids:
                    placeholders = ", ".join(["%s"] * len(contract_ids))
                    cur.execute(
                        f"SELECT {col_sql} FROM payment WHERE contract_id IN ({placeholders}) ORDER BY {pk} DESC",
                        contract_ids,
                    )
                    rows = cur.fetchall()
                else:
                    rows = []
            elif table_name == "utility_bill":
                room_ids = get_tenant_room_ids(cur, uid)
                if room_ids:
                    placeholders = ", ".join(["%s"] * len(room_ids))
                    cur.execute(
                        f"SELECT {col_sql} FROM utility_bill WHERE room_id IN ({placeholders}) ORDER BY {pk} DESC",
                        room_ids,
                    )
                    rows = cur.fetchall()
                else:
                    rows = []
            elif table_name == "maintenance_request":
                cur.execute(
                    f"SELECT {col_sql} FROM maintenance_request WHERE user_id = %s OR tenant_id = %s ORDER BY {pk} DESC",
                    (uid, uid),
                )
                rows = cur.fetchall()
            else:
                cur.execute(f"SELECT {col_sql} FROM rooms ORDER BY {pk} DESC")
                rows = cur.fetchall()

        for r in rows:
            if "password" in r and not admin_flag:
                r["password"] = "********" if r["password"] else None
            for k, v in r.items():
                if hasattr(v, "isoformat"):
                    r[k] = v.isoformat()

        can_create = admin_flag or (table_name in TENANT_CREATABLE_TABLES)
        return jsonify({
            "pk": pk,
            "columns": cols,
            "records": rows,
            "permissions": {
                "can_create": can_create,
                "can_edit": admin_flag,
                "can_delete": admin_flag,
            },
        })
    except Error as e:
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/<table_name>", methods=["POST"])
@login_required
def create_record(table_name):
    if table_name not in TABLE_CONFIG:
        return jsonify({"message": "Invalid table"}), 404

    user = current_user()
    uid = user["user_id"]
    admin_flag = is_admin(user)

    if not admin_flag and table_name not in TENANT_CREATABLE_TABLES:
        return jsonify({"message": "Only Admin can add records to this table."}), 403

    _, cols = TABLE_CONFIG[table_name]
    data = dict(request.get_json(silent=True) or {})
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)

        if not admin_flag:
            if table_name == "payment":
                contract_ids = get_tenant_contract_ids(cur, uid)
                req_contract = data.get("contract_id")
                if req_contract is not None and str(req_contract).strip() != "":
                    try:
                        req_cid = int(req_contract)
                    except ValueError:
                        return jsonify({"message": "Invalid contract ID."}), 400
                    if req_cid not in contract_ids:
                        return jsonify({"message": "You can only submit payments for your own lease contract."}), 403
                elif contract_ids:
                    data["contract_id"] = contract_ids[0]
                data["status"] = "Pending"
            elif table_name == "maintenance_request":
                data["user_id"] = uid
                data["tenant_id"] = uid
                data["status"] = "Pending"
                data["repair_cost"] = None

        if table_name == "users":
            normalized_role = normalize_role(data.get("user_role"))
            if normalized_role == "Admin" and not can_assign_admin(cur):
                return jsonify({"message": f"Maximum limit of {MAX_ADMINS} Admin accounts reached."}), 400
            data["user_role"] = normalized_role
            if data.get("password"):
                data["password"] = hash_if_needed(data["password"])

        values = [data.get(c) if data.get(c) != "" else None for c in cols]
        placeholders = ", ".join(["%s"] * len(cols))
        col_sql = ", ".join(cols)

        write_cur = conn.cursor()
        try:
            write_cur.execute(f"INSERT INTO {table_name} ({col_sql}) VALUES ({placeholders})", values)
            conn.commit()
        finally:
            write_cur.close()

        return jsonify({"message": "Record added successfully."}), 201
    except Error as e:
        if conn:
            conn.rollback()
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/<table_name>/<int:record_id>", methods=["PUT"])
@login_required
def update_record(table_name, record_id):
    if table_name not in TABLE_CONFIG:
        return jsonify({"message": "Invalid table"}), 404

    if not is_admin():
        return jsonify({"message": "Only Admin can edit existing records."}), 403

    pk, cols = TABLE_CONFIG[table_name]
    data = dict(request.get_json(silent=True) or {})
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor(dictionary=True)

        if table_name == "users":
            normalized_role = normalize_role(data.get("user_role"))
            if normalized_role == "Admin" and not can_assign_admin(cur, exclude_user_id=record_id):
                return jsonify({"message": f"Maximum limit of {MAX_ADMINS} Admin accounts reached."}), 400
            data["user_role"] = normalized_role

            if not data.get("password"):
                cur.execute(f"SELECT password FROM users WHERE {pk} = %s", (record_id,))
                existing = cur.fetchone()
                if existing:
                    data["password"] = existing.get("password")
            else:
                data["password"] = hash_if_needed(data["password"])

        values = [data.get(c) if data.get(c) != "" else None for c in cols] + [record_id]
        set_sql = ", ".join([f"{c} = %s" for c in cols])

        write_cur = conn.cursor()
        try:
            write_cur.execute(f"UPDATE {table_name} SET {set_sql} WHERE {pk} = %s", values)
            conn.commit()
        finally:
            write_cur.close()

        return jsonify({"message": "Record updated successfully."})
    except Error as e:
        if conn:
            conn.rollback()
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


@app.route("/api/<table_name>/<int:record_id>", methods=["DELETE"])
@login_required
def delete_record(table_name, record_id):
    if table_name not in TABLE_CONFIG:
        return jsonify({"message": "Invalid table"}), 404

    if not is_admin():
        return jsonify({"message": "Only Admin can delete records."}), 403

    pk, _ = TABLE_CONFIG[table_name]
    conn = None
    cur = None

    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(f"DELETE FROM {table_name} WHERE {pk} = %s", (record_id,))
        conn.commit()
        return jsonify({"message": "Record deleted."})
    except Error as e:
        if conn:
            conn.rollback()
        return jsonify({"message": str(e)}), 400
    finally:
        close_db(conn, cur)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)