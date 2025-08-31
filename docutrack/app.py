from flask import Flask, render_template, request, redirect, url_for, jsonify, session, flash, send_from_directory, send_file
import pymysql
from firebase_admin import credentials, auth as firebase_auth
import firebase_admin
from config import MYSQL_CONFIG
from datetime import timedelta
from functools import wraps
from werkzeug.utils import secure_filename
import os
import uuid


app = Flask(__name__)
app.secret_key = "capstone-demo-secret"
app.permanent_session_lifetime = timedelta(days=1)

app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB

# Session cookie config for local dev (HTTP)
app.config.update(
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_SAMESITE="Lax"
)

# ---------- File storage ----------
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "png", "jpg", "jpeg", "txt"}
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


# ---------- Firebase ----------
cred = credentials.Certificate("serviceAccountKey.json")
firebase_admin.initialize_app(cred)


# ---------- DB ----------
def get_db():
    return pymysql.connect(
        host=MYSQL_CONFIG["host"],
        user=MYSQL_CONFIG["user"],
        password=MYSQL_CONFIG["password"],
        db=MYSQL_CONFIG["db"],
        cursorclass=pymysql.cursors.DictCursor
    )


# ---------- Helpers ----------
def role_required(role):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if session.get("role") != role:
                return redirect(url_for("home"))
            return f(*args, **kwargs)
        return wrapper
    return decorator


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def generate_unique_name(filename: str) -> str:
    base = secure_filename(filename)
    unique = f"{uuid.uuid4().hex}_{base}"
    return unique


def get_user_list_by_role(cur, role_list):
    """
    Return list of users (id, name, email, role) filtered by roles (exclude uploader later if needed).
    """
    if not role_list:
        return []
    placeholders = ",".join(["%s"] * len(role_list))
    cur.execute(f"SELECT id, name, email, role FROM users WHERE role IN ({placeholders})", tuple(role_list))
    return cur.fetchall()


# ---------- Routing ----------
# Home route with role-based redirect
@app.route("/")
def index():
    if "user_id" in session:
        role = session.get("role")
        if role == "admin":
            return redirect(url_for("dashboard_admin"))
        elif role == "faculty":
            return redirect(url_for("dashboard_faculty"))
        elif role == "registar":
            return redirect(url_for("dashboard_registar"))
        elif role == "student":
            return redirect(url_for("dashboard_student"))
    return redirect(url_for("login"))


@app.route("/home")
def home():
    return render_template("login.html")

#######-----LOGIN

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = (request.form.get("password") or "").strip()

        conn = get_db()
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE email=%s AND password=%s", (email, password))
            user = cursor.fetchone()
        conn.close()

        if user:
            role = (user.get("role") or "student").strip().lower()
            session["user_id"] = user["id"]
            session["role"] = role
            session["email"] = user["email"]
            session.permanent = True

            role_endpoints = {
                "student": "dashboard_student",
                "admin": "dashboard_admin",
                "registar": "dashboard_registar",
                "faculty": "dashboard_faculty"
            }
            return redirect(url_for(role_endpoints.get(role, "dashboard_student")))
        else:
            flash("Invalid email or password", "error")
            return redirect(url_for("login"))

    return render_template("login.html")

#### -- Google Sign IN

@app.route("/google_login", methods=["POST"])
def google_login():
    id_token = request.json.get("id_token")

    try:
        decoded_token = firebase_auth.verify_id_token(id_token, clock_skew_seconds=15)
        email = decoded_token.get("email")
        name = decoded_token.get("name") or ""
        
        if not email or not email.endswith("@plmun.edu.ph"):
            return jsonify({"success": False, "message": "Only PLmun institutional emails are allowed."}), 403

        conn = get_db()
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
            user = cursor.fetchone()

            if not user:
                cursor.execute(
                    "INSERT INTO users (name, email, role) VALUES (%s, %s, %s)",
                    (name, email, "student")
                )
                conn.commit()
                cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
                user = cursor.fetchone()
        conn.close()

        role = (user.get("role") or "student").strip().lower()

        session["user_id"] = user["id"]
        session["role"] = role
        session["email"] = user["email"]
        session.permanent = True

        role_endpoints = {
            "student": "dashboard_student",
            "admin": "dashboard_admin",
            "registar": "dashboard_registar",
            "faculty": "dashboard_faculty"
        }
        return jsonify({"success": True, "redirect": url_for(role_endpoints.get(role, "dashboard_student"))})

    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 401


# ---------- Student role----------
@app.route("/dashboard_student")
@role_required("student")
def dashboard_student():
    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT document_type, notes, request_date, status
            FROM document_requests
            WHERE student_id = %s
            ORDER BY request_date DESC
        """, (user_id,))
        requests = cursor.fetchall()
    conn.close()

    return render_template("dashboard_student.html", requests=requests)


@app.route("/student_request_document", methods=["POST"])
@role_required("student")
def student_request_document():
    document_type = request.form.get("document_type")
    notes = request.form.get("notes")

    if not document_type:
        flash("Please select a document type.", "error")
        return redirect(url_for("dashboard_student"))

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("""
            INSERT INTO document_requests (student_id, document_type, notes, request_date, status)
            VALUES (%s, %s, %s, NOW(), 'Pending')
        """, (session["user_id"], document_type, notes))
        conn.commit()
    conn.close()

    flash("Document request submitted successfully!", "success")
    return redirect(url_for("dashboard_student"))


# ------Admin role
@app.route("/dashboard_admin")
@role_required("admin")
def dashboard_admin():
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("""
            SELECT id, name, email, role, created_at
            FROM users
            ORDER BY created_at DESC
        """)
        users = cursor.fetchall()

        cursor.execute("""
            SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at,
                   u.name AS owner_name
            FROM documents d
            JOIN users u ON d.user_id = u.id
            ORDER BY d.uploaded_at DESC
            LIMIT 10
        """)
        documents = cursor.fetchall()
    conn.close()

    return render_template("dashboard_admin.html", users=users, documents=documents)

##### CREATING USER
@app.route("/admin/create_user", methods=["GET", "POST"])
@role_required("admin")
def admin_create_user():
    if request.method == "POST":
        name = request.form.get("name")
        email = request.form.get("email")
        role = request.form.get("role")
        password = request.form.get("password")  # get password from form

        conn = get_db()
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO users (name, email, password, role) VALUES (%s, %s, %s, %s)",
                (name, email, password, role)
            )
            conn.commit()
        conn.close()

        flash("User created successfully!", "success")
        return redirect(url_for("dashboard_admin"))

    return render_template("admin_create_user.html")
#### UPDATING ROLES
@app.route("/update_role", methods=["POST"])
@role_required("admin")
def update_role():
    data = request.get_json()
    user_id = data.get("user_id")
    new_role = data.get("new_role")

    if not user_id or not new_role:
        return jsonify({"success": False, "message": "Missing parameters"}), 400

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("UPDATE users SET role=%s WHERE id=%s", (new_role, user_id))
        conn.commit()
    conn.close()

    return jsonify({"success": True})



#
@app.route("/uploads/<path:filename>")
def uploads(filename):
    return send_from_directory(UPLOAD_FOLDER, filename, as_attachment=True)  # always download

import mimetypes
from flask import Response, abort

@app.route("/view_file/<path:filename>")
def view_file(filename):
    file_path = os.path.join(UPLOAD_FOLDER, filename)
    if not os.path.exists(file_path):
        abort(404)

    mime_type, _ = mimetypes.guess_type(file_path)
    return send_file(file_path, mimetype=mime_type)

@app.route("/download/<path:filename>")
def download_file(filename):
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    if not os.path.isfile(filepath):
        abort(404)
    folder = os.path.dirname(filepath)
    file = os.path.basename(filepath)
    return send_from_directory(folder or UPLOAD_FOLDER, file, as_attachment=True)






# ---------- Manage Docs
@app.route("/manage_docs")
def manage_docs():
    if "role" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    user_id = session["user_id"]

    conn = get_db()
    with conn.cursor() as cursor:
        if role == "admin":
            cursor.execute("""
                SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at, u.name AS owner_name
                FROM documents d
                JOIN users u ON d.user_id = u.id
                ORDER BY d.uploaded_at DESC
            """)
        else:
            # Show both uploads and items shared to user in this generic list
            cursor.execute("""
                SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at, u.name AS owner_name
                FROM documents d
                JOIN users u ON d.user_id = u.id
                WHERE d.user_id = %s OR d.owner_id = %s
                ORDER BY d.uploaded_at DESC
            """, (user_id, user_id))
        documents = cursor.fetchall()
    conn.close()

    return render_template("manage_docs.html", documents=documents)


@app.route("/delete_document/<int:doc_id>", methods=["POST"])
def delete_document(doc_id):
    if "role" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    user_id = session["user_id"]

    conn = get_db()
    with conn.cursor() as cursor:
        # Get file info
        cursor.execute("SELECT stored_filename, user_id FROM documents WHERE id = %s", (doc_id,))
        doc = cursor.fetchone()

        if not doc:
            flash("Document not found.", "error")
            conn.close()
            return redirect(url_for("dashboard_" + role))

        # Only admin or uploader can delete
        if role != "admin" and doc["user_id"] != user_id:
            flash("Unauthorized to delete this file.", "error")
            conn.close()
            return redirect(url_for("dashboard_" + role))

        stored = doc["stored_filename"]

        # Delete shares first
        cursor.execute("DELETE FROM document_shared_users WHERE document_id = %s", (doc_id,))
        # Delete the document row
        cursor.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
        conn.commit()

        # Delete file from storage
        filepath = os.path.join(UPLOAD_FOLDER, stored)
        if os.path.exists(filepath):
            os.remove(filepath)

    conn.close()
    flash("Document deleted successfully!", "success")
    return redirect(url_for("dashboard_" + role))



# --------docssss

@app.route("/create_folder", methods=["POST"])
def create_folder():
    if session.get("role") not in ["faculty", "registar", "admin"]:
        return "Unauthorized", 403

    user_id = session.get("user_id")
    folder_name = (request.form.get("folder_name") or "").strip()

    if not folder_name:
        flash("Folder name required", "error")
        return redirect(url_for("dashboard_" + session["role"]))

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("INSERT INTO folders (name, owner_id) VALUES (%s, %s)", (folder_name, user_id))
        conn.commit()
    conn.close()

    flash(f"Folder '{folder_name}' created!", "success")
    return redirect(url_for("dashboard_" + session["role"]))


@app.route("/upload_document", methods=["POST"])
def upload_document():
    if session.get("role") not in ["faculty", "registar", "admin"]:
        return "Unauthorized", 403

    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    file = request.files.get("file")
    title = (request.form.get("title") or "").strip()
    description = (request.form.get("description") or "").strip()
    folder_id = request.form.get("folder_id") or None
    folder_id = int(folder_id) if folder_id else None

    if not file or file.filename == "":
        flash("No file selected", "error")
        return redirect(request.referrer or url_for("dashboard_" + session["role"]))

    if not allowed_file(file.filename):
        flash("Invalid file type", "error")
        return redirect(request.referrer or url_for("dashboard_" + session["role"]))

    try:
        original_filename = file.filename
        stored_filename = generate_unique_name(original_filename)
        filepath = os.path.join(UPLOAD_FOLDER, stored_filename)
        file.save(filepath)
        print("DEBUG: File saved at", filepath)

        conn = get_db()
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO documents (user_id, owner_id, stored_filename, original_filename, title, description, uploaded_at, folder_id)
                VALUES (%s, %s, %s, %s, %s, %s, NOW(), %s)
            """, (user_id, user_id, stored_filename, original_filename, title or original_filename, description, folder_id))
            conn.commit()
        conn.close()

        flash("File uploaded successfully!", "success")
    except Exception as e:
        print("ERROR:", e)
        flash("Failed to upload file.", "error")

    return redirect(request.referrer or url_for("dashboard_" + session["role"]))


@app.route("/share_folder/<int:folder_id>", methods=["GET", "POST"])
def share_folder(folder_id):
    if session.get("role") not in ["faculty", "registar", "admin"]:
        return "Unauthorized", 403

    user_id = session.get("user_id")
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM folders WHERE id=%s AND owner_id=%s", (folder_id, user_id))
        folder = cursor.fetchone()
        if not folder:
            conn.close()
            flash("Folder not found or not owned by you.", "error")
            return redirect(url_for("dashboard_" + session["role"]))

        if request.method == "POST":
            selected_users = request.form.getlist("users")

            cursor.execute("SELECT id FROM documents WHERE folder_id=%s", (folder_id,))
            docs = cursor.fetchall()

            for doc in docs:
                doc_id = doc["id"]
                cursor.execute("DELETE FROM document_shared_users WHERE document_id=%s", (doc_id,))
                for uid in selected_users:
                    cursor.execute("INSERT INTO document_shared_users (document_id, user_id) VALUES (%s, %s)", (doc_id, uid))

            conn.commit()
            conn.close()
            flash("Folder sharing updated!", "success")
            return redirect(url_for("dashboard_" + session["role"]))

        cursor.execute("SELECT id, name, role FROM users WHERE id != %s", (user_id,))
        all_users = cursor.fetchall()
    conn.close()
    return render_template("share_folder.html", folder=folder, all_users=all_users)

@app.route("/share_file/<int:file_id>", methods=["GET", "POST"])
def share_file(file_id):
    if session.get("role") not in ["faculty", "registar", "admin"]:
        return "Unauthorized", 403

    user_id = session.get("user_id")
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT * FROM documents WHERE id=%s AND user_id=%s", (file_id, user_id))
        file = cursor.fetchone()
        if not file:
            conn.close()
            flash("File not found or not owned by you.", "error")
            return redirect(url_for("dashboard_" + session["role"]))

        if request.method == "POST":
            selected_users = request.form.getlist("users")
            cursor.execute("DELETE FROM document_shared_users WHERE document_id=%s", (file_id,))
            for uid in selected_users:
                cursor.execute("INSERT INTO document_shared_users (document_id, user_id) VALUES (%s, %s)", (file_id, uid))

            conn.commit()
            conn.close()
            flash("File sharing updated!", "success")
            return redirect(url_for("dashboard_" + session["role"]))

        cursor.execute("SELECT id, name, role FROM users WHERE id != %s", (user_id,))
        all_users = cursor.fetchall()
    conn.close()
    return render_template("share_file.html", file=file, all_users=all_users)



@app.route("/folder/<int:folder_id>")
def view_folder(folder_id):
    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT id, name, created_at FROM folders WHERE id=%s AND owner_id=%s", (folder_id, user_id))
        folder = cursor.fetchone()
        if not folder:
            flash("Folder not found.", "error")
            return redirect(url_for("dashboard_faculty"))

        cursor.execute("""
            SELECT id, title, original_filename, stored_filename, uploaded_at
            FROM documents
            WHERE folder_id = %s AND owner_id = %s
            ORDER BY uploaded_at DESC
        """, (folder_id, user_id))
        documents = cursor.fetchall()

    conn.close()
    return render_template("view_folder.html", folder=folder, documents=documents)

@app.route("/delete_folder/<int:folder_id>", methods=["POST"])
def delete_folder(folder_id):
    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("DELETE FROM folders WHERE id=%s AND owner_id=%s", (folder_id, user_id))
        conn.commit()

    conn.close()
    flash("Folder deleted successfully!", "success")
    return redirect(url_for("dashboard_faculty"))


##### FOLDER
@app.route("/upload_folder", methods=["POST"])
def upload_folder():
    if session.get("role") not in ["faculty", "registar", "admin"]:
        return "Unauthorized", 403

    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    folder_name = (request.form.get("folder_name") or "").strip()
    files = request.files.getlist("folder_files[]")
    share_to = (request.form.get("share_to") or "").strip().lower()
    share_to_users = request.form.getlist("share_to_users")

    if not folder_name:
        flash("Folder name missing.", "error")
        return redirect(url_for("dashboard_" + session["role"]))

    conn = get_db()
    with conn.cursor() as cursor:
        # Create folder entry in DB
        cursor.execute("INSERT INTO folders (name, owner_id) VALUES (%s, %s)", (folder_name, user_id))
        folder_id = cursor.lastrowid

        save_path = os.path.join(UPLOAD_FOLDER, folder_name)
        os.makedirs(save_path, exist_ok=True)

        # Loop over files
        for file in files:
            if file and allowed_file(file.filename):
                original_filename = file.filename
                stored_filename = generate_unique_name(original_filename)
                file.save(os.path.join(save_path, stored_filename))

                # Insert each file as document, linked to this folder
                cursor.execute("""
                    INSERT INTO documents (user_id, owner_id, stored_filename, original_filename, title, description, uploaded_at, folder_id)
                    VALUES (%s, %s, %s, %s, %s, %s, NOW(), %s)
                """, (user_id, user_id, os.path.join(folder_name, stored_filename),
                      original_filename, original_filename, "", folder_id))
                doc_id = cursor.lastrowid

                # Determine share targets
                share_targets = set()

                # Specific user IDs
                for uid in share_to_users:
                    try:
                        uid_int = int(uid)
                        if uid_int != user_id:
                            share_targets.add(uid_int)
                    except:
                        continue

                # Role-based sharing
                roles_map = {
                    "faculty": ["faculty"],
                    "registar": ["registar"],
                    "admin": ["admin"],
                    "all": ["admin", "registar", "faculty"]
                }
                role_list = roles_map.get(share_to, [])
                if role_list:
                    cursor.execute(
                        f"SELECT id FROM users WHERE role IN ({','.join(['%s']*len(role_list))}) AND id != %s",
                        tuple(role_list) + (user_id,)
                    )
                    rows = cursor.fetchall()
                    share_targets.update([r["id"] for r in rows])

                # Insert shared users
                for target_id in share_targets:
                    cursor.execute("""
                        INSERT INTO document_shared_users (document_id, user_id)
                        VALUES (%s, %s)
                    """, (doc_id, target_id))

        conn.commit()
    conn.close()

    flash("Folder uploaded successfully!", "success")
    return redirect(url_for("dashboard_" + session["role"]))


def get_all_users_except_current(current_user_id):
    conn = get_db()
    with conn.cursor() as cursor:
        cursor.execute("SELECT id, name, role FROM users WHERE id != %s", (current_user_id,))
        users = cursor.fetchall()
    conn.close()
    return users

# ---------- Faculty role


@app.route("/dashboard_faculty")
@role_required("faculty")
def dashboard_faculty():
    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    # Helper: file type icons
    def get_file_icon(filename):
        ext = filename.split(".")[-1].lower()
        if ext in ["doc", "docx"]:
            return "📘"
        elif ext in ["ppt", "pptx"]:
            return "📙"
        elif ext in ["xls", "xlsx"]:
            return "📊"
        elif ext in ["pdf"]:
            return "📕"
        else:
            return "📄"

    conn = get_db()
    with conn.cursor() as cursor:   # ✅ no more dictionary=True
        # ================================
        # 📄 Owned Documents (Root + inside folders)
        # ================================
        cursor.execute("""
            SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at, d.folder_id,
                   f.name AS folder_name
            FROM documents d
            LEFT JOIN folders f ON d.folder_id = f.id
            WHERE d.user_id = %s AND d.owner_id = %s
            ORDER BY d.uploaded_at DESC
        """, (user_id, user_id))
        owned = cursor.fetchall()
        for doc in owned:
            doc["icon"] = get_file_icon(doc["original_filename"])

        # ================================
        # 📁 Owned Folders
        # ================================
        cursor.execute("""
            SELECT id, name, created_at
            FROM folders
            WHERE owner_id = %s
            ORDER BY created_at DESC
        """, (user_id,))
        folders = cursor.fetchall()

        # ================================
        # 👥 Shared Documents (corrected)
        # ================================
        cursor.execute("""
            SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at,
                   u.name AS owner_name, d.folder_id
            FROM documents d
            JOIN document_shared_users ds ON d.id = ds.document_id
            JOIN users u ON d.user_id = u.id
            WHERE ds.user_id = %s
            ORDER BY d.uploaded_at DESC
        """, (user_id,))
        shared = cursor.fetchall()
        for doc in shared:
            doc["icon"] = get_file_icon(doc["original_filename"])

        # ================================
        # 👤 All other users (for sharing)
        # ================================
        cursor.execute("SELECT id, name, role FROM users WHERE id != %s", (user_id,))
        all_users = cursor.fetchall()

    conn.close()

    # Pass folders + documents + shared
    return render_template(
        "dashboard_faculty.html",
        owned=owned,
        folders=folders,
        shared=shared,
        all_users=all_users
    )




# ---------- Registar role
@app.route("/dashboard_registar")
@role_required("registar")
def dashboard_registar():
    user_id = session.get("user_id")
    if not user_id:
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cursor:
        # Owned by registrar (uploads)
        cursor.execute("""
            SELECT id, title, original_filename, stored_filename, uploaded_at
            FROM documents
            WHERE user_id = %s AND owner_id = %s
            ORDER BY uploaded_at DESC
        """, (user_id, user_id))
        owned = cursor.fetchall()

        # Shared with registrar
        cursor.execute("""
            SELECT d.id, d.title, d.original_filename, d.stored_filename, d.uploaded_at,
                   u.name AS owner_name
            FROM documents d
            JOIN users u ON d.user_id = u.id
            WHERE d.owner_id = %s AND d.user_id <> %s
            ORDER BY d.uploaded_at DESC
        """, (user_id, user_id))
        shared = cursor.fetchall()
    conn.close()

    return render_template("dashboard_registar.html", owned=owned, shared=shared)


# ---------- Logout ----------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
