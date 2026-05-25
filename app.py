from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from pymongo import MongoClient
from bson.objectid import ObjectId
import bcrypt
import os
from datetime import datetime
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "warrantypro_secret_2025"

UPLOAD_FOLDER = os.path.join("static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "pdf"}
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

ADMIN_SECRET_CODE = "ADMIN2025"

# ── MongoDB Connection ──
client = MongoClient("mongodb://localhost:27017/")
db = client["warrantypro"]
users_col = db["users"]
products_col = db["products"]
claims_col = db["claims"]
service_updates_col = db["service_updates"]
service_centers_col = db["service_centers"]

# Seed service centers
if service_centers_col.count_documents({}) == 0:
    service_centers_col.insert_many([
        {"name": "QuickFix Service Center", "location": "Chennai", "phone": "044-12345678"},
        {"name": "TechCare Solutions",       "location": "Bangalore", "phone": "080-87654321"},
        {"name": "WarrantyHub Center",       "location": "Mumbai",   "phone": "022-11223344"},
        {"name": "RepairZone",               "location": "Delhi",    "phone": "011-99887766"},
    ])

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def save_file(file):
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file.save(path)
        return filename
    return None

def fraud_check(user_id):
    count = claims_col.count_documents({"user_id": user_id})
    return count >= 3

# ════════════════════════════════════════
#  PAGES
# ════════════════════════════════════════

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        role      = request.form.get("role")
        username  = request.form.get("username").strip()
        password  = request.form.get("password").strip()

        if users_col.find_one({"username": username}):
            return render_template("register.html", error="Username already exists.")

        if role == "admin":
            secret = request.form.get("secret_code", "").strip()
            if secret != ADMIN_SECRET_CODE:
                return render_template("register.html", error="Invalid Admin Secret Code.")

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        result = users_col.insert_one({
            "username": username,
            "password": hashed,
            "role": role,
            "created_at": datetime.now()
        })
        session["user_id"]  = str(result.inserted_id)
        session["username"] = username
        session["role"]     = role
        if role == "admin":
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("user_dashboard"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password").strip()
        user = users_col.find_one({"username": username})
        if user:
            stored_pw = user["password"]
            if isinstance(stored_pw, str):
                stored_pw = stored_pw.encode()
            if bcrypt.checkpw(password.encode(), stored_pw):
                session["user_id"]  = str(user["_id"])
                session["username"] = user["username"]
                session["role"]     = user["role"]
                if user["role"] == "admin":
                    return redirect(url_for("admin_dashboard"))
                return redirect(url_for("user_dashboard"))
        return render_template("login.html", error="Invalid username or password.")
    return render_template("login.html", registered=request.args.get("registered"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

# ── USER ROUTES ──

@app.route("/dashboard")
def user_dashboard():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    claims = list(claims_col.find({"user_id": session["user_id"]}))
    products = list(products_col.find({"user_id": session["user_id"]}))
    notifications = [c for c in claims if c.get("status") in ["Approved", "Rejected", "Completed"]]
    return render_template("user_dashboard.html",
        claims=claims, products=products,
        notifications=notifications,
        username=session["username"])

@app.route("/products")
def products():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    products = list(products_col.find({"user_id": session["user_id"]}))
    return render_template("products.html", products=products, username=session["username"])

@app.route("/register_product", methods=["GET", "POST"])
def register_product():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    if request.method == "POST":
        invoice_file = request.files.get("invoice")
        invoice_name = save_file(invoice_file)
        products_col.insert_one({
            "user_id":        session["user_id"],
            "username":       session["username"],
            "product_name":   request.form.get("product_name"),
            "purchase_date":  request.form.get("purchase_date"),
            "warranty_period":request.form.get("warranty_period"),
            "invoice":        invoice_name,
            "created_at":     datetime.now()
        })
        return redirect(url_for("file_claim"))
    return render_template("register_product.html", username=session["username"])

@app.route("/file_claim", methods=["GET", "POST"])
def file_claim():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    products = list(products_col.find({"user_id": session["user_id"]}))
    if request.method == "POST":
        image_file = request.files.get("product_image")
        image_name = save_file(image_file)
        is_fraud = fraud_check(session["user_id"])
        claims_col.insert_one({
            "user_id":     session["user_id"],
            "username":    session["username"],
            "product_id":  request.form.get("product_id"),
            "product_name":request.form.get("product_name"),
            "issue":       request.form.get("issue"),
            "image":       image_name,
            "status":      "Pending",
            "is_fraud":    is_fraud,
            "service_center": None,
            "created_at":  datetime.now()
        })
        return redirect(url_for("user_dashboard"))
    return render_template("file_claim.html", products=products, username=session["username"])

@app.route("/my_claims")
def my_claims():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    claims = list(claims_col.find({"user_id": session["user_id"]}))
    return render_template("my_claims.html", claims=claims, username=session["username"])

@app.route("/notifications")
def notifications():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    claims = list(claims_col.find({"user_id": session["user_id"]}))
    alerts = [c for c in claims if c.get("status") in ["Approved", "Rejected", "Completed", "In Repair"]]
    return render_template("notifications.html", alerts=alerts, username=session["username"])

@app.route("/documents")
def documents():
    if "user_id" not in session or session["role"] != "user":
        return redirect(url_for("login"))
    products = list(products_col.find({"user_id": session["user_id"]}))
    claims   = list(claims_col.find({"user_id": session["user_id"]}))
    return render_template("documents.html", products=products, claims=claims, username=session["username"])

@app.route("/help")
def help_page():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("help.html", username=session["username"], role=session["role"])

# ── ADMIN ROUTES ──

def admin_required():
    return "user_id" not in session or session["role"] != "admin"

def get_pending_count():
    return claims_col.count_documents({"status": "Pending"})

@app.route("/admin/dashboard")
def admin_dashboard():
    if admin_required():
        return redirect(url_for("login"))
    all_claims   = list(claims_col.find())
    all_users    = list(users_col.find({"role": "user"}))
    all_products = list(products_col.find())
    fraud_claims = [c for c in all_claims if c.get("is_fraud")]
    pending      = len([c for c in all_claims if c["status"] == "Pending"])
    approved     = len([c for c in all_claims if c["status"] == "Approved"])
    rejected     = len([c for c in all_claims if c["status"] == "Rejected"])
    completed    = len([c for c in all_claims if c["status"] == "Completed"])
    return render_template("admin_dashboard.html",
        claims=all_claims, users=all_users, products=all_products,
        fraud_claims=fraud_claims, pending=pending, approved=approved,
        rejected=rejected, completed=completed,
        username=session["username"], pending_count=pending)

@app.route("/admin/update_claim/<claim_id>", methods=["POST"])
def update_claim(claim_id):
    if admin_required():
        return jsonify({"error": "Unauthorized"}), 403
    status  = request.form.get("status")
    center  = request.form.get("service_center", "")
    claims_col.update_one(
        {"_id": ObjectId(claim_id)},
        {"$set": {"status": status, "service_center": center, "updated_at": datetime.now()}}
    )
    service_updates_col.insert_one({
        "claim_id":  claim_id,
        "status":    status,
        "center":    center,
        "updated_at": datetime.now()
    })
    return redirect(url_for("admin_all_claims"))

@app.route("/admin/all_claims")
def admin_all_claims():
    if admin_required():
        return redirect(url_for("login"))
    claims  = list(claims_col.find())
    centers = list(service_centers_col.find())
    return render_template("admin_claims.html", claims=claims, centers=centers,
        username=session["username"], pending_count=get_pending_count())

@app.route("/admin/notifications")
def admin_notifications():
    if admin_required():
        return redirect(url_for("login"))
    pending_claims = list(claims_col.find({"status": "Pending"}))
    return render_template("admin_notifications.html", pending_claims=pending_claims,
        username=session["username"], pending_count=len(pending_claims))

@app.route("/admin/reports")
def admin_reports():
    if admin_required():
        return redirect(url_for("login"))
    all_claims = list(claims_col.find())
    all_users  = list(users_col.find({"role": "user"}))
    status_counts = {}
    for c in all_claims:
        s = c.get("status", "Unknown")
        status_counts[s] = status_counts.get(s, 0) + 1
    user_claim_counts = {}
    for c in all_claims:
        u = c.get("username", "Unknown")
        user_claim_counts[u] = user_claim_counts.get(u, 0) + 1
    return render_template("admin_reports.html",
        all_claims=all_claims, all_users=all_users,
        status_counts=status_counts, user_claim_counts=user_claim_counts,
        username=session["username"], pending_count=get_pending_count())

@app.route("/admin/help")
def admin_help():
    if admin_required():
        return redirect(url_for("login"))
    return render_template("admin_help.html",
        username=session["username"], pending_count=get_pending_count())

if __name__ == "__main__":
    app.run(debug=True, port=5000)
