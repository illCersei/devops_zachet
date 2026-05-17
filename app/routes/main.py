from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from app import dos_service
from app.extensions import db
from app.models import User

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
  return render_template("index.html")


@bp.route("/register", methods=["GET", "POST"])
def register():
  if request.method == "POST":
    email = dos_service.sanitize_input(request.form.get("email"), 255)
    password = request.form.get("password", "")
    full_name = dos_service.sanitize_input(request.form.get("full_name"), 255)

    if len(full_name) < 3 or len(password) < 6:
      flash("ФИО минимум 3 символа, пароль минимум 6.", "warning")
      return render_template("register.html")

    if User.query.filter_by(email=email).first():
      flash("Email уже зарегистрирован.", "warning")
      return render_template("register.html")

    user = User(
      email=email,
      password_hash=generate_password_hash(password),
      full_name=full_name,
    )
    db.session.add(user)
    db.session.commit()
    flash("Регистрация успешна. Войдите в систему.", "success")
    return redirect(url_for("main.login"))

  return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
  if request.method == "POST":
    email = dos_service.sanitize_input(request.form.get("email"), 255)
    password = request.form.get("password", "")

    user = User.query.filter_by(email=email).first()
    if user and check_password_hash(user.password_hash, password):
      session["user_id"] = user.id
      return redirect(url_for("main.profile"))

    flash("Неверный email или пароль.", "danger")

  return render_template("login.html")


@bp.route("/profile")
def profile():
  user_id = session.get("user_id")
  if not user_id:
    return redirect(url_for("main.login"))

  user = User.query.get(user_id)
  return render_template("profile.html", user=user)


@bp.route("/logout")
def logout():
  session.clear()
  return redirect(url_for("main.index"))
