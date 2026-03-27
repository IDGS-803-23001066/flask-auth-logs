from flask import Blueprint, flash, render_template, redirect, request, url_for, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required, current_user
from flask_security.utils import login_user, logout_user

from .models import User
from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')


@auth.route('/login')
def login():
    return render_template('security/login.html')


@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')

    user = User.query.filter_by(email=email).first()

    if not user:
        current_app.logger.warning(f"Login fallido - Usuario no existe: {email}")
        flash('Correo o contraseña incorrectos')
        return redirect(url_for('auth.login'))

    if not check_password_hash(user.password, password):
        current_app.logger.warning(f"Login fallido - Password incorrecto: {email}")
        flash('Correo o contraseña incorrectos')
        return redirect(url_for('auth.login'))

    login_user(user)
    current_app.logger.info(f"Login exitoso - ID: {user.id}, Email: {user.email}")

    return redirect(url_for('main.profile'))


@auth.route('/register')
def register():
    return render_template('security/register.html')


@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    user = User.query.filter_by(email=email).first()

    if user:
        current_app.logger.warning(f"Registro fallido - Usuario ya existe: {email}")
        flash('El usuario ya existe')
        return redirect(url_for('auth.register'))

    new_user = user_datastore.create_user(
        name=name,
        email=email,
        password=generate_password_hash(password, method='pbkdf2:sha256')
    )

    db.session.commit()

    current_app.logger.info(f"Nuevo usuario registrado - ID: {new_user.id}, Email: {new_user.email}")

    return redirect(url_for('auth.login'))


@auth.route('/logout')
@login_required
def logout():
    current_app.logger.info(f"Logout - Usuario: {current_user.email}")
    logout_user()
    return redirect(url_for('main.index'))