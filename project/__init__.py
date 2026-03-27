import os
import logging
from flask import Flask
from flask_security import Security, SQLAlchemyUserDatastore
from werkzeug.security import generate_password_hash
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

from .models import User, Role
user_datastore = SQLAlchemyUserDatastore(db, User, Role)

def create_app():
    app = Flask(__name__)

    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SECRET_KEY'] = os.urandom(24)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql://root:meliodas23#@localhost/flasksecurity'
    app.config['SECURITY_PASSWORD_HASH'] = 'pbkdf2_sha512'
    app.config['SECURITY_PASSWORD_SALT'] = 'thisissecretsalt'

    # ✅ LOGS
    logging.basicConfig(
        filename='app.log',
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )

    app.logger.info("Inicio de la aplicación")

    security = Security(app, user_datastore)
    db.init_app(app)

    with app.app_context():
        @app.before_request
        def create_all():
            app.before_request_funcs[None].remove(create_all)
            db.create_all()

            user_datastore.find_or_create_role(name='admin', description='Administrador')
            user_datastore.find_or_create_role(name='end-user', description='Usuario')

            encrypted_password = generate_password_hash('password', method='pbkdf2:sha256')

            if not user_datastore.find_user(email='admin@example.com'):
                user_datastore.create_user(
                    name='Ismael López',
                    email='admin@example.com',
                    password=encrypted_password
                )

            db.session.commit()

            user_datastore.add_role_to_user(
                user_datastore.find_user(email='admin@example.com'), 'admin'
            )

            db.session.commit()

    # ✅ LOG DE ERRORES
    @app.errorhandler(Exception)
    def handle_exception(e):
        app.logger.error(f"Error en la aplicación: {str(e)}")
        return "Ocurrió un error", 500

    from .auth import auth as auth_blueprint
    app.register_blueprint(auth_blueprint)

    from .main import main as main_blueprint
    app.register_blueprint(main_blueprint)

    return app