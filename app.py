from flask import Flask, render_template, request, redirect, url_for, flash, session, abort
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
import os, re, secrets
import bleach

app = Flask(__name__)

# Security / session / CSRF configuration
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-me-for-prod')
app.config['SESSION_COOKIE_SECURE'] = False  # Set True on production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['WTF_CSRF_TIME_LIMIT'] = None

# Initialize bcrypt
bcrypt = Bcrypt(app)

# SQLite database setup
db_path = os.path.join(app.instance_path, 'firstapp.db')
os.makedirs(app.instance_path, exist_ok=True)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + db_path
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Database model
class Person(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(100), nullable=False)
    last_name = db.Column(db.String(100), nullable=False)
    age = db.Column(db.Integer, nullable=True)
    email = db.Column(db.String(120), nullable=True)

    def __repr__(self):
        return f"<Person {self.id} {self.first_name}>"


# Example User model to demonstrate secure password storage
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def __repr__(self):
        return f"<User {self.username}>"

# ✅ Create tables at startup (Flask 3.x compatible)
with app.app_context():
    db.create_all()


# Simple manual CSRF token implementation (for demo/testing)
@app.context_processor
def inject_csrf_token():
    token = session.get('csrf_token')
    if not token:
        token = secrets.token_urlsafe(16)
        session['csrf_token'] = token
    return dict(csrf_token=token)


def validate_person_input(first_name, last_name, age, email):
    errors = []
    # Basic presence and length checks
    if not first_name or len(first_name.strip()) < 2 or len(first_name.strip()) > 50:
        errors.append('First name must be 2-50 characters')
    if not last_name or len(last_name.strip()) < 2 or len(last_name.strip()) > 50:
        errors.append('Last name must be 2-50 characters')
    # Age
    if age:
        try:
            ai = int(age)
            if ai < 1 or ai > 120:
                errors.append('Age must be between 1 and 120')
        except ValueError:
            errors.append('Age must be a number')
    # Email format
    if email:
        email = email.strip()
        if len(email) > 120 or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            errors.append('Invalid email address')
    # Detect SQL injection-like patterns and HTML/script content
    lowered = (first_name + ' ' + last_name + ' ' + (email or '')).lower()
    sql_pattern = re.compile(r"(?i)(\bor\b\s+1\s*=\s*1|\b'\s*or\s*'1'\s*=\s*'1'|--|;|/\*|\*/|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b)")
    if sql_pattern.search(lowered):
        errors.append('Input contains SQL-like patterns and was rejected')

    # XSS detection: reject raw HTML/script attempts
    combined = first_name + ' ' + last_name + ' ' + (email or '')
    if re.search(r"<[^>]*>", combined) or re.search(r"(?i)javascript:|onerror|onload|<script", combined):
        errors.append('Input contains HTML or script-like content')
    return errors

# Home route (list + add)
@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        # Basic CSRF check
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token')
        if not token or not form_token or token != form_token:
            abort(400)

        fn = request.form.get('first_name', '').strip()
        ln = request.form.get('last_name', '').strip()
        age = request.form.get('age') or None
        email = request.form.get('email', '').strip()

        errors = validate_person_input(fn, ln, age, email)
        if errors:
            for e in errors:
                flash(e, 'error')
            return redirect(url_for('index'))

        try:
            age = int(age) if age not in (None, '') else None
        except ValueError:
            age = None

        # sanitize inputs before storage (defense in depth)
        fn_clean = bleach.clean(fn, strip=True)
        ln_clean = bleach.clean(ln, strip=True)
        email_clean = bleach.clean(email, strip=True) if email else None

        p = Person(first_name=fn_clean, last_name=ln_clean, age=age, email=email_clean or None)
        db.session.add(p)
        db.session.commit()
        flash('Person added successfully.', 'success')
        return redirect(url_for('index'))

    people = Person.query.all()
    return render_template('index.html', people=people)

# Delete record
@app.route('/delete/<int:person_id>')
def delete(person_id):
    p = Person.query.get_or_404(person_id)
    db.session.delete(p)
    db.session.commit()
    flash('Person deleted.', 'success')
    return redirect(url_for('index'))

# Update record
@app.route('/update/<int:person_id>', methods=['GET', 'POST'])
def update(person_id):
    p = Person.query.get_or_404(person_id)
    if request.method == 'POST':
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token')
        if not token or not form_token or token != form_token:
            abort(400)

        fn = request.form.get('first_name', p.first_name).strip()
        ln = request.form.get('last_name', p.last_name).strip()
        age = request.form.get('age') or None
        email = request.form.get('email', p.email or '').strip()

        errors = validate_person_input(fn, ln, age, email)
        if errors:
            for e in errors:
                flash(e, 'error')
            return redirect(url_for('update', person_id=person_id))

        try:
            p.age = int(age) if age not in (None, '') else None
        except ValueError:
            pass

        # sanitize before storing
        p.first_name = bleach.clean(fn, strip=True)
        p.last_name = bleach.clean(ln, strip=True)
        p.email = bleach.clean(email, strip=True) if email else None
        db.session.commit()
        flash('Person updated.', 'success')
        return redirect(url_for('index'))

    return render_template('update.html', person=p)


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Demonstration route for secure password storage."""
    if request.method == 'POST':
        token = session.get('csrf_token')
        form_token = request.form.get('csrf_token')
        if not token or not form_token or token != form_token:
            abort(400)

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # basic validation
        if not username or len(username) < 3:
            flash('Username must be at least 3 characters', 'error')
            return render_template('register.html')
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash('Invalid email', 'error')
            return render_template('register.html')
        if not password or len(password) < 8:
            flash('Password must be at least 8 characters', 'error')
            return render_template('register.html')

        existing = User.query.filter((User.username == username) | (User.email == email)).first()
        if existing:
            flash('Username or email already registered.', 'error')
            return render_template('register.html')

        pw_hash = bcrypt.generate_password_hash(password).decode('utf-8')
        u = User(username=username, email=email, password_hash=pw_hash)
        db.session.add(u)
        db.session.commit()
        flash('User registered (password hashed).', 'success')
        return redirect(url_for('index'))

    return render_template('register.html')

@app.route('/cause-500')
def cause_500():
    raise RuntimeError('test 500')

@app.errorhandler(404)
def not_found(e):
    return render_template('404.html'), 404


@app.errorhandler(500)
def server_error(e):
    # Don't reveal internal exception details to users
    return render_template('500.html'), 500


if __name__ == '__main__':
    # For development only: set debug via env var if needed
    debug = os.environ.get('FLASK_DEBUG', '1') == '1'
    app.run(debug=debug)
