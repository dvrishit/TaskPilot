import os
from flask import Flask, render_template, request, redirect, url_for, jsonify, session, send_from_directory, flash
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import datetime
import uuid
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv
from flask_mail import Mail, Message
from itsdangerous import URLSafeTimedSerializer, SignatureExpired

# Load environment variables from .env file
load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXT = {'png', 'jpg', 'jpeg', 'gif', 'pdf', 'docx', 'xlsx', 'zip', 'txt'}

app = Flask(__name__)
app.secret_key = 'taskpilot_secret_key_change_me'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024  # 25 MB

# Configure the database
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# Configure Flask-Mail
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT'))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS').lower() in ['true', 'on', '1']
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
mail = Mail(app)

# Serializer for generating secure tokens
s = URLSafeTimedSerializer(app.secret_key)

# --- Database Models ---
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)

class Project(db.Model):
    __tablename__ = 'projects'
    id = db.Column(db.String(8), primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    owner = db.relationship('User', backref=db.backref('projects', lazy=True))

class Task(db.Model):
    __tablename__ = 'tasks'
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(8), db.ForeignKey('projects.id'), nullable=False)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    status = db.Column(db.String(50), default='To-Do')
    deadline = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    project = db.relationship('Project', backref=db.backref('tasks', lazy=True, cascade="all, delete-orphan"))

class File(db.Model):
    __tablename__ = 'files'
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(8), db.ForeignKey('projects.id'), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    filepath = db.Column(db.String(255), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    project = db.relationship('Project', backref=db.backref('files', lazy=True, cascade="all, delete-orphan"))

class Note(db.Model):
    __tablename__ = 'notes'
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(8), db.ForeignKey('projects.id'), nullable=False)
    author_type = db.Column(db.String(50), nullable=False) # 'freelancer' or 'client'
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    project = db.relationship('Project', backref=db.backref('notes', lazy=True, cascade="all, delete-orphan"))


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXT

# --- Routes ---

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method=='POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        if not username or not password or not email:
            flash('All fields are required','danger')
            return redirect(url_for('register'))
        
        if User.query.filter_by(username=username).first() or User.query.filter_by(email=email).first():
            flash('Username or email already exists','danger')
            return redirect(url_for('register'))

        pw_hash = generate_password_hash(password)
        new_user = User(username=username, email=email, password_hash=pw_hash)
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful. Please login.','success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method=='POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            session['user_id'] = user.id
            session['username'] = user.username
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials','danger')
            return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email).first()
        if user:
            token = s.dumps(email, salt='password-reset-salt')
            reset_url = url_for('reset_password', token=token, _external=True)
            msg = Message('Password Reset Request', sender=app.config['MAIL_USERNAME'], recipients=[email])
            msg.body = f'To reset your password, visit the following link:\n{reset_url}\n\nIf you did not make this request, simply ignore this email.'
            mail.send(msg)
            flash('A password reset link has been sent to your email.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Email address not found.', 'danger')
    return render_template('forgot_password.html')

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    try:
        email = s.loads(token, salt='password-reset-salt', max_age=3600)
    except SignatureExpired:
        flash('The password reset link has expired.', 'danger')
        return redirect(url_for('forgot_password'))
    except Exception:
        flash('The password reset link is invalid.', 'danger')
        return redirect(url_for('forgot_password'))

    user = User.query.filter_by(email=email).first()

    if not user:
        flash('Invalid password reset link.', 'danger')
        return redirect(url_for('login'))

    if request.method == 'POST':
        print("--- DEBUG: Inside POST of reset_password ---") # DEBUG LINE 1
        new_password = request.form.get('password')

        user.password_hash = generate_password_hash(new_password)
        db.session.commit()

        print("--- DEBUG: New password committed to database! ---") # DEBUG LINE 2

        flash('Your password has been updated successfully! You can now log in.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html', token=token)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    uid = session['user_id']
    projects = Project.query.filter_by(owner_id=uid).all()
    return render_template('dashboard.html', projects=projects)

@app.route('/create_project', methods=['POST'])
def create_project():
    if 'user_id' not in session:
        return jsonify({"error":"Unauthorized"}), 401
    name = request.form.get('name')
    desc = request.form.get('description')
    pid = str(uuid.uuid4())[:8]
    new_project = Project(id=pid, owner_id=session['user_id'], name=name, description=desc)
    db.session.add(new_project)
    db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/project/<project_id>')
def project_view(project_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    project = Project.query.filter_by(id=project_id, owner_id=session['user_id']).first_or_404()
    notes = Note.query.filter_by(project_id=project_id).order_by(Note.created_at.desc()).all()
    return render_template('project.html', project=project, tasks=project.tasks, files=project.files, notes=notes)

@app.route('/add_note/<project_id>', methods=['POST'])
def add_note(project_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    project = Project.query.filter_by(id=project_id, owner_id=session['user_id']).first()
    if not project:
        flash('Access denied','danger')
        return redirect(url_for('dashboard'))

    content = request.form.get('content')
    if content:
        new_note = Note(project_id=project_id, author_type='freelancer', content=content)
        db.session.add(new_note)
        db.session.commit()
    return redirect(url_for('project_view', project_id=project_id))

@app.route('/add_suggestion/<project_id>', methods=['POST'])
def add_suggestion(project_id):
    content = request.form.get('content')
    if content:
        new_note = Note(project_id=project_id, author_type='client', content=content)
        db.session.add(new_note)
        db.session.commit()
    return redirect(url_for('client_view', project_id=project_id))

@app.route('/add_task', methods=['POST'])
def add_task():
    if 'user_id' not in session: return jsonify({"error":"Unauthorized"}),401
    project_id = request.form.get('project_id')
    project = Project.query.filter_by(id=project_id, owner_id=session['user_id']).first()
    if not project:
        flash('Access denied','danger')
        return redirect(url_for('dashboard'))
    
    new_task = Task(
        project_id=project_id,
        title=request.form.get('title'),
        description=request.form.get('description'),
        status=request.form.get('status', 'To-Do'),
        deadline=request.form.get('deadline', '')
    )
    db.session.add(new_task)
    db.session.commit()
    return redirect(url_for('project_view', project_id=project_id))

@app.route('/update_task/<int:task_id>', methods=['POST'])
def update_task(task_id):
    if 'user_id' not in session: return jsonify({"error":"Unauthorized"}),401
    task = Task.query.get_or_404(task_id)
    project = Project.query.filter_by(id=task.project_id, owner_id=session['user_id']).first()
    if not project:
        flash('Access denied','danger')
        return redirect(url_for('dashboard'))

    task.title = request.form.get('title')
    task.description = request.form.get('description')
    task.status = request.form.get('status')
    task.deadline = request.form.get('deadline')
    db.session.commit()
    return redirect(url_for('project_view', project_id=task.project_id))

@app.route('/delete_task/<int:task_id>', methods=['POST'])
def delete_task(task_id):
    if 'user_id' not in session: return jsonify({"error":"Unauthorized"}),401
    task = Task.query.get_or_404(task_id)
    project = Project.query.filter_by(id=task.project_id, owner_id=session['user_id']).first()
    if not project:
        flash('Access denied','danger')
        return redirect(url_for('dashboard'))

    db.session.delete(task)
    db.session.commit()
    return redirect(url_for('project_view', project_id=task.project_id))

@app.route('/upload_file/<project_id>', methods=['POST'])
def upload_file(project_id):
    if 'user_id' not in session: return jsonify({"error":"Unauthorized"}),401
    project = Project.query.filter_by(id=project_id, owner_id=session['user_id']).first()
    if not project:
        flash('Access denied','danger')
        return redirect(url_for('dashboard'))

    if 'file' not in request.files or request.files['file'].filename == '':
        flash('No file selected','danger')
        return redirect(url_for('project_view', project_id=project_id))

    f = request.files['file']
    if f and allowed_file(f.filename):
        filename = secure_filename(f.filename)
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        unique_filename = str(uuid.uuid4())[:8] + "_" + filename
        path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        f.save(path)

        new_file = File(project_id=project_id, filename=filename, filepath=unique_filename)
        db.session.add(new_file)
        db.session.commit()
        flash('File uploaded','success')
    else:
        flash('Invalid file type','danger')
    return redirect(url_for('project_view', project_id=project_id))

@app.route('/download/<int:file_id>')
def download_file(file_id):
    f = File.query.get_or_404(file_id)
    return send_from_directory(app.config['UPLOAD_FOLDER'], f.filepath, as_attachment=True)

@app.route('/client', methods=['GET','POST'])
def client():
    if request.method=='POST':
        pid = request.form.get('project_id')
        return redirect(url_for('client_view', project_id=pid))
    return render_template('client_lookup.html')

@app.route('/client/<project_id>')
def client_view(project_id):
    project = Project.query.get(project_id)
    if not project:
        flash('Invalid Project ID','danger')
        return redirect(url_for('client'))
    
    notes = Note.query.filter_by(project_id=project_id).order_by(Note.created_at.desc()).all()
    tasks = project.tasks
    total = len(tasks)
    done = sum(1 for t in tasks if t.status == 'Done')
    progress = int((done/total)*100) if total > 0 else 0
    return render_template('client_view.html', project=project, tasks=tasks, files=project.files, progress=progress, notes=notes)


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='127.0.0.1', port=5000, debug=True)
