import os, resend, uuid
from datetime import datetime, timedelta, timezone
from flask import (Flask, render_template, request, redirect, url_for,
                   flash, send_from_directory, abort, jsonify)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from apscheduler.schedulers.background import BackgroundScheduler
from functools import wraps

# ── App config ────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY']                  = os.environ.get('SECRET_KEY', 'hutton-change-me')
app.config['SQLALCHEMY_DATABASE_URI']     = 'sqlite:///portal.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER']              = os.path.join(os.path.dirname(__file__), 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH']         = 50 * 1024 * 1024   # 50 MB

RESEND_API_KEY = os.environ.get('RESEND_API_KEY', '')
FROM_EMAIL     = os.environ.get('FROM_EMAIL', 'noreply@huttonstrata.com')
ALLOWED_EXT    = {'pdf', 'jpg', 'jpeg', 'png', 'doc', 'docx', 'xls', 'xlsx'}

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db           = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# ── Models ────────────────────────────────────────────────────────────────────

# RBAC roles: super_admin, strata_manager, council_member, owner, tenant, contractor
user_strata_roles = db.Table('user_strata_roles',
    db.Column('id',         db.String(36), primary_key=True, default=lambda: str(uuid.uuid4())),
    db.Column('user_id',    db.Integer, db.ForeignKey('user.id',    ondelete='CASCADE')),
    db.Column('strata_id',  db.Integer, db.ForeignKey('strata.id',  ondelete='CASCADE')),
    db.Column('role',       db.String(30), nullable=False),
    db.Column('created_at', db.DateTime, default=datetime.utcnow)
)

class User(UserMixin, db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    email         = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    first_name    = db.Column(db.String(100), default='')
    last_name     = db.Column(db.String(100), default='')
    is_active     = db.Column(db.Boolean, default=True)
    is_super_admin= db.Column(db.Boolean, default=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    stratas       = db.relationship('Strata', secondary=user_strata_roles,
                                    backref='users', lazy='dynamic')

    def set_password(self, pw):  self.password_hash = generate_password_hash(pw)
    def check_password(self, pw): return check_password_hash(self.password_hash, pw)

    @property
    def full_name(self):
        return f"{self.first_name} {self.last_name}".strip() or self.email

    def role_for(self, strata_id):
        row = db.session.execute(
            user_strata_roles.select().where(
                user_strata_roles.c.user_id   == self.id,
                user_strata_roles.c.strata_id == strata_id
            )
        ).fetchone()
        return row.role if row else None


class Strata(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    plan_number  = db.Column(db.String(50), nullable=False)   # e.g. BCS1234
    name         = db.Column(db.String(255), nullable=False)
    address      = db.Column(db.Text, default='')
    created_at   = db.Column(db.DateTime, default=datetime.utcnow)

    folders      = db.relationship('Folder',   backref='strata', lazy='dynamic', cascade='all,delete')
    documents    = db.relationship('Document', backref='strata', lazy='dynamic', cascade='all,delete')


class Folder(db.Model):
    id                  = db.Column(db.Integer, primary_key=True)
    strata_id           = db.Column(db.Integer, db.ForeignKey('strata.id', ondelete='CASCADE'))
    parent_id           = db.Column(db.Integer, db.ForeignKey('folder.id', ondelete='CASCADE'), nullable=True)
    name                = db.Column(db.String(255), nullable=False)
    requires_45day_purge= db.Column(db.Boolean, default=False)
    created_at          = db.Column(db.DateTime, default=datetime.utcnow)

    children  = db.relationship('Folder',   backref=db.backref('parent', remote_side='Folder.id'), lazy='dynamic')
    documents = db.relationship('Document', backref='folder', lazy='dynamic', cascade='all,delete')


class Document(db.Model):
    id              = db.Column(db.Integer, primary_key=True)
    strata_id       = db.Column(db.Integer, db.ForeignKey('strata.id',  ondelete='CASCADE'))
    folder_id       = db.Column(db.Integer, db.ForeignKey('folder.id',  ondelete='CASCADE'))
    title           = db.Column(db.String(255), nullable=False)
    filename        = db.Column(db.String(512), nullable=False)
    file_size       = db.Column(db.Integer, default=0)
    mime_type       = db.Column(db.String(100), default='application/octet-stream')
    uploaded_by_id  = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='SET NULL'), nullable=True)
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)
    self_destruct_at= db.Column(db.DateTime, nullable=True)
    deleted_at      = db.Column(db.DateTime, nullable=True)

    uploaded_by = db.relationship('User', foreign_keys=[uploaded_by_id])


class AuditLog(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='SET NULL'), nullable=True)
    strata_id   = db.Column(db.Integer, nullable=True)
    action      = db.Column(db.String(100), nullable=False)
    entity_type = db.Column(db.String(50), nullable=False)
    entity_id   = db.Column(db.String(50), nullable=True)
    ip_address  = db.Column(db.String(45), nullable=True)
    details     = db.Column(db.Text, nullable=True)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)


@login_manager.user_loader
def load_user(uid): return User.query.get(int(uid))

# ── Helpers ───────────────────────────────────────────────────────────────────

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXT

def audit(action, entity_type, entity_id=None, strata_id=None, details=None):
    log = AuditLog(
        user_id     = current_user.id if current_user.is_authenticated else None,
        strata_id   = strata_id,
        action      = action,
        entity_type = entity_type,
        entity_id   = str(entity_id) if entity_id else None,
        ip_address  = request.remote_addr,
        details     = details
    )
    db.session.add(log)
    db.session.commit()

# Role permission matrix
PERMISSIONS = {
    'super_admin':    {'browse': True,  'read': True,  'write': True,  'delete': True},
    'strata_manager': {'browse': True,  'read': True,  'write': True,  'delete': True},
    'council_member': {'browse': True,  'read': True,  'write': False, 'delete': False},
    'owner':          {'browse': True,  'read': True,  'write': False, 'delete': False},
    'tenant':         {'browse': True,  'read': True,  'write': False, 'delete': False},
    'contractor':     {'browse': False, 'read': False, 'write': True,  'delete': False},
}

def can(action, strata_id):
    if current_user.is_super_admin: return True
    role = current_user.role_for(strata_id)
    if not role: return False
    return PERMISSIONS.get(role, {}).get(action, False)

def require_permission(action, strata_id_param='strata_id'):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            sid = kwargs.get(strata_id_param)
            if not can(action, sid):
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator

def send_email(to_list, subject, body):
    if not RESEND_API_KEY or not to_list: return
    resend.api_key = RESEND_API_KEY
    try:
        resend.Emails.send({
            'from': FROM_EMAIL,
            'to': to_list,
            'subject': subject,
            'text': body
        })
    except Exception as e:
        print(f"Email error: {e}")

# ── 45-day purge job ──────────────────────────────────────────────────────────

def run_purge():
    with app.app_context():
        now = datetime.utcnow()
        expired = Document.query.filter(
            Document.deleted_at == None,
            db.or_(
                Document.self_destruct_at <= now,
                db.and_(
                    Document.folder_id.in_(
                        db.session.query(Folder.id).filter(Folder.requires_45day_purge == True)
                    ),
                    Document.created_at <= now - timedelta(days=45)
                )
            )
        ).all()
        for doc in expired:
            path = os.path.join(app.config['UPLOAD_FOLDER'], doc.filename)
            try:
                if os.path.exists(path): os.remove(path)
            except Exception as e:
                print(f"Purge error removing file: {e}")
                continue
            doc.deleted_at = now
            doc.filename   = 'PURGED_BY_SYSTEM'
            db.session.add(AuditLog(
                action='SYSTEM_FILE_AUTO_PURGE', entity_type='DOCUMENT',
                entity_id=str(doc.id), strata_id=doc.strata_id,
                details=f'45-day auto-purge: "{doc.title}"'
            ))
        db.session.commit()
        print(f"Purge job: {len(expired)} documents purged.")

scheduler = BackgroundScheduler()
scheduler.add_job(run_purge, 'interval', hours=24)
scheduler.start()

# ── Default folder template ───────────────────────────────────────────────────

DEFAULT_FOLDERS = [
    {'name': 'Official Records', 'purge': False, 'children': [
        {'name': 'Bylaws and Rules',              'purge': False},
        {'name': 'Minutes — General and Council', 'purge': False},
        {'name': 'Form B and F Issued History',   'purge': False},
    ]},
    {'name': 'Building Operations', 'purge': False, 'children': [
        {'name': 'Depreciation Reports',  'purge': False},
        {'name': 'Engineering Reports',   'purge': False},
    ]},
    {'name': 'Contractor Submissions', 'purge': True, 'children': [
        {'name': 'Maintenance Quotes and Invoices', 'purge': True},
        {'name': 'Site Progress Photos',            'purge': True},
        {'name': 'Hazard Assessments',              'purge': True},
    ]},
]

def create_default_folders(strata):
    for f in DEFAULT_FOLDERS:
        parent = Folder(strata_id=strata.id, name=f['name'], requires_45day_purge=f['purge'])
        db.session.add(parent)
        db.session.flush()
        for c in f.get('children', []):
            child = Folder(strata_id=strata.id, parent_id=parent.id,
                           name=c['name'], requires_45day_purge=c['purge'])
            db.session.add(child)

# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/login', methods=['GET','POST'])
def login():
    if current_user.is_authenticated: return redirect(url_for('dashboard'))
    if request.method == 'POST':
        user = User.query.filter_by(email=request.form['email'].strip().lower()).first()
        if user and user.check_password(request.form['password']) and user.is_active:
            login_user(user)
            audit('USER_LOGIN', 'USER', user.id)
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    audit('USER_LOGOUT', 'USER', current_user.id)
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    if current_user.is_super_admin:
        stratas = Strata.query.order_by(Strata.name).all()
    else:
        stratas = current_user.stratas.order_by(Strata.name).all()
    return render_template('dashboard.html', stratas=stratas)

@app.route('/strata/<int:strata_id>')
@login_required
def strata_view(strata_id):
    strata = Strata.query.get_or_404(strata_id)
    if not can('browse', strata_id) and not can('write', strata_id):
        abort(403)
    role = 'super_admin' if current_user.is_super_admin else current_user.role_for(strata_id)
    # Contractor sees only dropbox
    if role == 'contractor':
        folders = Folder.query.filter_by(strata_id=strata_id, parent_id=None).all()
        contractor_folders = []
        for f in folders:
            if f.requires_45day_purge:
                contractor_folders.append(f)
            for c in f.children:
                if c.requires_45day_purge:
                    contractor_folders.append(c)
        return render_template('contractor_dropbox.html', strata=strata, folders=contractor_folders)
    root_folders = Folder.query.filter_by(strata_id=strata_id, parent_id=None).order_by(Folder.name).all()
    audit('STRATA_VIEW', 'STRATA', strata_id, strata_id)
    return render_template('strata.html', strata=strata, root_folders=root_folders, role=role)

@app.route('/strata/<int:strata_id>/folder/<int:folder_id>')
@login_required
def folder_view(strata_id, folder_id):
    if not can('browse', strata_id): abort(403)
    strata = Strata.query.get_or_404(strata_id)
    folder = Folder.query.get_or_404(folder_id)
    if folder.strata_id != strata_id: abort(404)
    docs = Document.query.filter_by(folder_id=folder_id, deleted_at=None).order_by(Document.created_at.desc()).all()
    subfolders = Folder.query.filter_by(parent_id=folder_id).order_by(Folder.name).all()
    role = 'super_admin' if current_user.is_super_admin else current_user.role_for(strata_id)
    audit('FOLDER_VIEW', 'FOLDER', folder_id, strata_id)
    return render_template('folder.html', strata=strata, folder=folder,
                           docs=docs, subfolders=subfolders, role=role)

@app.route('/strata/<int:strata_id>/folder/<int:folder_id>/upload', methods=['POST'])
@login_required
def upload_doc(strata_id, folder_id):
    if not can('write', strata_id): abort(403)
    strata = Strata.query.get_or_404(strata_id)
    folder = Folder.query.get_or_404(folder_id)
    if folder.strata_id != strata_id: abort(404)
    f = request.files.get('file')
    if not f or not allowed_file(f.filename):
        flash('Invalid file type.')
        return redirect(request.referrer)
    ext       = f.filename.rsplit('.', 1)[1].lower()
    safe_name = f"{uuid.uuid4().hex}.{ext}"
    f.save(os.path.join(app.config['UPLOAD_FOLDER'], safe_name))
    title = request.form.get('title') or secure_filename(f.filename)
    destruct = None
    if folder.requires_45day_purge:
        destruct = datetime.utcnow() + timedelta(days=45)
    doc = Document(
        strata_id      = strata_id,
        folder_id      = folder_id,
        title          = title,
        filename       = safe_name,
        file_size      = request.content_length or 0,
        mime_type      = f.content_type or 'application/octet-stream',
        uploaded_by_id = current_user.id,
        self_destruct_at = destruct
    )
    db.session.add(doc)
    db.session.commit()
    audit('FILE_UPLOAD', 'DOCUMENT', doc.id, strata_id, f'Uploaded to {folder.name}')
    # Notify strata users if contractor
    role = current_user.role_for(strata_id)
    if role == 'contractor':
        recipients = [u.email for u in strata.users if current_user.role_for(strata_id) != 'contractor']
        if recipients:
            send_email(recipients,
                f'New contractor document — {strata.name}',
                f'A contractor has submitted a file to {folder.name} in {strata.name}.\n\nDocument: {title}\n\nLog in to view it.')
    flash('File uploaded successfully.')
    return redirect(request.referrer or url_for('strata_view', strata_id=strata_id))

@app.route('/doc/<int:doc_id>/view')
@login_required
def view_doc(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.deleted_at: abort(404)
    if not can('read', doc.strata_id): abort(403)
    audit('FILE_VIEW', 'DOCUMENT', doc_id, doc.strata_id)
    return send_from_directory(app.config['UPLOAD_FOLDER'], doc.filename,
                               as_attachment=False, download_name=doc.title)

@app.route('/doc/<int:doc_id>/download')
@login_required
def download_doc(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if doc.deleted_at: abort(404)
    if not can('read', doc.strata_id): abort(403)
    audit('FILE_DOWNLOAD', 'DOCUMENT', doc_id, doc.strata_id)
    return send_from_directory(app.config['UPLOAD_FOLDER'], doc.filename,
                               as_attachment=True, download_name=doc.title)

@app.route('/doc/<int:doc_id>/delete', methods=['POST'])
@login_required
def delete_doc(doc_id):
    doc = Document.query.get_or_404(doc_id)
    if not can('delete', doc.strata_id): abort(403)
    path = os.path.join(app.config['UPLOAD_FOLDER'], doc.filename)
    if os.path.exists(path): os.remove(path)
    db.session.delete(doc)
    db.session.commit()
    audit('FILE_DELETE', 'DOCUMENT', doc_id, doc.strata_id)
    flash('Document deleted.')
    return redirect(request.referrer or url_for('dashboard'))

# ── Admin routes ──────────────────────────────────────────────────────────────

def super_admin_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_super_admin:
            abort(403)
        return f(*args, **kwargs)
    return wrapped

@app.route('/admin')
@login_required
@super_admin_required
def admin():
    tab = request.args.get('tab', 'stratas')
    stratas = Strata.query.order_by(Strata.name).all()
    users   = User.query.order_by(User.email).all()
    return render_template('admin.html', tab=tab, stratas=stratas, users=users)

@app.route('/admin/strata/add', methods=['POST'])
@login_required
@super_admin_required
def admin_add_strata():
    name   = request.form['name'].strip()
    plan   = request.form['plan_number'].strip()
    addr   = request.form.get('address','').strip()
    strata = Strata(name=name, plan_number=plan, address=addr)
    db.session.add(strata)
    db.session.flush()
    create_default_folders(strata)
    db.session.commit()
    flash(f'Strata "{name}" created with default folder structure.')
    return redirect(url_for('admin', tab='stratas'))

@app.route('/admin/strata/<int:strata_id>/delete', methods=['POST'])
@login_required
@super_admin_required
def admin_delete_strata(strata_id):
    s = Strata.query.get_or_404(strata_id)
    db.session.delete(s)
    db.session.commit()
    flash(f'Strata "{s.name}" deleted.')
    return redirect(url_for('admin', tab='stratas'))

@app.route('/admin/user/add', methods=['POST'])
@login_required
@super_admin_required
def admin_add_user():
    email = request.form['email'].strip().lower()
    if User.query.filter_by(email=email).first():
        flash('Email already exists.')
        return redirect(url_for('admin', tab='users'))
    u = User(
        email      = email,
        first_name = request.form.get('first_name','').strip(),
        last_name  = request.form.get('last_name','').strip(),
        is_super_admin = ('is_super_admin' in request.form)
    )
    u.set_password(request.form['password'])
    db.session.add(u)
    db.session.commit()
    flash(f'User {email} created.')
    return redirect(url_for('admin', tab='users'))

@app.route('/admin/user/<int:user_id>/delete', methods=['POST'])
@login_required
@super_admin_required
def admin_delete_user(user_id):
    if user_id == current_user.id:
        flash("You can't delete your own account.")
        return redirect(url_for('admin', tab='users'))
    u = User.query.get_or_404(user_id)
    db.session.delete(u)
    db.session.commit()
    flash(f'User {u.email} deleted.')
    return redirect(url_for('admin', tab='users'))

@app.route('/admin/assign', methods=['POST'])
@login_required
@super_admin_required
def admin_assign():
    user_id  = int(request.form['user_id'])
    strata_id= int(request.form['strata_id'])
    role     = request.form['role']
    # Remove existing role for this user+strata first
    db.session.execute(
        user_strata_roles.delete().where(
            user_strata_roles.c.user_id   == user_id,
            user_strata_roles.c.strata_id == strata_id
        )
    )
    db.session.execute(user_strata_roles.insert().values(
        id=str(uuid.uuid4()), user_id=user_id, strata_id=strata_id, role=role
    ))
    db.session.commit()
    flash('Assignment saved.')
    return redirect(url_for('admin', tab='assignments'))

@app.route('/admin/unassign', methods=['POST'])
@login_required
@super_admin_required
def admin_unassign():
    user_id   = int(request.form['user_id'])
    strata_id = int(request.form['strata_id'])
    db.session.execute(
        user_strata_roles.delete().where(
            user_strata_roles.c.user_id   == user_id,
            user_strata_roles.c.strata_id == strata_id
        )
    )
    db.session.commit()
    flash('Assignment removed.')
    return redirect(url_for('admin', tab='assignments'))

@app.route('/admin/audit')
@login_required
@super_admin_required
def admin_audit():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(200).all()
    return render_template('audit.html', logs=logs)

# ── Init & run ────────────────────────────────────────────────────────────────

def init_db():
    db.create_all()
    if not User.query.filter_by(email='admin@huttonstrata.com').first():
        admin = User(
            email          = 'admin@huttonstrata.com',
            first_name     = 'Hutton',
            last_name      = 'Admin',
            is_super_admin = True
        )
        admin.set_password('hutton2024')
        db.session.add(admin)
        db.session.commit()
        print('Default admin created: admin@huttonstrata.com / hutton2024')

with app.app_context():
    init_db()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
