#!/usr/bin/env python3
"""
Улучшенный app.py — учёт посещаемости
Включает:
 - конфигурацию через окружение
 - безопасные cookie
 - валидацию и уникальные имена для загружаемых изображений (Pillow)
 - защищённое удаление файлов
 - чтение .txt в памяти
 - замена отметки посещаемости за день (вместо дублирования)
 - обработчик RequestEntityTooLarge
 - небольшие оптимизации (logging, sqlite row_factory)

Требования (pip):
 pip install flask pillow

Запуск (локально):
 export ADMIN_PASSWORD="твой_пароль"
 export SECRET_KEY="длинный_секрет"
 python3 app.py

Примечание: для production — запускай через gunicorn/uvicorn + nginx + HTTPS.
"""

import os
import logging
import sqlite3
from datetime import datetime, timedelta
from uuid import uuid4
from pathlib import Path

from flask import (
    Flask, render_template_string, request, redirect, url_for, flash,
    session, abort, send_from_directory
)
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

# Pillow
from PIL import Image

# ---------------- CONFIG ----------------
UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', 'static/uploads')
ALLOWED_IMAGE_EXT = {'png', 'jpg', 'jpeg', 'gif'}
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'txt'}
MAX_CONTENT_LENGTH = int(os.environ.get('MAX_CONTENT_LENGTH', 4 * 1024 * 1024))  # 4 MB by default
DB_PATH = os.environ.get('DB_PATH', 'attendance.db')

ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'нур')

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['ALLOWED_EXTENSIONS'] = ALLOWED_EXTENSIONS
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# SECRET_KEY from env or temp (not recommended for prod)
app.secret_key = os.environ.get('SECRET_KEY') or os.environ.get('FLASK_SECRET') or str(uuid4())


# session cookie security
app.config.update(
    SESSION_COOKIE_SECURE=bool(os.environ.get('SESSION_COOKIE_SECURE', '0') == '1'),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE=os.environ.get('SESSION_COOKIE_SAMESITE', 'Lax'),
)
app.permanent_session_lifetime = timedelta(hours=int(os.environ.get('SESSION_LIFETIME_HRS', 8)))

# ---------------- logging ----------------
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# ---------------- FS SETUP ----------------
Path(app.config['UPLOAD_FOLDER']).mkdir(parents=True, exist_ok=True)

# place a default placeholder image name — you can put static/uploads/default.png manually
DEFAULT_PHOTO = 'default.png'

# ---------------- DB ----------------

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY,
            name TEXT UNIQUE,
            course INTEGER DEFAULT 1
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY,
            name TEXT,
            group_id INTEGER,
            photo TEXT,
            FOREIGN KEY(group_id) REFERENCES groups(id)
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY,
            student_id INTEGER,
            date TEXT,
            time TEXT,
            status TEXT,
            FOREIGN KEY(student_id) REFERENCES students(id)
        )
    ''')
    # индекс для быстрого поиска по студенту и дате
    c.execute('CREATE INDEX IF NOT EXISTS idx_attendance_student_date ON attendance(student_id, date)')
    conn.commit()
    conn.close()

init_db()

# ---------------- HELPERS ----------------

def allowed_file(filename, allowed_set=None):
    allowed = allowed_set or app.config['ALLOWED_EXTENSIONS']
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed


def save_image_file(file_storage):
    """Сохраняет изображение с уникальным именем и валидирует через Pillow.
    Возвращает имя сохранённого файла или None при ошибке."""
    if not file_storage or not file_storage.filename:
        return None
    if not allowed_file(file_storage.filename, ALLOWED_IMAGE_EXT):
        return None

    filename = secure_filename(file_storage.filename)
    ext = filename.rsplit('.', 1)[1].lower()
    unique_name = f"{uuid4().hex}.{ext}"
    path = os.path.join(app.config['UPLOAD_FOLDER'], unique_name)

    try:
        file_storage.save(path)
        # валидация файла как изображения
        with Image.open(path) as img:
            img.verify()
    except Exception as e:
        logger.warning('Invalid image upload: %s', e)
        try:
            os.remove(path)
        except Exception:
            pass
        return None
    return unique_name


def safe_remove_upload(filename):
    if not filename:
        return
    if filename == DEFAULT_PHOTO:
        return
    upload_dir = os.path.abspath(app.config['UPLOAD_FOLDER'])
    full = os.path.abspath(os.path.join(upload_dir, filename))
    if not full.startswith(upload_dir):
        # попытка удаления вне папки — игнорируем
        logger.warning('Unsafe delete attempt: %s', full)
        return
    try:
        os.remove(full)
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.warning('Could not remove file %s: %s', full, e)

# ---------------- AUTH HELPERS ----------------

def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('admin'):
            flash('Требуется вход в админку.')
            return redirect(url_for('login', next=request.path))
        return fn(*args, **kwargs)
    return wrapper

# ---------------- STYLES & TEMPLATES ----------------
COMMON_CSS = """
<style>
    body { font-family: 'Segoe UI', Tahoma, sans-serif; background-color: #0d0d0d; color: #eaeaea; margin: 0; padding: 24px; }
    .container { max-width: 1000px; margin: 0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; gap:10px; margin-bottom:18px; }
    h1 { color:#4da3ff; margin:0; font-size:22px; }
    nav a { color:#9fbff6; margin-left:12px; text-decoration:none; }
    nav a:hover { text-decoration:underline; }
    .card { background:#121212; border-radius:12px; padding:18px; margin-bottom:16px; box-shadow:0 8px 24px rgba(0,0,0,0.6); }
    form.inline { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
    input[type=text], select, input[type=file] { background:#171717; border:1px solid #2a2a2a; color:#eaeaea; padding:10px; border-radius:8px; }
    button { background:#4da3ff; color:#051028; padding:8px 12px; border-radius:8px; border:none; font-weight:600; cursor:pointer; }
    button.ghost { background:transparent; color:#9fbff6; border:1px solid #222; }
    button.danger { background:#ff5c5c; color:#fff; }
    button.small { padding:6px 8px; font-size:13px; }
    .groups-grid { display:grid; grid-template-columns: repeat(auto-fill,minmax(260px,1fr)); gap:12px; }
    .group-item { display:flex; flex-direction:column; gap:12px; }
    ul { list-style:none; padding:0; margin:0; }
    li.student { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:10px; border-radius:8px; background:#121212; border:1px solid #1b1b1b; }
    .student-left { display:flex; align-items:center; gap:12px; }
    img.photo { width:48px; height:48px; object-fit:cover; border-radius:8px; border:1px solid #222; }
    .actions { display:flex; gap:8px; align-items:center; }
    .flash { color:#ff7b7b; text-align:center; margin-bottom:10px; font-weight:700; }
    table { width:100%; border-collapse:collapse; margin-top:10px; background:#0f0f0f; border-radius:8px; overflow:hidden; }
    th { background:#0f4fb3; color:white; padding:10px; text-align:left; }
    td { padding:8px; border-bottom:1px solid #1a1a1a; }
    .muted { color:#9aa5b1; font-size:13px; }
    .course-title { color:#9fbff6; margin:8px 0; font-weight:700; }
    .center { text-align:center; }
    small.hint { color:#8b99a6; display:block; margin-top:6px; }
</style>
"""

# (Templates: INDEX_HTML, GROUP_HTML, ADD_STUDENT_HTML, UPLOAD_HTML, LOGIN_HTML, REPORT_HTML)
# Для краткости я оставлю их почти без изменений — только использую текущую версию.

INDEX_HTML = COMMON_CSS + """
<!DOCTYPE html>
<html><head><title>Посещаемость — Главная</title></head>
<body>
<div class="container">
<header>
  <h1>Система учёта посещаемости</h1>
  <nav>
    {% if session.admin %}
      <span class="muted">admin</span>
      <a href="{{ url_for('logout') }}" class="ghost">Выйти</a>
    {% else %}
      <a href="{{ url_for('login') }}">Вход в админку</a>
    {% endif %}
    <a href="{{ url_for('weekly_report') }}">Еженедельный отчёт</a>
  </nav>
</header>

{% with messages = get_flashed_messages() %}
  {% if messages %}
    <div class="flash">
      {% for m in messages %} <div>{{ m }}</div> {% endfor %}
    </div>
  {% endif %}
{% endwith %}

<div class="card">
  <form class="inline" method="POST" action="{{ url_for('add_group') }}">
    <input type="text" name="group_name" placeholder="Название группы (пример: ПОВ-1-23)" required>
    <select name="course">
      <option value="1">Курс 1</option>
      <option value="2">Курс 2</option>
      <option value="3">Курс 3</option>
    </select>
    <button type="submit">Добавить группу</button>
    {% if session.admin %}
      <small class="hint">Админ включён — можно удалять/загружать студентов и группы</small>
    {% endif %}
  </form>
</div>

<div class="card">
  <h2 class="muted">Группы по курсам</h2>

  {% for course in [1,2,3] %}
    <div>
      <div class="course-title">Курс {{ course }}</div>
      <div class="groups-grid">
        {% for g in groups_by_course[course] %}
          <div class="group-item card">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <div>
                <strong>{{ g['name'] }}</strong><br><small class="muted">ID: {{ g['id'] }}</small>
              </div>
              <div style="text-align:right">
                <a class="ghost" href="{{ url_for('group_students', group_id=g['id']) }}">Открыть</a>
                {% if session.admin %}
                  <form method="POST" action="{{ url_for('delete_group', group_id=g['id']) }}" style="display:inline;">
                    <button class="danger small" onclick="return confirm('Удалить группу и всех студентов?');">Удалить</button>
                  </form>
                {% endif %}
              </div>
            </div>

            <div class="muted" style="margin-top:8px;">
              Студентов: {{ counts.get(g['id'], 0) }}
            </div>

            {% if session.admin %}
            <div style="display:flex;gap:8px;margin-top:10px;">
              <a class="ghost" href="{{ url_for('group_students', group_id=g['id']) }}">Управление</a>
              <a class="ghost" href="{{ url_for('upload_students', group_id=g['id']) }}">Загрузить .txt</a>
            </div>
            {% endif %}
          </div>
        {% endfor %}
        {% if groups_by_course[course]|length == 0 %}
          <div class="card muted">Нет групп</div>
        {% endif %}
      </div>
    </div>
  {% endfor %}
</div>

</div>
</body></html>
"""

GROUP_HTML = COMMON_CSS + """
<!DOCTYPE html><html><head><title>Группа</title></head><body>
<div class="container">
<header style="margin-bottom:10px;">
  <a href="{{ url_for('index') }}" class="ghost">← Назад</a>
</header>

<div class="card">
  <h2>{{ group_name }} <small class="muted"> (Курс {{ course }})</small></h2>

  {% with messages = get_flashed_messages() %}
    {% if messages %}
      <div class="flash">
        {% for m in messages %} <div>{{ m }}</div> {% endfor %}
      </div>
    {% endif %}
  {% endwith %}

  <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px;">
    <a class="ghost" href="{{ url_for('add_student', group_id=group_id) }}">➕ Добавить студента</a>
    {% if session.admin %}
      <a class="ghost" href="{{ url_for('upload_students', group_id=group_id) }}">📥 Загрузить .txt</a>
    {% endif %}
  </div>

  <ul>
    {% for s in students %}
      <li class="student">
        <div class="student-left">
          <img class="photo" src="/static/uploads/{{ s['photo'] or '" + DEFAULT_PHOTO + "' }}" alt="Фото">
          <div>
            <strong>{{ s['name'] }}</strong><br><small class="muted">ID: {{ s['id'] }}</small>
          </div>
        </div>

        <div class="actions">
          <form method="POST" action="{{ url_for('mark_attendance', student_id=s['id']) }}" style="display:inline;">
            <input type="hidden" name="status" value="present">
            <button class="small" type="submit">✅ Пришёл</button>
          </form>

          <form method="POST" action="{{ url_for('mark_attendance', student_id=s['id']) }}" style="display:inline;">
            <input type="hidden" name="status" value="absent">
            <button class="small ghost" type="submit">❌ Отсутствует</button>
          </form>

          <form method="POST" action="{{ url_for('cancel_attendance', student_id=s['id']) }}" style="display:inline;">
            <button class="small" type="submit">↩️ Отменить</button>
          </form>

          {% if session.admin %}
            <form method="POST" action="{{ url_for('delete_student', student_id=s['id']) }}" style="display:inline;">
              <button class="small danger" onclick="return confirm('Удалить студента?');">Удалить</button>
            </form>
          {% endif %}
        </div>
      </li>
    {% endfor %}
    {% if students|length == 0 %}
      <li class="student center">Нет студентов в группе</li>
    {% endif %}
  </ul>
</div>

</div>
</body></html>
"""

ADD_STUDENT_HTML = COMMON_CSS + """
<!DOCTYPE html><html><head><title>Добавить студента</title></head><body>
<div class="container">
  <a href="{{ url_for('group_students', group_id=group_id) }}" class="ghost">← Назад</a>
  <div class="card">
    <h2>Добавить студента в {{ group_name }}</h2>
    {% with messages = get_flashed_messages() %}
      {% if messages %}
        <div class="flash">
          {% for m in messages %} <div>{{ m }}</div> {% endfor %}
        </div>
      {% endif %}
    {% endwith %}

    <form method="POST" enctype="multipart/form-data">
      <input type="text" name="name" placeholder="ФИО студента" required>
      <input type="file" name="photo" accept="image/*">
      <button type="submit">Добавить</button>
    </form>
  </div>
</div>
</body></html>
"""

UPLOAD_HTML = COMMON_CSS + """
<!DOCTYPE html><html><head><title>Загрузка .txt</title></head><body>
<div class="container">
  <a href="{{ url_for('group_students', group_id=group_id) }}" class="ghost">← Назад</a>
  <div class="card">
    <h2>Загрузить студентов (.txt) в {{ group_name }}</h2>
    <p class="muted">Одна строка — одно ФИО. Пустые строки игнорируются. Можно в строке писать "1-Иванов Иван" — префикс курса будет отброшен.</p>

    <form method="POST" enctype="multipart/form-data">
      <input type="file" name="file" accept=".txt" required>
      <button type="submit">Загрузить и добавить</button>
    </form>
  </div>
</div>
</body></html>
"""

LOGIN_HTML = COMMON_CSS + """
<!DOCTYPE html><html><head><title>Вход</title></head><body>
<div class="container">
  <div class="card" style="max-width:420px;margin:30px auto;">
    <h2 class="center">Вход в админку</h2>
    {% if error %}<div class="flash">{{ error }}</div>{% endif %}
    <form method="POST">
      <input type="password" name="password" placeholder="Пароль" required>
      <button type="submit">Войти</button>
    </form>
    <div class="muted center" style="margin-top:10px;"><small>Пароль хранится в окружении (смените переменную ADMIN_PASSWORD)</small></div>
  </div>
</div>
</body></html>
"""

REPORT_HTML = COMMON_CSS + """
<!DOCTYPE html><html><head><title>Отчёт</title></head><body>
<div class="container">
  <a href="{{ url_for('index') }}" class="ghost">← Назад</a>
  <div class="card">
    <h2>Еженедельный отчёт</h2>
    <p class="muted">Период: {{ week_start_str }} — {{ week_end_str }}</p>
    <table>
      <tr><th>Группа</th><th>Посещаемость</th></tr>
      {% for group, perc in report_data %}
        <tr>
          <td>{{ group }}</td>
          <td style="font-weight:700;color: {% if perc >= 80 %}#00ff99{% else %}#ff7373{% endif %};">{{ "%.2f"|format(perc) }}%</td>
        </tr>
      {% endfor %}
    </table>
    <p class="muted" style="margin-top:8px;">{{ message }}</p>
  </div>
</div>
</body></html>
"""

# ---------------- ROUTES ----------------

@app.route('/')
def index():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM groups")
    rows = c.fetchall()
    groups = [dict(r) for r in rows]
    groups_by_course = {1: [], 2: [], 3: []}
    for g in groups:
        course = g.get('course') or 1
        groups_by_course.setdefault(course, []).append(g)
    counts = {}
    for g in groups:
        c.execute("SELECT COUNT(*) FROM students WHERE group_id = ?", (g['id'],))
        counts[g['id']] = c.fetchone()[0]
    conn.close()
    return render_template_string(INDEX_HTML, groups_by_course=groups_by_course, counts=counts)


@app.route('/add_group', methods=['POST'])
@login_required
def add_group():
    name = request.form['group_name'].strip()
    try:
        course = int(request.form.get('course', 1))
        if course not in (1,2,3):
            course = 1
    except:
        course = 1
    conn = get_db_connection()
    c = conn.cursor()
    try:
        c.execute("INSERT INTO groups (name, course) VALUES (?, ?)", (name, course))
        conn.commit()
        flash('Группа добавлена!')
    except sqlite3.IntegrityError:
        flash('Группа уже существует!')
    conn.close()
    return redirect(url_for('index'))


@app.route('/group/<int:group_id>')
def group_students(group_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name, course FROM groups WHERE id = ?", (group_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        abort(404)
    group_name, course = row['name'], row['course']
    c.execute("SELECT * FROM students WHERE group_id = ?", (group_id,))
    students = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template_string(GROUP_HTML, students=students, group_name=group_name, group_id=group_id, course=course)


@app.route('/add_student/<int:group_id>', methods=['GET', 'POST'])
@login_required
def add_student(group_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name FROM groups WHERE id = ?", (group_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        abort(404)
    group_name = row['name']
    if request.method == 'POST':
        name = request.form['name'].strip()
        file = request.files.get('photo')
        filename = None
        if file and file.filename:
            saved = save_image_file(file)
            if not saved:
                flash('Неверный формат фото или файл повреждён.')
                return redirect(request.url)
            filename = saved
        c.execute("INSERT INTO students (name, group_id, photo) VALUES (?, ?, ?)", (name, group_id, filename))
        conn.commit()
        conn.close()
        flash('Студент добавлен!')
        return redirect(url_for('group_students', group_id=group_id))
    conn.close()
    return render_template_string(ADD_STUDENT_HTML, group_id=group_id, group_name=group_name)


@app.route('/upload_students/<int:group_id>', methods=['GET','POST'])
@login_required
def upload_students(group_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT name FROM groups WHERE id = ?", (group_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        abort(404)
    group_name = row['name']

    if request.method == 'POST':
        f = request.files.get('file')
        if not f or not f.filename:
            flash('Файл не выбран.')
            return redirect(request.url)
        if not allowed_file(f.filename, {'txt'}):
            flash('Только .txt файлы поддерживаются.')
            return redirect(request.url)
        try:
            content = f.read().decode('utf-8', errors='ignore').splitlines()
        except Exception:
            flash('Не удалось прочитать файл.')
            return redirect(request.url)

        added = 0
        for line in content:
            line = line.strip()
            if not line:
                continue
            if len(line) > 2 and line[1] == '-' and line[0] in '123':
                line = line[2:].strip()
            if '\t' in line:
                line = line.split('\t')[0].strip()
            if ',' in line and len(line.split(',')) > 1 and len(line.split(',')) < 4:
                line = ' '.join([p.strip() for p in line.split(',')[::-1]]).strip()
            if line:
                c.execute("INSERT INTO students (name, group_id, photo) VALUES (?, ?, ?)", (line, group_id, None))
                added += 1
        conn.commit()
        conn.close()
        flash(f'Добавлено {added} студентов.')
        return redirect(url_for('group_students', group_id=group_id))

    conn.close()
    return render_template_string(UPLOAD_HTML, group_id=group_id, group_name=group_name)


@app.route('/mark_attendance/<int:student_id>', methods=['POST'])
def mark_attendance(student_id):
    status = request.form.get('status')
    if status not in ('present','absent'):
        flash('Неверный статус.')
        return redirect(request.referrer or url_for('index'))
    now = datetime.now()
    date = now.strftime('%Y-%m-%d')
    time = now.strftime('%H:%M:%S')
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM attendance WHERE student_id = ? AND date = ? ORDER BY id DESC LIMIT 1", (student_id, date))
    r = c.fetchone()
    if r:
        # Обновляем существующую запись за сегодня
        c.execute("UPDATE attendance SET time = ?, status = ? WHERE id = ?", (time, status, r['id']))
    else:
        c.execute("INSERT INTO attendance (student_id, date, time, status) VALUES (?, ?, ?, ?)", (student_id, date, time, status))
    conn.commit()
    conn.close()
    flash('Посещаемость отмечена!')
    return redirect(request.referrer or url_for('index'))


@app.route('/cancel_attendance/<int:student_id>', methods=['POST'])
def cancel_attendance(student_id):
    today = datetime.now().strftime('%Y-%m-%d')
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM attendance WHERE student_id = ? AND date = ? ORDER BY id DESC LIMIT 1", (student_id, today))
    row = c.fetchone()
    if row:
        c.execute("DELETE FROM attendance WHERE id = ?", (row['id'],))
        conn.commit()
        flash('Последняя отметка за сегодня удалена.')
    else:
        flash('За сегодня отметок не найдено.')
    conn.close()
    return redirect(request.referrer or url_for('index'))


@app.route('/delete_student/<int:student_id>', methods=['POST'])
@login_required
def delete_student(student_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT photo, group_id FROM students WHERE id = ?", (student_id,))
    r = c.fetchone()
    if not r:
        conn.close()
        flash('Студент не найден.')
        return redirect(request.referrer or url_for('index'))
    photo, gid = r['photo'], r['group_id']
    safe_remove_upload(photo)
    c.execute("DELETE FROM students WHERE id = ?", (student_id,))
    c.execute("DELETE FROM attendance WHERE student_id = ?", (student_id,))
    conn.commit()
    conn.close()
    flash('Студент удалён.')
    return redirect(request.referrer or url_for('group_students', group_id=gid))


@app.route('/delete_group/<int:group_id>', methods=['POST'])
@login_required
def delete_group(group_id):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT photo FROM students WHERE group_id = ?", (group_id,))
    for row in c.fetchall():
        if row['photo']:
            safe_remove_upload(row['photo'])
    c.execute("DELETE FROM attendance WHERE student_id IN (SELECT id FROM students WHERE group_id = ?)", (group_id,))
    c.execute("DELETE FROM students WHERE group_id = ?", (group_id,))
    c.execute("DELETE FROM groups WHERE id = ?", (group_id,))
    conn.commit()
    conn.close()
    flash('Группа и все её студенты удалены.')
    return redirect(url_for('index'))


@app.route('/weekly_report')
def weekly_report():
    now = datetime.now()
    week_start = now - timedelta(days=now.weekday())
    week_end = week_start + timedelta(days=6)
    week_start_str = week_start.strftime('%Y-%m-%d')
    week_end_str = week_end.strftime('%Y-%m-%d')

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("""
        SELECT g.name, COUNT(a.id) as total_days, SUM(CASE WHEN a.status='present' THEN 1 ELSE 0 END) as present_days
        FROM groups g
        LEFT JOIN students s ON g.id = s.group_id
        LEFT JOIN attendance a ON s.id = a.student_id AND a.date BETWEEN ? AND ?
        GROUP BY g.id
    """, (week_start_str, week_end_str))
    reports = c.fetchall()
    conn.close()

    report_data = []
    for r in reports:
        group = r['name']
        total = r['total_days'] or 0
        present = r['present_days'] or 0
        perc = (present / total) * 100 if total > 0 else 0
        report_data.append((group, perc))

    report_data.sort(key=lambda x: x[1], reverse=True)
    if len(report_data) > 1:
        leader = report_data[0][0]
        diff = report_data[0][1] - report_data[1][1]
        message = f"Группа {leader} впереди на {diff:.2f}%."
    else:
        message = "Недостаточно данных для сравнения."

    return render_template_string(REPORT_HTML, report_data=report_data, message=message,
                                  week_start_str=week_start_str, week_end_str=week_end_str)


# ---------------- AUTH ROUTES ----------------
@app.route('/login', methods=['GET','POST'])
def login():
    error = None
    if request.method == 'POST':
        pw = request.form.get('password','tronx')
        if pw == ADMIN_PASSWORD:
            session.permanent = True
            session['admin'] = True
            flash('Вход выполнен.')
            next_url = request.args.get('next') or url_for('index')
            return redirect(next_url)
        else:
            error = 'Неверный пароль.'
    return render_template_string(LOGIN_HTML, error=error)


@app.route('/logout')
def logout():
    session.pop('admin', None)
    flash('Вы вышли.')
    return redirect(url_for('index'))


# ---------------- ERROR HANDLERS ----------------
@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(e):
    flash('Файл превышает максимально допустимый размер.')
    return redirect(request.referrer or url_for('index')), 413


# ---------------- STATIC FILE SERVE (optional helper) ----------------
# Если вы хотите отдавать загруженные файлы безопасно через маршрут:
@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


# ---------------- RUN ----------------
if __name__ == '__main__':
    # debug mode controlled by env
    debug = bool(os.environ.get('FLASK_DEBUG', '0') == '1')
    port = int(os.environ.get('PORT', 8080))
    host = os.environ.get('HOST', '0.0.0.0')
    logger.info('Starting app on %s:%s (debug=%s)', host, port, debug)
    app.run(host=host, port=port, debug=debug)
