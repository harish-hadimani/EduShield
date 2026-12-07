from datetime import datetime, timezone
from functools import wraps
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import uuid

from flask import Flask, Response, abort, flash, jsonify, make_response, redirect, render_template, request, session, url_for
from werkzeug.utils import secure_filename

from auth import AuthManager

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or secrets.token_hex(32)

logger = logging.getLogger(__name__)
STUDENT_DB_PATH = Path(__file__).with_name('attempts.db')
PROFILE_PHOTO_FOLDER = Path(__file__).with_name('static') / 'uploads' / 'profiles'
MAX_PROFILE_PHOTO_BYTES = 5 * 1024 * 1024
HONEYPOT_EVENTS_DB_PATH = Path(__file__).with_name('adaptive_honeypot.db')
AUTH_SESSION_VERSION = 1

TRUST_COOKIE = 'trusted'
auth_manager = AuthManager()


def get_student_profile(username):
    database_path = Path(app.config.get('STUDENT_DB_PATH', STUDENT_DB_PATH))
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        student_columns = {
            row['name'] for row in connection.execute('PRAGMA table_info(students)')
        }
        for column, column_type in (
            ('gender', 'TEXT'),
            ('blood_group', 'TEXT'),
            ('emergency_contact', 'TEXT'),
            ('profile_photo', 'TEXT'),
        ):
            if column not in student_columns:
                connection.execute(f'ALTER TABLE students ADD COLUMN {column} {column_type}')
        connection.commit()

        student = connection.execute(
            """
            SELECT students.*, parents.father_name, parents.father_phone
            FROM students
            LEFT JOIN parents ON parents.student_id = students.id
            WHERE students.username = ?
            """,
            (username,),
        ).fetchone()
        if student is None:
            return None

        profile = dict(student)
        profile['attendance_records'] = [
            dict(row)
            for row in connection.execute(
                """
                SELECT subject, year, month, present, total, percentage
                FROM attendance
                WHERE student_id = ?
                ORDER BY year DESC, month DESC, subject
                """,
                (student['id'],),
            )
        ]
        profile['marks_records'] = [
            dict(row)
            for row in connection.execute(
                """
                SELECT subject, internal_marks, external_marks, total_marks, semester
                FROM marks
                WHERE student_id = ?
                ORDER BY semester DESC, subject
                """,
                (student['id'],),
            )
        ]
        attendance_present = sum(row['present'] or 0 for row in profile['attendance_records'])
        attendance_total = sum(row['total'] or 0 for row in profile['attendance_records'])
        profile['attendance_percent'] = (
            round(attendance_present * 100 / attendance_total, 1)
            if attendance_total
            else None
        )
        profile['courses'] = sorted(
            {
                row['subject']
                for row in profile['attendance_records'] + profile['marks_records']
                if row['subject']
            }
        )
        stored_photo = profile.get('profile_photo') or ''
        photo_path = ''
        stored_photo_parts = stored_photo.split('/')
        if (
            stored_photo.startswith('uploads/profiles/')
            and len(stored_photo_parts) == 3
            and Path(stored_photo).name == stored_photo_parts[-1]
        ):
            photo_path = stored_photo
        if not photo_path:
            local_image = profile.get('image_url') or ''
            if local_image.startswith('/static/') and '..' not in local_image:
                photo_path = local_image[len('/static/'):]
        profile['photo_path'] = photo_path or 'profile.svg'
        return profile
    finally:
        connection.close()


def render_student_profile(edit_values=None, form_errors=None, show_edit_modal=False, status=200):
    username = session.get('erp_username', 'realuser')
    student_profile = get_student_profile(username)
    if student_profile is None:
        abort(404)
    csrf_token = session.setdefault('profile_csrf_token', secrets.token_urlsafe(32))
    return render_template(
        'profile.html',
        student=student_profile,
        csrf_token=csrf_token,
        edit_values=edit_values or {},
        form_errors=form_errors or [],
        show_edit_modal=show_edit_modal,
    ), status


def remove_profile_photo(path):
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.exception('Could not remove temporary profile photo %s', path)


def is_valid_profile_image(filename, content):
    extension = Path(secure_filename(filename)).suffix.lower()
    signatures = {
        '.jpg': content.startswith(b'\xff\xd8\xff') and content.endswith(b'\xff\xd9'),
        '.jpeg': content.startswith(b'\xff\xd8\xff') and content.endswith(b'\xff\xd9'),
        '.png': (
            content.startswith(b'\x89PNG\r\n\x1a\n')
            and content[12:16] == b'IHDR'
            and content.endswith(b'\x00\x00\x00\x00IEND\xaeB`\x82')
        ),
        '.webp': (
            content[:4] == b'RIFF'
            and content[8:12] == b'WEBP'
            and int.from_bytes(content[4:8], 'little') + 8 == len(content)
        ),
    }
    return bool(content) and signatures.get(extension, False), extension


def ensure_honeypot_events_table(connection):
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS honeypot_login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            username TEXT NOT NULL,
            ip TEXT NOT NULL,
            location TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )
    connection.execute(
        'CREATE INDEX IF NOT EXISTS idx_honeypot_login_events_ip '
        'ON honeypot_login_events (ip)'
    )


def record_honeypot_attempt(username, ip, location, created_at):
    database_path = Path(app.config.get('HONEYPOT_EVENTS_DB_PATH', HONEYPOT_EVENTS_DB_PATH))
    connection = sqlite3.connect(database_path)
    try:
        with connection:
            ensure_honeypot_events_table(connection)
            connection.execute(
                """
                INSERT INTO honeypot_login_events (created_at, username, ip, location, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (created_at, username, ip, location, 'Blocked'),
            )
    finally:
        connection.close()


def get_honeypot_activity(limit=25):
    database_path = Path(app.config.get('HONEYPOT_EVENTS_DB_PATH', HONEYPOT_EVENTS_DB_PATH))
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    try:
        ensure_honeypot_events_table(connection)
        connection.commit()
        total_attempts = connection.execute(
            'SELECT COUNT(*) FROM honeypot_login_events'
        ).fetchone()[0]
        attempts_by_ip = {
            row['ip']: row['count']
            for row in connection.execute(
                """
                SELECT ip, COUNT(*) AS count
                FROM honeypot_login_events
                GROUP BY ip
                ORDER BY count DESC
                """
            )
        }
        attempts_by_username = {
            row['username']: row['count']
            for row in connection.execute(
                """
                SELECT username, COUNT(*) AS count
                FROM honeypot_login_events
                GROUP BY username
                ORDER BY count DESC
                """
            )
        }
        if limit is None:
            rows = connection.execute(
                """
                SELECT created_at AS time, username, ip, location, status
                FROM honeypot_login_events
                ORDER BY id DESC
                """
            )
        else:
            rows = connection.execute(
                """
                SELECT created_at AS time, username, ip, location, status
                FROM honeypot_login_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            )
        records = [dict(row) for row in rows]
        return {
            'records': records,
            'stats': {
                'total_attempts': total_attempts,
                'unique_ips': len(attempts_by_ip),
                'unique_usernames': len(attempts_by_username),
                'attempts_by_ip': attempts_by_ip,
                'attempts_by_username': attempts_by_username,
            },
        }
    finally:
        connection.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if (
            not session.get('admin_authenticated')
            or session.get('auth_version') != AUTH_SESSION_VERSION
        ):
            session.clear()
            return redirect(url_for('real_login'))
        return view(*args, **kwargs)

    return wrapped


def get_profile(username):
    profile = auth_manager.get_user_profile(username)
    if profile:
        return profile

    return {
        'fullname': 'Trusted User',
        'student_id': 'TRUST-0001',
        'role': 'Authenticated Device',
        'department': 'Security Operations',
        'access_level': 'Trusted Session',
        'email': 'trusted@example.local',
        'phone': '0000000000',
        'work_phone': '000-000-0000',
        'office': 'Secure Workspace',
        'location': 'Local Machine',
        'last_login': 'Now',
        'image_url': 'https://via.placeholder.com/200?text=Trusted',
    }


# ROOT ROUTE
@app.route('/')
def root():
    return redirect(url_for('real_login'))


# SINGLE LOGIN URL WITH REAL/FAKE BEHAVIOR
@app.route('/login', methods=['GET', 'POST'])
@app.route('/real', methods=['GET', 'POST'])
@app.route('/honeypot', methods=['GET', 'POST'])
def real_login():
    if session.get('admin_authenticated'):
        if session.get('auth_version') == AUTH_SESSION_VERSION:
            return redirect(url_for('dashboard'))
        session.clear()

    username = request.form.get('username', '') if request.method == 'POST' else ''

    if request.method == 'POST':
        password = request.form.get('password', '')

        if auth_manager.authenticate(username, password):
            session.clear()
            session['admin_authenticated'] = True
            session['auth_version'] = AUTH_SESSION_VERSION
            session['username'] = username
            session['erp_username'] = username if username == 'realuser' else 'realuser'
            return redirect(url_for('dashboard'))

        ip = request.remote_addr or 'unknown'
        location = 'Local Network' if ip in ('127.0.0.1', '::1', 'localhost') else 'Remote'
        created_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        attempt_number = session.get('failed_login_attempts', 0) + 1
        try:
            record_honeypot_attempt(username, ip, location, created_at)
        except sqlite3.Error:
            logger.exception('Could not record a failed sign-in attempt from %s', ip)
            return render_template(
                'login.html',
                username=username,
                error='The sign-in attempt could not be recorded. Please try again.',
            ), 500
        session['failed_login_attempts'] = attempt_number

        if attempt_number >= 3:
            message = f'Attempt {attempt_number} recorded. Repeated failed sign-ins are being monitored.'
            show_blocked_modal = True
        else:
            remaining = 3 - attempt_number
            message = (
                f'Invalid credentials. Attempt {attempt_number} of 3; '
                f'{remaining} more failed sign-in{"s" if remaining != 1 else ""} will trigger an alert.'
            )
            show_blocked_modal = False

        return render_template(
            'login.html',
            username=username,
            attempt_number=attempt_number,
            max_attempts=3,
            message=message,
            message_class='warning',
            show_blocked_modal=show_blocked_modal,
        ), 401

    return render_template('login.html', username='')


@app.route('/dashboard')
@login_required
def dashboard():
    activity = get_honeypot_activity()
    records = activity['records']
    stats = activity['stats']
    top_sources = sorted(
        stats['attempts_by_ip'].items(),
        key=lambda item: item[1],
        reverse=True,
    )[:5]
    profile = get_profile(session.get('erp_username', 'realuser'))
    return render_template(
        'real_dashboard.html',
        records=records,
        stats=stats,
        top_sources=top_sources,
        profile=profile,
        alert='Monitoring active. No suspicious activity detected yet.' if not records else None,
    )


@app.route('/profile')
@login_required
def profile():
    return render_student_profile()


@app.route('/profile/edit', methods=['POST'])
@login_required
def edit_profile():
    expected_token = session.get('profile_csrf_token', '')
    supplied_token = request.form.get('csrf_token', '')
    if not expected_token or not secrets.compare_digest(expected_token, supplied_token):
        abort(400)

    username = session.get('erp_username', 'realuser')
    current_profile = get_student_profile(username)
    if current_profile is None:
        abort(404)

    fields = (
        'fullname',
        'email',
        'phone',
        'dob',
        'gender',
        'address',
        'city',
        'state',
        'pincode',
        'father_name',
        'father_phone',
        'emergency_contact',
        'blood_group',
    )
    values = {field: request.form.get(field, '').strip() for field in fields}
    errors = []

    if not values['fullname']:
        errors.append('Full name is required.')
    elif len(values['fullname']) > 120:
        errors.append('Full name must be 120 characters or fewer.')
    max_lengths = {
        'address': 250,
        'city': 100,
        'state': 100,
        'pincode': 20,
        'father_name': 120,
    }
    for field, max_length in max_lengths.items():
        if len(values[field]) > max_length:
            errors.append(f'{field.replace("_", " ").capitalize()} must be {max_length} characters or fewer.')
    if not values['email'] or len(values['email']) > 254 or not re.fullmatch(
        r'[^@\s]+@[^@\s]+\.[^@\s]+', values['email']
    ):
        errors.append('Enter a valid email address.')
    for field in ('phone', 'father_phone', 'emergency_contact'):
        value = values[field]
        if value and not re.fullmatch(r'[0-9+()\-\s]{7,20}', value):
            errors.append(f'{field.replace("_", " ").capitalize()} must be a valid phone number.')
    if values['dob']:
        try:
            birth_date = datetime.strptime(values['dob'], '%Y-%m-%d').date()
            if birth_date > datetime.now(timezone.utc).date():
                errors.append('Date of birth cannot be in the future.')
        except ValueError:
            errors.append('Enter a valid date of birth.')

    allowed_genders = {'', 'Female', 'Male', 'Non-binary', 'Prefer not to say'}
    if current_profile.get('gender'):
        allowed_genders.add(current_profile['gender'])
    if values['gender'] not in allowed_genders:
        errors.append('Select an available gender option.')
    allowed_blood_groups = {'', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'}
    if current_profile.get('blood_group'):
        allowed_blood_groups.add(current_profile['blood_group'])
    if values['blood_group'] not in allowed_blood_groups:
        errors.append('Select an available blood group.')

    photo = request.files.get('profile_photo')
    photo_data = None
    photo_extension = ''
    if photo and photo.filename:
        safe_name = secure_filename(photo.filename)
        photo_data = photo.stream.read(MAX_PROFILE_PHOTO_BYTES + 1)
        if len(photo_data) > MAX_PROFILE_PHOTO_BYTES:
            errors.append('Profile photo must be 5 MB or smaller.')
        else:
            valid_image, photo_extension = is_valid_profile_image(safe_name, photo_data)
            if not valid_image:
                errors.append('Choose a valid JPG, PNG, or WebP image.')

    if errors:
        return render_student_profile(values, errors, show_edit_modal=True, status=400)

    saved_photo = None
    if photo_data is not None:
        upload_folder = Path(app.config.get('PROFILE_PHOTO_FOLDER', PROFILE_PHOTO_FOLDER))
        photo_name = f'{uuid.uuid4().hex}{photo_extension}'
        saved_photo = upload_folder / photo_name
        try:
            upload_folder.mkdir(parents=True, exist_ok=True)
            saved_photo.write_bytes(photo_data)
        except OSError:
            logger.exception('Could not save profile photo for student %s', username)
            remove_profile_photo(saved_photo)
            return render_student_profile(
                values,
                ['The profile photo could not be saved. Please try again.'],
                show_edit_modal=True,
                status=500,
            )

    database_path = Path(app.config.get('STUDENT_DB_PATH', STUDENT_DB_PATH))
    connection = None
    try:
        connection = sqlite3.connect(database_path)
        connection.execute(
            """
            UPDATE students
            SET fullname = ?, email = ?, phone = ?, dob = ?, gender = ?,
                address = ?, city = ?, state = ?, pincode = ?, blood_group = ?,
                emergency_contact = ?, profile_photo = COALESCE(?, profile_photo)
            WHERE id = ?
            """,
            (
                values['fullname'],
                values['email'],
                values['phone'],
                values['dob'],
                values['gender'],
                values['address'],
                values['city'],
                values['state'],
                values['pincode'],
                values['blood_group'],
                values['emergency_contact'],
                f'uploads/profiles/{saved_photo.name}' if saved_photo else None,
                current_profile['id'],
            ),
        )
        connection.execute(
            """
            INSERT INTO parents (student_id, father_name, father_phone)
            VALUES (?, ?, ?)
            ON CONFLICT(student_id) DO UPDATE SET
                father_name = excluded.father_name,
                father_phone = excluded.father_phone
            """,
            (current_profile['id'], values['father_name'], values['father_phone']),
        )
        connection.commit()
    except sqlite3.Error:
        if connection is not None:
            connection.rollback()
        logger.exception('Could not update student profile for %s', username)
        if saved_photo is not None:
            remove_profile_photo(saved_photo)
        return render_student_profile(
            values,
            ['Your profile could not be saved. Please try again.'],
            show_edit_modal=True,
            status=500,
        )
    finally:
        if connection is not None:
            connection.close()

    flash('Profile saved successfully.', 'success')
    return redirect(url_for('profile'))


@app.route('/trust_device', methods=['GET', 'POST'])
@app.route('/trust', methods=['GET', 'POST'])
def trust_device():
    return redirect(url_for('real_login'))


@app.route('/admin/logout')
@app.route('/logout')
def admin_logout():
    session.clear()
    response = make_response(redirect(url_for('real_login')))
    response.set_cookie(TRUST_COOKIE, '', expires=0)
    return response


@app.route('/api/logs')
@login_required
def admin_api():
    activity = get_honeypot_activity(limit=10)
    return jsonify(
        {
            'stats': {
                'total_attacks': activity['stats']['total_attempts'],
                'attack_type_counts': {
                    'failed_login': activity['stats']['total_attempts'],
                },
                'minute_buckets': [],
            },
            'recent_attacks': activity['records'],
            'server_time': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
        }
    )


@app.route('/dashboard/clear', methods=['POST'])
@login_required
def clear_dashboard_logs():
    database_path = Path(app.config.get('HONEYPOT_EVENTS_DB_PATH', HONEYPOT_EVENTS_DB_PATH))
    connection = sqlite3.connect(database_path)
    try:
        with connection:
            ensure_honeypot_events_table(connection)
            connection.execute('DELETE FROM honeypot_login_events')
    except sqlite3.Error:
        logger.exception('Could not clear recorded sign-in attempts')
        abort(500)
    finally:
        connection.close()
    session.pop('failed_login_attempts', None)
    return redirect(url_for('dashboard'))


@app.route('/dashboard/export.csv')
@login_required
def export_dashboard_csv():
    activity = get_honeypot_activity(limit=None)
    lines = ['timestamp,ip,location,status,username']
    for attempt in activity['records']:
        username = str(attempt['username'])
        if username.startswith(('=', '+', '-', '@', '\t', '\r')):
            username = "'" + username
        values = [
            attempt['time'],
            attempt['ip'],
            attempt['location'],
            attempt['status'],
            username,
        ]
        escaped = [f'"{str(value).replace(chr(34), chr(34) * 2)}"' for value in values]
        lines.append(','.join(escaped))
    response = Response('\n'.join(lines), mimetype='text/csv')
    response.headers['Content-Disposition'] = 'attachment; filename=honeypot_attempts.csv'
    return response


@app.errorhandler(404)
def handle_404(e):
    return render_template('404.html'), 404


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)