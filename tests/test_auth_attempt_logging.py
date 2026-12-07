import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app


class AuthAttemptLoggingTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_config = {
            'TESTING': app.config.get('TESTING'),
            'SECRET_KEY': app.config.get('SECRET_KEY'),
            'HONEYPOT_EVENTS_DB_PATH': app.config.get('HONEYPOT_EVENTS_DB_PATH'),
        }
        app.config.update(
            TESTING=True,
            SECRET_KEY='isolated-test-key',
            HONEYPOT_EVENTS_DB_PATH=Path(self.temp_dir.name) / 'events.db',
        )
        self.client = app.test_client()

    def tearDown(self):
        app.config.update(self.original_config)
        self.temp_dir.cleanup()

    def test_protected_pages_require_an_authenticated_session(self):
        self.client.set_cookie('trusted', 'yes')
        self.assertEqual(self.client.get('/profile').status_code, 302)

        with self.client.session_transaction() as state:
            state['admin_authenticated'] = True
        self.assertEqual(self.client.get('/dashboard').status_code, 302)

        login_page = self.client.get('/login')
        self.assertIn(b'name="username"', login_page.data)
        self.assertIn(b'name="password"', login_page.data)

    def test_profile_logout_button_clears_the_authenticated_session(self):
        response = self.client.post(
            '/login',
            data={'username': 'realuser', 'password': 'realpass'},
        )
        self.assertEqual(response.status_code, 302)

        profile_data = {
            'photo_path': 'profile.svg',
            'fullname': 'Test Student',
            'college_name': 'Test College',
            'roll_no': 'TEST-001',
            'branch': 'IT',
            'semester': 1,
            'division': 'A',
            'batch': '2025',
            'dob': '',
            'gender': '',
            'email': 'test@example.edu',
            'phone': '',
            'address': '',
            'city': '',
            'state': '',
            'pincode': '',
            'father_name': '',
            'father_phone': '',
            'emergency_contact': '',
            'blood_group': '',
            'university_name': '',
            'program': '',
            'academic_year': '',
            'admission_year': '',
            'mentor': '',
            'cgpa': '',
            'attendance_percent': None,
            'backlogs': None,
            'attendance_records': [],
            'courses': [],
            'marks_records': [],
        }
        with patch('app.get_student_profile', return_value=profile_data):
            profile = self.client.get('/profile')
        self.assertEqual(profile.status_code, 200)
        self.assertIn(b'class="profile-logout-button"', profile.data)
        self.assertIn(b'Log out', profile.data)

        self.assertEqual(self.client.get('/logout').status_code, 302)
        self.assertEqual(self.client.get('/profile').status_code, 302)

    def test_failed_attempts_persist_without_passwords(self):
        submitted_password = 'do-not-store-this-secret'
        for attempt_number in range(1, 4):
            response = self.client.post(
                '/login',
                data={'username': 'intruder', 'password': submitted_password},
            )
            self.assertEqual(response.status_code, 401)
            self.assertIn(f'Attempt {attempt_number}'.encode(), response.data)

        database_path = app.config['HONEYPOT_EVENTS_DB_PATH']
        connection = sqlite3.connect(database_path)
        try:
            columns = {
                row[1]
                for row in connection.execute('PRAGMA table_info(honeypot_login_events)')
            }
            rows = connection.execute(
                'SELECT * FROM honeypot_login_events'
            ).fetchall()
        finally:
            connection.close()
        self.assertNotIn('password', columns)
        self.assertEqual(len(rows), 3)
        self.assertNotIn(submitted_password, repr(rows))

        login_response = self.client.post(
            '/login',
            data={'username': 'realuser', 'password': 'realpass'},
        )
        self.assertEqual(login_response.status_code, 302)
        dashboard = self.client.get('/dashboard')
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b'Failed sign-in attempts', dashboard.data)
        self.assertIn(b'<strong>3</strong>', dashboard.data)

        api_response = self.client.get('/api/logs').get_json()
        self.assertEqual(api_response['stats']['total_attacks'], 3)
        self.assertTrue(
            all('password' not in record for record in api_response['recent_attacks'])
        )
        export = self.client.get('/dashboard/export.csv').get_data(as_text=True)
        self.assertEqual(
            export.splitlines()[0],
            'timestamp,ip,location,status,username',
        )
        self.assertNotIn(submitted_password, export)

        self.assertEqual(self.client.post('/dashboard/clear').status_code, 302)
        self.assertIn(b'<strong>0</strong>', self.client.get('/dashboard').data)


if __name__ == '__main__':
    unittest.main()
