"""
Authentication Module
Handles real user authentication
"""

import os


class AuthManager:
    """Manage real user credentials and authentication"""

    def __init__(self):
        # Demo-only credentials; set environment variables for real deployments.
        self.users = {
            "realuser": "realpass",
            "admin": "admin123",
        }

        # Override with environment variables if set
        for username in self.users:
            env_var = f"USER_{username.upper()}_PASS"
            if os.environ.get(env_var):
                self.users[username] = os.environ[env_var]

    def authenticate(self, username, password):
        """
        Authenticate a user against stored credentials

        Args:
            username: str
            password: str

        Returns: bool, True if valid credentials, False otherwise
        """
        if username not in self.users:
            return False

        return self.users[username] == password

    def get_user_profile(self, username):
        """
        Return a user profile dict for dashboard

        Args:
            username: str

        Returns: dict with user info, or None if not found
        """
        if username not in self.users:
            return None

        profiles = {
            "realuser": {
                "fullname": "Raj Kumar Singh",
                "student_id": "STU-21001",
                "roll_no": "21IT001",
                "university_roll_no": "2021IT045",
                "program": "B.Tech",
                "branch": "Information Technology",
                "specialization": "Artificial Intelligence",
                "semester": 7,
                "current_year": "4th Year",
                "section": "B",
                "batch": "2021-2025",
                "admission_year": 2021,
                "mentor": "Dr. P. Sharma",
                "college_name": "Institute of Technology and Management",
                "college_code": "ITM-IND-014",
                "university": "RGPV",
                "email": "realuser@college.edu",
                "phone": "9876543210",
                "alternate_phone": "9123456780",
                "gender": "Male",
                "dob": "2003-08-19",
                "blood_group": "O+",
                "aadhaar_last4": "4821",
                "guardian_name": "Suresh Singh",
                "guardian_phone": "9988776655",
                "address": "12 Lake View Road",
                "city": "Bhopal",
                "state": "Madhya Pradesh",
                "country": "India",
                "pincode": "462001",
                "hostel": "Raman Hostel",
                "room_no": "B-204",
                "transport": "College Bus",
                "library_id": "LIB-7712",
                "sports_house": "Blue",
                "club": "Coding Club",
                "backlog_count": 0,
                "scholarship": "Merit Scholarship",
                "fee_status": "Paid",
                "internal_marks_previous_year": "78%",
                "external_marks_previous_year": "74%",
                "internal_marks_present_year": "84%",
                "external_marks_present_year": "81%",
                "previous_year_attendance": "89%",
                "present_year_attendance": "94%",
                "previous_sgpa": "8.1",
                "present_sgpa": "8.7",
                "projects": "2 major, 4 mini",
                "internship": "Web Development Intern",
                "placements": "Eligible",
                "semester_subjects": "DBMS, CN, OS, AI, TOC, DAA",
                "cgpa": "8.7",
                "attendance": "92%",
                "last_login": "2026-05-05 07:20 UTC",
                "image_url": "https://via.placeholder.com/200?text=Student",
            },
            "admin": {
                "fullname": "System Administrator",
                "employee_id": "EMP-0001",
                "role": "Admin",
                "department": "Security Operations",
                "access_level": "Level 5",
                "designation": "Lead Security Analyst",
                "team": "Threat Monitoring",
                "shift": "Night",
                "doj": "2022-08-14",
                "permissions": "dashboard, profile, logs, alerts",
                "email": "admin@system.edu",
                "phone": "9999999999",
                "work_phone": "011-555-0199",
                "office": "HQ-12 / SOC",
                "location": "Main Campus Data Center",
                "last_ip": "127.0.0.1",
                "last_login": "2026-05-05 07:18 UTC",
                "image_url": "https://via.placeholder.com/200?text=Admin",
            },
        }

        return profiles.get(username, {})
