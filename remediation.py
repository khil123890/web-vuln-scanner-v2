"""
Remediation guidance for common web vulnerabilities
Provides step-by-step fix instructions for developers and security teams
"""

REMEDIATION_GUIDE = {
    "SQL Injection": {
        "severity": "Critical",
        "cvss": 9.8,
        "causes": [
            "User input is concatenated directly into SQL queries",
            "No input validation or sanitization performed",
            "No prepared statements or parameterized queries used",
            "Dynamic SQL construction from untrusted sources"
        ],
        "remediation_steps": [
            {
                "step": 1,
                "title": "Use Parameterized Queries / Prepared Statements",
                "description": "Replace all dynamic SQL construction with parameterized queries that separate SQL logic from data.",
                "python_example": """
# VULNERABLE:
query = f"SELECT * FROM users WHERE id = {user_id}"

# FIXED:
query = "SELECT * FROM users WHERE id = %s"
cursor.execute(query, (user_id,))
                """,
                "php_example": """
// VULNERABLE:
$query = "SELECT * FROM users WHERE id = " . $_GET['id'];

// FIXED:
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$stmt->execute([$_GET['id']]);
                """,
                "java_example": """
// VULNERABLE:
String query = "SELECT * FROM users WHERE id = " + userId;

// FIXED:
String query = "SELECT * FROM users WHERE id = ?";
PreparedStatement stmt = conn.prepareStatement(query);
stmt.setInt(1, userId);
                """
            },
            {
                "step": 2,
                "title": "Input Validation and Type Checking",
                "description": "Validate and type-check all user inputs before using them in queries.",
                "example": """
# Validate input type
if not isinstance(user_id, int):
    raise ValueError("user_id must be an integer")

# Validate input range
if user_id < 0 or user_id > 999999:
    raise ValueError("Invalid user_id")
                """
            },
            {
                "step": 3,
                "title": "Use ORM Framework",
                "description": "Use Object-Relational Mapping frameworks that automatically handle parameterization.",
                "example": """
# Using SQLAlchemy ORM (Python)
user = session.query(User).filter(User.id == user_id).first()

# Using Eloquent (Laravel)
$user = User::where('id', $user_id)->first();
                """
            },
            {
                "step": 4,
                "title": "Principle of Least Privilege",
                "description": "Database accounts should have minimum necessary permissions.",
                "example": """
-- Create restricted user for application
CREATE USER 'app'@'localhost' IDENTIFIED BY 'strong_password';
GRANT SELECT, INSERT, UPDATE ON database.* TO 'app'@'localhost';

-- Do NOT grant DROP, CREATE, ALTER permissions to application account
                """
            },
            {
                "step": 5,
                "title": "Error Handling",
                "description": "Do not expose detailed database errors to users.",
                "example": """
try:
    result = cursor.execute(query, params)
except DatabaseError as e:
    logger.error(f"Database error: {e}")  # Log internally
    raise ValueError("Invalid request")   # Generic user message
                """
            },
            {
                "step": 6,
                "title": "Database Activity Monitoring",
                "description": "Enable query logging and monitor for suspicious patterns.",
                "example": """
-- MySQL
SET GLOBAL general_log = 'ON';
SET GLOBAL log_output = 'TABLE';

-- PostgreSQL
log_statement = 'all'
                """
            }
        ],
        "detection_testing": [
            "Use web application firewalls (WAF) like ModSecurity",
            "Implement automated SAST scanning in CI/CD pipeline",
            "Perform regular penetration testing",
            "Use DAST tools to test running applications"
        ]
    },
    
    "Cross-Site Scripting (XSS)": {
        "severity": "High",
        "cvss": 6.1,
        "causes": [
            "User input reflected in HTML response without encoding",
            "Client-side input validation only (can be bypassed)",
            "Unsafe use of innerHTML with user data",
            "No Content Security Policy implemented",
            "Improper output encoding for the context"
        ],
        "remediation_steps": [
            {
                "step": 1,
                "title": "Context-Aware Output Encoding",
                "description": "Encode output based on where it appears (HTML, JavaScript, URL, CSS context).",
                "html_context": """
<!-- Vulnerable: -->
<p>Welcome {user_input}</p>

<!-- Fixed: -->
<p>Welcome {% escape user_input %}</p>
<!-- or in Python/Flask: -->
<p>Welcome {{ user_input|e }}</p>
                """,
                "javascript_context": """
// Vulnerable:
var message = "{user_input}";
element.innerHTML = message;

// Fixed:
var message = document.createTextNode(user_input);
element.appendChild(message);
                """,
                "url_context": """
<!-- Vulnerable: -->
<a href="/redirect?target={user_input}">Click</a>

<!-- Fixed (URL encode): -->
<a href="/redirect?target={% urlencode user_input %}">Click</a>
                """
            },
            {
                "step": 2,
                "title": "Implement Content Security Policy (CSP)",
                "description": "Define CSP header to restrict script execution.",
                "example": """
# In HTTP header:
Content-Security-Policy: default-src 'self'; script-src 'self' https://trusted.com

# In HTML meta tag:
<meta http-equiv="Content-Security-Policy" 
      content="default-src 'self'; script-src 'self'">
                """
            },
            {
                "step": 3,
                "title": "Use HTML Templating Engines with Auto-Escaping",
                "description": "Use templating engines that auto-escape by default.",
                "example": """
# Jinja2 (Python) - auto-escapes by default
{{ user_input }}  # Automatically HTML-encoded

# Twig (PHP) - auto-escapes by default
{{ user_input }}  # Automatically HTML-encoded
                """
            },
            {
                "step": 4,
                "title": "Input Validation (Whitelist Approach)",
                "description": "Validate that input matches expected format.",
                "example": """
import re

def validate_username(username):
    # Only allow alphanumeric and underscore
    if not re.match(r'^[a-zA-Z0-9_]{3,20}$', username):
        raise ValueError("Invalid username format")
    return username
                """
            },
            {
                "step": 5,
                "title": "Avoid Dangerous Functions",
                "description": "Never use eval(), innerHTML with user data, or similar.",
                "dangerous": """
# NEVER DO THIS:
eval(user_input)  # Python
innerHTML = user_input  # JavaScript
$result = preg_replace_callback(..., create_function(...))  # PHP (deprecated)
                """,
                "safe_alternative": """
# Use safer functions:
json.loads(user_input)  # Parse JSON safely
textContent = user_input  # Use textContent, not innerHTML
$result = preg_replace_callback(..., fn() => {...})  # Modern PHP
                """
            },
            {
                "step": 6,
                "title": "HTTPOnly and Secure Cookies",
                "description": "Prevent JavaScript access to sensitive cookies.",
                "example": """
# Python Flask:
response.set_cookie('session', token, httponly=True, secure=True, samesite='Strict')

# PHP:
setcookie('session', $token, [
    'httponly' => true,
    'secure' => true,
    'samesite' => 'Strict'
]);
                """
            }
        ]
    },
    
    "Open Redirect": {
        "severity": "Medium",
        "cvss": 6.1,
        "causes": [
            "Unvalidated redirect parameter accepted from user",
            "No whitelist of allowed redirect targets",
            "Insufficient URL validation (regex bypasses)",
            "Trusting user-controlled URL parameters"
        ],
        "remediation_steps": [
            {
                "step": 1,
                "title": "Whitelist Approach (Recommended)",
                "description": "Only allow redirects to known, safe URLs.",
                "example": """
# Define allowed redirect targets
ALLOWED_REDIRECTS = {
    'home': '/dashboard',
    'profile': '/user/profile',
    'login': '/auth/login'
}

# Validate redirect parameter
redirect_key = request.GET.get('redirect')
if redirect_key in ALLOWED_REDIRECTS:
    redirect_url = ALLOWED_REDIRECTS[redirect_key]
else:
    redirect_url = '/dashboard'  # Default
                """
            },
            {
                "step": 2,
                "title": "URL Validation (If Whitelist Not Possible)",
                "description": "Validate URL structure and ensure it's internal.",
                "example": """
from urllib.parse import urlparse

def is_safe_url(url, allowed_hosts):
    parsed = urlparse(url)
    # Check if URL is relative or has trusted host
    return not parsed.netloc or parsed.netloc in allowed_hosts

# Usage
if is_safe_url(redirect_url, ['example.com', 'www.example.com']):
    return redirect(redirect_url)
else:
    return redirect('/')
                """
            },
            {
                "step": 3,
                "title": "Relative URLs Only",
                "description": "Only accept relative URLs (starting with /).",
                "example": """
redirect_url = request.GET.get('redirect', '/')

# Ensure URL is relative
if not redirect_url.startswith('/') or redirect_url.startswith('//'):
    redirect_url = '/'

return redirect(redirect_url)
                """
            },
            {
                "step": 4,
                "title": "Avoid redirect Parameter if Possible",
                "description": "Re-architect flow to eliminate redirect parameter.",
                "alternative": """
# Instead of: /login?redirect=/admin
# Use referrer header or refer to previous page safely
previous_page = request.referrer
if is_safe_url(previous_page):
    return redirect(previous_page)
                """
            }
        ]
    },
    
    "Missing Security Headers": {
        "severity": "Medium",
        "cvss": 5.3,
        "causes": [
            "Headers not configured in web server",
            "Default server configuration not hardened",
            "Developers unaware of security header importance",
            "Framework not configured to include headers"
        ],
        "remediation_steps": [
            {
                "step": 1,
                "title": "Add HSTS Header (HTTPS only)",
                "description": "Force HTTPS connection and prevent downgrade attacks.",
                "nginx": """
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
                """,
                "apache": """
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
                """,
                "python_flask": """
@app.after_request
def set_security_headers(response):
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    return response
                """
            },
            {
                "step": 2,
                "title": "Add CSP Header",
                "description": "Implement Content Security Policy.",
                "example": """
Content-Security-Policy: default-src 'self'; 
                         script-src 'self' https://cdn.example.com; 
                         style-src 'self' 'unsafe-inline'; 
                         img-src 'self' data: https:; 
                         connect-src 'self' https://api.example.com
                """
            },
            {
                "step": 3,
                "title": "Add X-Content-Type-Options",
                "description": "Prevent MIME type sniffing.",
                "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
                "apache": "Header always set X-Content-Type-Options \"nosniff\"",
                "python": "response.headers['X-Content-Type-Options'] = 'nosniff'"
            },
            {
                "step": 4,
                "title": "Add X-Frame-Options",
                "description": "Clickjacking protection.",
                "nginx": "add_header X-Frame-Options \"SAMEORIGIN\" always;",
                "apache": "Header always set X-Frame-Options \"SAMEORIGIN\"",
                "python": "response.headers['X-Frame-Options'] = 'SAMEORIGIN'"
            },
            {
                "step": 5,
                "title": "Add Referrer-Policy",
                "description": "Control referrer information leakage.",
                "example": """
Referrer-Policy: strict-origin-when-cross-origin
                """
            },
            {
                "step": 6,
                "title": "Add Permissions-Policy",
                "description": "Restrict access to browser features.",
                "example": """
Permissions-Policy: geolocation=(), microphone=(), camera=()
                """
            }
        ]
    }
}

def get_remediation(vulnerability_type):
    """Get remediation guidance for a vulnerability"""
    return REMEDIATION_GUIDE.get(vulnerability_type, {})
