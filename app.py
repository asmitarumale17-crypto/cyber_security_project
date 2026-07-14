from flask import Flask, render_template, request, jsonify
import hashlib
import secrets
import string
import re
from urllib.parse import urlparse

app = Flask(__name__)

# Cybersecurity utility functions
def check_password_strength(password):
    """Check password strength and return score and feedback"""
    score = 0
    feedback = []
    
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Password should be at least 8 characters long")
    
    if len(password) >= 12:
        score += 1
    
    if re.search(r'[a-z]', password):
        score += 1
    else:
        feedback.append("Add lowercase letters")
    
    if re.search(r'[A-Z]', password):
        score += 1
    else:
        feedback.append("Add uppercase letters")
    
    if re.search(r'[0-9]', password):
        score += 1
    else:
        feedback.append("Add numbers")
    
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        score += 1
    else:
        feedback.append("Add special characters")
    
    strength = "Very Weak"
    if score <= 2:
        strength = "Very Weak"
    elif score <= 3:
        strength = "Weak"
    elif score <= 4:
        strength = "Fair"
    elif score <= 5:
        strength = "Good"
    else:
        strength = "Strong"
    
    return {"score": score, "strength": strength, "feedback": feedback, "max_score": 6}

def generate_password(length=16):
    """Generate a strong random password"""
    characters = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(secrets.choice(characters) for _ in range(length))
    return password

def hash_text(text, algorithm='sha256'):
    """Hash text using various algorithms"""
    if algorithm == 'md5':
        return hashlib.md5(text.encode()).hexdigest()
    elif algorithm == 'sha1':
        return hashlib.sha1(text.encode()).hexdigest()
    elif algorithm == 'sha256':
        return hashlib.sha256(text.encode()).hexdigest()
    elif algorithm == 'sha512':
        return hashlib.sha512(text.encode()).hexdigest()
    return None

def check_url_safety(url):
    """Check if URL is safe (basic validation)"""
    issues = []
    
    if not url.startswith(('http://', 'https://')):
        issues.append("URL should start with http:// or https://")
    
    try:
        parsed = urlparse(url)
        if not parsed.netloc:
            issues.append("Invalid URL format")
    except:
        issues.append("Invalid URL format")
    
    if 'http://' in url and 'localhost' not in url and '127.0.0.1' not in url:
        issues.append("Using HTTP (not HTTPS) - not secure for public URLs")
    
    return {"safe": len(issues) == 0, "issues": issues}

def check_sql_injection(query):
    """Check for potential SQL injection patterns"""
    dangerous_patterns = [
        r"('\s+OR\s+')", 
        r'("\s+OR\s+")',
        r"DROP\s+TABLE",
        r"DELETE\s+FROM",
        r"INSERT\s+INTO",
        r"UPDATE\s+",
        r";\s*DROP",
        r"UNION\s+SELECT",
    ]
    
    vulnerabilities = []
    for pattern in dangerous_patterns:
        if re.search(pattern, query, re.IGNORECASE):
            vulnerabilities.append(f"Potential SQL injection pattern found: {pattern}")
    
    return {"vulnerable": len(vulnerabilities) > 0, "vulnerabilities": vulnerabilities}

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/password-strength', methods=['POST'])
def api_password_strength():
    data = request.json
    password = data.get('password', '')
    result = check_password_strength(password)
    return jsonify(result)

@app.route('/api/generate-password', methods=['POST'])
def api_generate_password():
    data = request.json
    length = data.get('length', 16)
    try:
        length = int(length)
        if length < 8 or length > 64:
            length = 16
    except:
        length = 16
    
    password = generate_password(length)
    return jsonify({"password": password, "strength": check_password_strength(password)})

@app.route('/api/hash-text', methods=['POST'])
def api_hash_text():
    data = request.json
    text = data.get('text', '')
    algorithm = data.get('algorithm', 'sha256')
    hash_value = hash_text(text, algorithm)
    return jsonify({"hash": hash_value, "algorithm": algorithm})

@app.route('/api/check-url', methods=['POST'])
def api_check_url():
    data = request.json
    url = data.get('url', '')
    result = check_url_safety(url)
    return jsonify(result)

@app.route('/api/check-sql-injection', methods=['POST'])
def api_check_sql_injection():
    data = request.json
    query = data.get('query', '')
    result = check_sql_injection(query)
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True, host='localhost', port=5000)