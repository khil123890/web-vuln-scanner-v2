"""
CVSS v3.1 Scoring System for Web Vulnerabilities
Reference: https://www.first.org/cvss/v3.1/
"""

class CVSSScore:
    """
    Calculate CVSS v3.1 base scores for vulnerabilities
    Returns (score, severity_rating)
    """
    
    # CVSS v3.1 Severity Ratings
    SEVERITY_RATINGS = {
        0.0: "None",
        0.1: "Low",
        3.9: "Low",
        4.0: "Medium",
        6.9: "Medium",
        7.0: "High",
        8.9: "High",
        9.0: "Critical",
        10.0: "Critical",
    }
    
    @staticmethod
    def get_rating(score):
        """Get severity rating from CVSS score"""
        for threshold in sorted(CVSSScore.SEVERITY_RATINGS.keys(), reverse=True):
            if score >= threshold:
                return CVSSScore.SEVERITY_RATINGS[threshold]
        return "None"
    
    @staticmethod
    def score_sql_injection():
        """
        SQL Injection - CVSS Base: 9.8 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        - Network Access (AV:N)
        - Low Complexity (AC:L)
        - No Privileges Required (PR:N)
        - No User Interaction (UI:N)
        - Unchanged Scope (S:U)
        - High impact on Confidentiality, Integrity, Availability
        """
        return {
            "score": 9.8,
            "severity": "Critical",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "description": "SQL Injection vulnerability allows an attacker to interfere with database queries"
        }
    
    @staticmethod
    def score_xss():
        """
        Cross-Site Scripting (Reflected) - CVSS Base: 6.1 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
        - Network Access (AV:N)
        - Low Complexity (AC:L)
        - No Privileges Required (PR:N)
        - Requires User Interaction (UI:R)
        - Changed Scope (S:C)
        - Low impact on Confidentiality, Low on Integrity
        """
        return {
            "score": 6.1,
            "severity": "Medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "description": "Reflected XSS allows injection of malicious scripts that execute in victim's browser"
        }
    
    @staticmethod
    def score_stored_xss():
        """
        Cross-Site Scripting (Stored) - CVSS Base: 7.1 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N
        Higher than reflected due to broader impact
        """
        return {
            "score": 7.1,
            "severity": "High",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "description": "Stored XSS attacks persist and affect all users who view the compromised content"
        }
    
    @staticmethod
    def score_open_redirect():
        """
        Open Redirect - CVSS Base: 6.1 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
        - Network Access (AV:N)
        - Low Complexity (AC:L)
        - No Privileges Required (PR:N)
        - Requires User Interaction (UI:R)
        - Changed Scope (S:C)
        """
        return {
            "score": 6.1,
            "severity": "Medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            "description": "Open Redirect allows attacker to redirect users to malicious websites"
        }
    
    @staticmethod
    def score_csrf():
        """
        Cross-Site Request Forgery - CVSS Base: 5.4 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
        """
        return {
            "score": 5.4,
            "severity": "Medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
            "description": "CSRF allows attacker to perform unwanted actions on behalf of authenticated user"
        }
    
    @staticmethod
    def score_missing_headers():
        """
        Missing Security Headers - CVSS Base: 5.3 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
        """
        return {
            "score": 5.3,
            "severity": "Medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "description": "Missing security headers reduce defense against various attacks"
        }
    
    @staticmethod
    def score_ssl_misconfiguration():
        """
        SSL/TLS Misconfiguration - CVSS Base: 7.5 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
        """
        return {
            "score": 7.5,
            "severity": "High",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "description": "SSL/TLS misconfiguration allows man-in-the-middle attacks"
        }
    
    @staticmethod
    def score_weak_authentication():
        """
        Weak Authentication - CVSS Base: 7.5 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N
        """
        return {
            "score": 7.5,
            "severity": "High",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
            "description": "Weak authentication mechanisms allow unauthorized access"
        }
    
    @staticmethod
    def score_path_traversal():
        """
        Path Traversal / Directory Traversal - CVSS Base: 7.5 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
        """
        return {
            "score": 7.5,
            "severity": "High",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "description": "Path traversal allows access to unauthorized files and directories"
        }
    
    @staticmethod
    def score_command_injection():
        """
        Command Injection - CVSS Base: 9.8 / CVSS Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
        """
        return {
            "score": 9.8,
            "severity": "Critical",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "description": "Command injection allows execution of arbitrary system commands"
        }
    
    @staticmethod
    def get_by_type(vuln_type):
        """Get CVSS score based on vulnerability type"""
        scoring_map = {
            "SQL Injection": CVSSScore.score_sql_injection,
            "Cross-Site Scripting (XSS)": CVSSScore.score_xss,
            "Stored XSS": CVSSScore.score_stored_xss,
            "Open Redirect": CVSSScore.score_open_redirect,
            "Cross-Site Request Forgery": CVSSScore.score_csrf,
            "Missing Security Headers": CVSSScore.score_missing_headers,
            "SSL/TLS Misconfiguration": CVSSScore.score_ssl_misconfiguration,
            "Weak Authentication": CVSSScore.score_weak_authentication,
            "Path Traversal": CVSSScore.score_path_traversal,
            "Command Injection": CVSSScore.score_command_injection,
        }
        
        scorer = scoring_map.get(vuln_type)
        if scorer:
            return scorer()
        
        # Default for unknown types
        return {
            "score": 5.3,
            "severity": "Medium",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "description": "Security vulnerability detected"
        }
