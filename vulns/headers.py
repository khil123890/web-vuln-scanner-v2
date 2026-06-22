import requests

# Important security headers and their expected values
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "description": "Forces HTTPS connection",
        "expected": "max-age=",
        "severity": "High"
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME type sniffing",
        "expected": "nosniff",
        "severity": "Medium"
    },
    "X-Frame-Options": {
        "description": "Clickjacking protection",
        "expected": ["DENY", "SAMEORIGIN"],
        "severity": "High"
    },
    "Content-Security-Policy": {
        "description": "Prevents XSS and other code injection attacks",
        "expected": "default-src",
        "severity": "High"
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS protection (deprecated but still useful)",
        "expected": "1",
        "severity": "Low"
    },
    "Referrer-Policy": {
        "description": "Controls referrer information leakage",
        "expected": ["no-referrer", "strict-origin-when-cross-origin"],
        "severity": "Medium"
    },
    "Permissions-Policy": {
        "description": "Controls browser features and APIs",
        "expected": "geolocation",
        "severity": "Medium"
    }
}

SECURITY_ISSUES = {
    "Server": {
        "description": "Server header reveals technology stack",
        "severity": "Low"
    },
    "X-Powered-By": {
        "description": "Exposes technology stack information",
        "severity": "Low"
    },
    "X-AspNet-Version": {
        "description": "Reveals ASP.NET version",
        "severity": "Low"
    }
}

def _send_get(url, timeout=10):
    """Send GET request"""
    return requests.head(
        url,
        timeout=timeout,
        verify=False,
        allow_redirects=True
    )

def check_security_headers(url):
    """
    Check for missing or misconfigured security headers
    
    Args:
        url: Target URL to check
    
    Returns:
        List of findings
    """
    findings = []
    
    try:
        resp = _send_get(url)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        
        # Check for missing security headers
        for header_name, header_config in SECURITY_HEADERS.items():
            header_lower = header_name.lower()
            
            if header_lower not in headers:
                findings.append({
                    "type": "Missing Security Header",
                    "header": header_name,
                    "url": url,
                    "description": header_config["description"],
                    "evidence": f"Header '{header_name}' not present in response",
                    "severity": header_config["severity"],
                })
            else:
                # Verify header has proper value
                value = headers[header_lower]
                expected = header_config["expected"]
                
                if isinstance(expected, list):
                    if not any(exp in value for exp in expected):
                        findings.append({
                            "type": "Weak Security Header",
                            "header": header_name,
                            "url": url,
                            "current_value": value,
                            "expected": " or ".join(expected),
                            "description": header_config["description"],
                            "evidence": f"Header '{header_name}' has weak value: {value}",
                            "severity": header_config["severity"],
                        })
                else:
                    if expected not in value:
                        findings.append({
                            "type": "Weak Security Header",
                            "header": header_name,
                            "url": url,
                            "current_value": value,
                            "expected": expected,
                            "description": header_config["description"],
                            "evidence": f"Header '{header_name}' missing expected value: {expected}",
                            "severity": header_config["severity"],
                        })
        
        # Check for headers that reveal server information
        for header_name, issue_config in SECURITY_ISSUES.items():
            header_lower = header_name.lower()
            
            if header_lower in headers:
                findings.append({
                    "type": "Information Disclosure",
                    "header": header_name,
                    "url": url,
                    "value": headers[header_lower],
                    "description": issue_config["description"],
                    "evidence": f"Header '{header_name}' reveals: {headers[header_lower]}",
                    "severity": issue_config["severity"],
                })
        
        # Check for HTTPS issues
        if url.startswith("https"):
            # Check if HSTS is set
            if "strict-transport-security" not in headers:
                findings.append({
                    "type": "Weak SSL/TLS Configuration",
                    "url": url,
                    "description": "HSTS not configured - vulnerable to downgrade attacks",
                    "evidence": "Strict-Transport-Security header missing",
                    "severity": "Medium",
                })
    
    except requests.exceptions.Timeout:
        print(f"[!] Timeout checking headers for {url}")
    except requests.exceptions.RequestException as e:
        print(f"[!] Error checking headers for {url}: {type(e).__name__}")
    except Exception as e:
        print(f"[!] Unexpected error checking headers: {e}")
    
    return findings
