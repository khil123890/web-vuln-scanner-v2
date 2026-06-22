import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Common parameter names for redirects
REDIRECT_PARAMS = [
    "url", "redirect", "next", "dest", "destination", "return", "returnto", 
    "return_to", "back", "callback", "redirect_uri", "redirect_url", 
    "target", "go", "goto", "link", "continue", "redir", "page",
    "exit_to", "forward_to", "refer", "referrer"
]

# Test various malicious domains
MALICIOUS_TARGETS = [
    "https://attacker.example.com/",
    "https://evil.com/",
    "https://malicious.org/phishing",
    "//attacker.example.com",  # Protocol-relative
    "//evil.com",
]

def _send_get(url, allow_redirects=False, timeout=10):
    """Send GET request without following redirects"""
    return requests.get(
        url, 
        timeout=timeout, 
        verify=False, 
        allow_redirects=allow_redirects
    )

def _send_post(url, data, allow_redirects=False, timeout=10):
    """Send POST request without following redirects"""
    return requests.post(
        url, 
        data=data, 
        timeout=timeout, 
        verify=False, 
        allow_redirects=allow_redirects
    )

def check_open_redirect(url, params, method="GET"):
    """
    Check for Open Redirect vulnerabilities
    
    Args:
        url: Target URL
        params: List of parameter names to test
        method: HTTP method (GET or POST)
    
    Returns:
        List of findings (each finding is a dict with vulnerability details)
    """
    findings = []
    tested_params = set()
    
    for param in params:
        if param in tested_params:
            continue
        
        # Only test if parameter name suggests it's a redirect parameter
        if param.lower() not in REDIRECT_PARAMS:
            continue
        
        tested_params.add(param)
        found_vuln = False
        
        for malicious_target in MALICIOUS_TARGETS:
            if found_vuln:
                break
            
            try:
                if method.upper() == "GET":
                    parsed = urlparse(url)
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    
                    # Only test params that are already in the query string
                    if param not in qs:
                        continue
                    
                    # Inject malicious URL
                    qs[param] = [malicious_target]
                    new_query = urlencode(qs, doseq=True)
                    new_url = urlunparse(parsed._replace(query=new_query))
                    
                    # First request without following redirects
                    resp = _send_get(new_url, allow_redirects=False)
                    attack_url = new_url
                    
                else:  # POST
                    data = {p: "test" for p in params}
                    data[param] = malicious_target
                    resp = _send_post(url, data, allow_redirects=False)
                    attack_url = url
                
                # Check for redirect (3xx status code)
                if 300 <= resp.status_code < 400:
                    location = resp.headers.get("Location", "")
                    
                    # Check if redirect target is the malicious URL
                    if location:
                        # Normalize URLs for comparison
                        location_normalized = location.strip("/").lower()
                        target_normalized = malicious_target.strip("/").lower()
                        
                        if target_normalized in location_normalized or \
                           location_normalized in target_normalized or \
                           location_normalized.startswith(target_normalized.rstrip("/")):
                            
                            findings.append({
                                "type": "Open Redirect",
                                "url": url,
                                "attack_url": attack_url,
                                "param": param,
                                "payload": malicious_target,
                                "evidence": f"Redirects to attacker-controlled URL: {location}",
                                "redirect_location": location,
                                "http_code": resp.status_code,
                            })
                            found_vuln = True
                            break
                
                # Also check for meta refresh or JavaScript redirects
                body = resp.text.lower()
                
                if f"content=\\\"0;url={malicious_target.lower()}" in body or \
                   f"location.href='{malicious_target.lower()}'" in body or \
                   f'location.href="{malicious_target.lower()}"' in body:
                    
                    findings.append({
                        "type": "Open Redirect",
                        "url": url,
                        "attack_url": attack_url,
                        "param": param,
                        "payload": malicious_target,
                        "evidence": "Redirect via meta refresh or JavaScript",
                        "redirect_type": "JavaScript/Meta",
                        "http_code": resp.status_code,
                    })
                    found_vuln = True
                    break
                    
            except requests.exceptions.Timeout:
                continue
            except requests.exceptions.RequestException:
                continue
            except Exception as e:
                print(f"[!] Error testing {param}: {type(e).__name__}")
                continue
    
    return findings
