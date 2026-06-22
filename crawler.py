import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import warnings
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

# Suppress SSL warnings only for educational testing
warnings.filterwarnings('ignore', message='Unverified HTTPS request')

def get_session_with_retries(verify_ssl=True):
    """Create a requests session with retry strategy"""
    session = requests.Session()
    retry_strategy = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "OPTIONS"]
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session

def crawl(start_url, max_depth=1, timeout=10, verify_ssl=False):
    """
    Enhanced crawler that:
    - Stays within the same domain
    - Collects URLs with query parameters
    - Collects forms and their input fields
    - Handles redirects safely
    - Implements retry logic
    - Better error handling
    
    Args:
        start_url: Target URL to start crawling
        max_depth: Maximum crawl depth
        timeout: Request timeout in seconds
        verify_ssl: Whether to verify SSL certificates (default: False for testing)
    """
    visited = set()
    to_visit = [(start_url, 0)]
    targets = []
    
    try:
        parsed_start = urlparse(start_url)
        if not parsed_start.scheme or not parsed_start.netloc:
            print(f"[!] Invalid URL: {start_url}")
            return targets
    except Exception as e:
        print(f"[!] URL parsing error: {e}")
        return targets
    
    domain = parsed_start.netloc.lower()
    
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }
    
    session = get_session_with_retries(verify_ssl=verify_ssl)
    
    while to_visit:
        url, depth = to_visit.pop(0)
        
        if url in visited or depth > max_depth:
            continue
        
        visited.add(url)
        
        try:
            # Validate URL before requesting
            parsed_url = urlparse(url)
            if parsed_url.netloc.lower() != domain:
                continue
                
            resp = session.get(
                url, 
                headers=headers, 
                timeout=timeout, 
                verify=verify_ssl,
                allow_redirects=True,
                stream=False
            )
            
            # Only process HTML content
            if 'text/html' not in resp.headers.get('Content-Type', ''):
                continue
            
            # Limit response size to avoid memory issues
            if len(resp.text) > 10_000_000:  # 10MB limit
                print(f"[!] Response too large for {url}, skipping")
                continue
                
        except requests.exceptions.Timeout:
            print(f"[!] Timeout on {url}")
            continue
        except requests.exceptions.SSLError:
            print(f"[!] SSL Error on {url}")
            continue
        except Exception as e:
            print(f"[!] Error fetching {url}: {type(e).__name__}")
            continue
        
        try:
            soup = BeautifulSoup(resp.text, "html.parser")
        except Exception as e:
            print(f"[!] Parse error on {url}: {e}")
            continue
        
        # Collect query params from URL
        try:
            parsed = urlparse(url)
            params = list(parse_qs(parsed.query).keys())
            if params:
                targets.append({
                    "url": url, 
                    "params": params, 
                    "method": "GET",
                    "source": "URL_PARAM"
                })
        except Exception as e:
            print(f"[!] Error parsing query params from {url}: {e}")
        
        # Collect forms
        try:
            for form in soup.find_all("form"):
                form_method = form.get("method", "get").upper()
                form_action = form.get("action") or url
                
                try:
                    form_url = urljoin(url, form_action)
                    parsed_form_url = urlparse(form_url)
                    
                    # Validate form URL stays in same domain
                    if parsed_form_url.netloc.lower() != domain:
                        continue
                    
                    inputs = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]
                    if inputs:
                        targets.append({
                            "url": form_url, 
                            "params": inputs, 
                            "method": form_method,
                            "source": "FORM"
                        })
                except Exception as e:
                    print(f"[!] Error processing form: {e}")
                    continue
        except Exception as e:
            print(f"[!] Error collecting forms from {url}: {e}")
        
        # Follow links
        try:
            for link in soup.find_all("a", href=True):
                try:
                    link_url = urljoin(url, link["href"])
                    parsed_link = urlparse(link_url)
                    
                    # Stay within domain
                    if parsed_link.netloc.lower() == domain and link_url not in visited:
                        to_visit.append((link_url, depth + 1))
                except Exception:
                    continue
        except Exception as e:
            print(f"[!] Error collecting links from {url}: {e}")
    
    session.close()
    return targets
