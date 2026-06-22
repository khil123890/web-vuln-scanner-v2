#!/usr/bin/env python3
"""
Enhanced Web Application Vulnerability Scanner
Detects: SQL Injection, XSS, Open Redirect, Missing Security Headers
With CVSS scoring, detailed remediation, and professional reporting
"""

import argparse
import sys
from datetime import datetime
from crawler import crawl
from vulns.sqli import check_sqli
from vulns.xss import check_xss
from vulns.redirect import check_open_redirect
from vulns.headers import check_security_headers
from report.report_gen import generate_report, generate_summary
from cvss_scorer import CVSSScore


def print_banner():
    """Print tool banner"""
    print("""
    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                                   ║
    ║      Web Application Vulnerability Scanner (Enhanced)            ║
    ║                    v2.0 - Professional Edition                   ║
    ║                                                                   ║
    ║   Automated detection of SQL Injection, XSS, Open Redirect,      ║
    ║         Missing Security Headers with CVSS Scoring              ║
    ║                                                                   ║
    ║  [!] For authorized testing only. Unauthorized access is        ║
    ║      illegal and unethical.                                     ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝
    """)


def main():
    parser = argparse.ArgumentParser(
        description="Enhanced Web Application Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py --url https://vulnerable-app.com --depth 1 --report report.html
  python scanner.py --url http://localhost:8080 --depth 2 --verify-ssl
  python scanner.py --url https://example.com --timeout 15
        """
    )
    
    parser.add_argument(
        "--url", 
        required=True, 
        help="Target URL to scan (e.g., https://example.com)"
    )
    parser.add_argument(
        "--depth", 
        type=int, 
        default=1, 
        help="Crawl depth (default: 1, higher = more URLs tested)"
    )
    parser.add_argument(
        "--report", 
        default="vulnerability_report.html", 
        help="Output report file name (default: vulnerability_report.html)"
    )
    parser.add_argument(
        "--timeout", 
        type=int, 
        default=10, 
        help="Request timeout in seconds (default: 10)"
    )
    parser.add_argument(
        "--verify-ssl", 
        action="store_true", 
        help="Verify SSL certificates (default: disabled for testing)"
    )
    parser.add_argument(
        "--verbose", 
        action="store_true", 
        help="Verbose output with detailed information"
    )
    parser.add_argument(
        "--headers-only", 
        action="store_true", 
        help="Only check for missing security headers"
    )
    
    args = parser.parse_args()
    
    # Print banner
    print_banner()
    
    # Validate URL
    if not args.url.startswith(('http://', 'https://')):
        print("[!] Error: URL must start with http:// or https://")
        sys.exit(1)
    
    print(f"[*] Starting vulnerability assessment...")
    print(f"[*] Target: {args.url}")
    print(f"[*] Crawl depth: {args.depth}")
    print(f"[*] Request timeout: {args.timeout}s")
    print(f"[*] SSL verification: {'Enabled' if args.verify_ssl else 'Disabled'}")
    print(f"[*] Report output: {args.report}")
    print()
    
    findings = []
    
    # Phase 1: Crawl the application
    print("[Phase 1] Web Crawling")
    print("-" * 70)
    try:
        targets = crawl(
            args.url, 
            max_depth=args.depth, 
            timeout=args.timeout,
            verify_ssl=args.verify_ssl
        )
        print(f"[+] Discovered {len(targets)} potential targets")
        
        if args.verbose:
            for i, target in enumerate(targets[:10], 1):
                print(f"    {i}. {target['url']}")
                print(f"       Parameters: {', '.join(target['params'])}")
            if len(targets) > 10:
                print(f"    ... and {len(targets) - 10} more")
    except Exception as e:
        print(f"[!] Crawling error: {e}")
        sys.exit(1)
    
    if not targets:
        print("[!] No targets discovered. Application may be empty or inaccessible.")
    
    # Phase 2: Security Headers Check
    print("\n[Phase 2] Security Headers Analysis")
    print("-" * 70)
    try:
        header_findings = check_security_headers(args.url)
        findings.extend(header_findings)
        print(f"[+] Checked security headers")
        print(f"[+] Found {len(header_findings)} header issues")
        
        if args.verbose and header_findings:
            for finding in header_findings:
                print(f"    • {finding.get('type')}: {finding.get('header', 'N/A')}")
    except Exception as e:
        print(f"[!] Header check error: {e}")
    
    # Phase 3: Vulnerability Testing (skip if headers-only)
    if not args.headers_only and targets:
        print("\n[Phase 3] Payload Injection Testing")
        print("-" * 70)
        
        tested_count = 0
        sql_findings = 0
        xss_findings = 0
        redirect_findings = 0
        
        for i, target in enumerate(targets, 1):
            url, params, method = target["url"], target["params"], target["method"]
            
            if args.verbose:
                print(f"[{i}/{len(targets)}] Testing: {url} ({method})")
            else:
                if i % max(1, len(targets) // 10) == 0:
                    print(f"[+] Progress: {i}/{len(targets)} targets tested ({int(i/len(targets)*100)}%)")
            
            # SQL Injection
            try:
                sqli_results = check_sqli(url, params, method)
                findings.extend(sqli_results)
                sql_findings += len(sqli_results)
            except Exception as e:
                if args.verbose:
                    print(f"    [!] SQL Injection check error: {type(e).__name__}")
            
            # Cross-Site Scripting
            try:
                xss_results = check_xss(url, params, method)
                findings.extend(xss_results)
                xss_findings += len(xss_results)
            except Exception as e:
                if args.verbose:
                    print(f"    [!] XSS check error: {type(e).__name__}")
            
            # Open Redirect
            try:
                redirect_results = check_open_redirect(url, params, method)
                findings.extend(redirect_results)
                redirect_findings += len(redirect_results)
            except Exception as e:
                if args.verbose:
                    print(f"    [!] Open Redirect check error: {type(e).__name__}")
            
            tested_count += 1
        
        print(f"[+] Vulnerability testing completed")
        print(f"    • SQL Injection: {sql_findings} issues")
        print(f"    • Cross-Site Scripting: {xss_findings} issues")
        print(f"    • Open Redirect: {redirect_findings} issues")
    
    # Phase 4: Report Generation
    print("\n[Phase 4] Report Generation")
    print("-" * 70)
    
    # Categorize findings by severity
    severities = {}
    for finding in findings:
        vuln_type = finding.get("type", "Unknown")
        cvss_info = CVSSScore.get_by_type(vuln_type)
        severity = cvss_info["severity"]
        
        if severity not in severities:
            severities[severity] = []
        severities[severity].append(finding)
    
    print(f"[+] Total findings: {len(findings)}")
    if "Critical" in severities:
        print(f"    • Critical: {len(severities['Critical'])}")
    if "High" in severities:
        print(f"    • High: {len(severities['High'])}")
    if "Medium" in severities:
        print(f"    • Medium: {len(severities['Medium'])}")
    if "Low" in severities:
        print(f"    • Low: {len(severities['Low'])}")
    
    # Generate HTML report
    try:
        generate_report(args.url, findings, args.report)
        print(f"\n[+] HTML report generated: {args.report}")
    except Exception as e:
        print(f"[!] Error generating HTML report: {e}")
        sys.exit(1)
    
    # Generate text summary
    summary_file = args.report.replace('.html', '_summary.txt')
    try:
        summary_text = generate_summary(findings)
        with open(summary_file, 'w') as f:
            f.write(summary_text)
        print(f"[+] Text summary generated: {summary_file}")
    except Exception as e:
        print(f"[!] Error generating summary: {e}")
    
    print("\n" + "=" * 70)
    print("SCAN COMPLETED")
    print("=" * 70)
    
    # Final recommendations
    if findings:
        print("\n[!] RECOMMENDATIONS:")
        print("    1. Review the generated HTML report for detailed information")
        print("    2. Prioritize fixing Critical and High severity issues")
        print("    3. Follow the remediation steps provided in each section")
        print("    4. Perform additional manual testing to find complex vulnerabilities")
        print("    5. Implement security scanning in your CI/CD pipeline")
        print("    6. Regular penetration testing and security audits recommended")
    else:
        print("\n[+] No vulnerabilities detected in this assessment")
        print("    Note: This does not guarantee the absence of vulnerabilities.")
        print("    Comprehensive security testing requires multiple approaches.")
    
    print("\n[*] For more information visit: https://www.first.org/cvss/v3.1/")
    print("[*] Report saved:", args.report)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        if "--verbose" in sys.argv:
            import traceback
            traceback.print_exc()
        sys.exit(1)
