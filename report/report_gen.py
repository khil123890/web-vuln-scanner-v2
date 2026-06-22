from datetime import datetime
import html
from cvss_scorer import CVSSScore
from remediation import get_remediation

def generate_report(base_url, findings, filename):
    """
    Generate comprehensive HTML security report with:
    - CVSS scores and severity ratings
    - Detailed vulnerability information
    - Root causes
    - Remediation steps
    - Code examples
    
    Args:
        base_url: Target URL scanned
        findings: List of vulnerability findings
        filename: Output HTML file path
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Categorize findings by type
    findings_by_type = {}
    for finding in findings:
        vuln_type = finding.get("type", "Unknown")
        if vuln_type not in findings_by_type:
            findings_by_type[vuln_type] = []
        findings_by_type[vuln_type].append(finding)
    
    # Calculate statistics
    total_findings = len(findings)
    critical_count = sum(1 for f in findings if CVSSScore.get_by_type(f.get("type", ""))["severity"] == "Critical")
    high_count = sum(1 for f in findings if CVSSScore.get_by_type(f.get("type", ""))["severity"] == "High")
    medium_count = sum(1 for f in findings if CVSSScore.get_by_type(f.get("type", ""))["severity"] == "Medium")
    low_count = sum(1 for f in findings if CVSSScore.get_by_type(f.get("type", ""))["severity"] == "Low")
    
    with open(filename, "w", encoding="utf-8") as f:
        # HTML Header and Styling
        f.write("""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web Security Vulnerability Assessment Report</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 40px;
        }
        
        header {
            border-bottom: 4px solid #dc3545;
            margin-bottom: 40px;
            padding-bottom: 20px;
        }
        
        h1 {
            color: #dc3545;
            margin-bottom: 10px;
            font-size: 28px;
        }
        
        h2 {
            color: #333;
            margin-top: 30px;
            margin-bottom: 15px;
            font-size: 22px;
            border-left: 4px solid #dc3545;
            padding-left: 15px;
        }
        
        h3 {
            color: #555;
            margin-top: 20px;
            margin-bottom: 10px;
            font-size: 18px;
        }
        
        .executive-summary {
            background: #f8f9fa;
            border-left: 4px solid #dc3545;
            padding: 20px;
            margin-bottom: 30px;
        }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }
        
        .summary-card {
            background: white;
            padding: 20px;
            border-radius: 5px;
            border-left: 4px solid #666;
            text-align: center;
        }
        
        .summary-card.critical {
            border-left-color: #dc3545;
        }
        
        .summary-card.high {
            border-left-color: #fd7e14;
        }
        
        .summary-card.medium {
            border-left-color: #ffc107;
        }
        
        .summary-card.low {
            border-left-color: #28a745;
        }
        
        .summary-card h4 {
            color: #666;
            font-size: 14px;
            margin-bottom: 10px;
            text-transform: uppercase;
        }
        
        .summary-card .number {
            font-size: 32px;
            font-weight: bold;
            color: #dc3545;
        }
        
        .summary-card.high .number { color: #fd7e14; }
        .summary-card.medium .number { color: #ffc107; }
        .summary-card.low .number { color: #28a745; }
        
        .metadata {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
            background: #f8f9fa;
            padding: 20px;
            border-radius: 5px;
        }
        
        .metadata-item {
            display: flex;
            justify-content: space-between;
        }
        
        .metadata-item label {
            font-weight: bold;
            color: #555;
        }
        
        .metadata-item value {
            color: #333;
            word-break: break-all;
        }
        
        .vulnerability {
            background: #f8f9fa;
            padding: 25px;
            margin-bottom: 25px;
            border-left: 5px solid #dc3545;
            border-radius: 3px;
        }
        
        .vulnerability.high {
            border-left-color: #fd7e14;
        }
        
        .vulnerability.medium {
            border-left-color: #ffc107;
        }
        
        .vulnerability.low {
            border-left-color: #28a745;
        }
        
        .vuln-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
            flex-wrap: wrap;
        }
        
        .vuln-title {
            font-size: 18px;
            font-weight: bold;
            color: #333;
            margin-bottom: 5px;
        }
        
        .vuln-badge {
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
            color: white;
            text-transform: uppercase;
        }
        
        .badge-critical { background: #dc3545; }
        .badge-high { background: #fd7e14; }
        .badge-medium { background: #ffc107; color: #333; }
        .badge-low { background: #28a745; }
        
        .vuln-details {
            margin-top: 15px;
        }
        
        .detail-row {
            display: grid;
            grid-template-columns: 120px 1fr;
            gap: 20px;
            padding: 10px 0;
            border-bottom: 1px solid #ddd;
        }
        
        .detail-row:last-child {
            border-bottom: none;
        }
        
        .detail-label {
            font-weight: bold;
            color: #555;
        }
        
        .detail-value {
            color: #333;
            word-break: break-all;
            font-family: 'Monaco', 'Courier New', monospace;
            font-size: 13px;
            background: white;
            padding: 8px;
            border-radius: 3px;
        }
        
        .cvss-box {
            background: white;
            padding: 15px;
            border-radius: 5px;
            margin-top: 15px;
            border: 2px solid #dc3545;
        }
        
        .cvss-score {
            font-size: 24px;
            font-weight: bold;
            color: #dc3545;
            margin-bottom: 5px;
        }
        
        .cvss-vector {
            font-family: monospace;
            font-size: 12px;
            color: #666;
            background: #f5f5f5;
            padding: 10px;
            border-radius: 3px;
            margin-top: 10px;
            word-break: break-all;
        }
        
        .section {
            background: white;
            padding: 15px;
            border-radius: 3px;
            margin-bottom: 15px;
        }
        
        .section-title {
            font-weight: bold;
            color: #333;
            margin-bottom: 10px;
            font-size: 14px;
            text-transform: uppercase;
            color: #666;
        }
        
        .causes-list, .steps-list {
            list-style: none;
            padding-left: 0;
        }
        
        .causes-list li, .steps-list li {
            padding: 8px 0 8px 25px;
            position: relative;
            color: #555;
        }
        
        .causes-list li:before {
            content: "→";
            position: absolute;
            left: 0;
            color: #dc3545;
            font-weight: bold;
        }
        
        .steps-list li:before {
            content: attr(data-step);
            position: absolute;
            left: 0;
            color: white;
            background: #dc3545;
            width: 20px;
            height: 20px;
            border-radius: 50%;
            text-align: center;
            line-height: 20px;
            font-size: 12px;
            font-weight: bold;
        }
        
        .code-example {
            background: #2d2d2d;
            color: #f8f8f2;
            padding: 15px;
            border-radius: 3px;
            overflow-x: auto;
            font-family: monospace;
            font-size: 12px;
            margin-top: 10px;
            line-height: 1.4;
        }
        
        .table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 10px;
        }
        
        .table th {
            background: #f0f0f0;
            padding: 12px;
            text-align: left;
            font-weight: bold;
            border-bottom: 2px solid #ddd;
            color: #333;
        }
        
        .table td {
            padding: 10px;
            border-bottom: 1px solid #ddd;
            word-break: break-word;
        }
        
        .table tr:hover {
            background: #f9f9f9;
        }
        
        footer {
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            color: #777;
            font-size: 12px;
        }
        
        .no-findings {
            background: #d4edda;
            border-left: 4px solid #28a745;
            padding: 20px;
            border-radius: 3px;
            color: #155724;
        }
        
        .severity-chart {
            margin-top: 20px;
        }
        
        .chart-bar {
            display: flex;
            align-items: center;
            margin-bottom: 15px;
        }
        
        .chart-label {
            width: 80px;
            font-weight: bold;
        }
        
        .chart-fill {
            height: 30px;
            background: #dc3545;
            border-radius: 3px;
            display: flex;
            align-items: center;
            justify-content: flex-end;
            padding-right: 10px;
            color: white;
            font-weight: bold;
            min-width: 40px;
        }
        
        .chart-fill.high { background: #fd7e14; }
        .chart-fill.medium { background: #ffc107; color: #333; }
        .chart-fill.low { background: #28a745; }
        
        @media print {
            body { background: white; }
            .container { padding: 20px; }
            .vulnerability { page-break-inside: avoid; }
        }
    </style>
</head>
<body>
    <div class="container">
""")
        
        # Header
        f.write(f"""
        <header>
            <h1>🛡️ Web Security Vulnerability Assessment Report</h1>
            <p>Comprehensive Security Analysis and Remediation Guide</p>
        </header>
        
        <div class="executive-summary">
            <h2>Executive Summary</h2>
            <p>This report contains findings from a comprehensive security assessment of your web application.</p>
            
            <div class="summary-grid">
                <div class="summary-card critical">
                    <h4>Critical</h4>
                    <div class="number">{critical_count}</div>
                </div>
                <div class="summary-card high">
                    <h4>High</h4>
                    <div class="number">{high_count}</div>
                </div>
                <div class="summary-card medium">
                    <h4>Medium</h4>
                    <div class="number">{medium_count}</div>
                </div>
                <div class="summary-card low">
                    <h4>Low</h4>
                    <div class="number">{low_count}</div>
                </div>
            </div>
        </div>
        
        <div class="metadata">
            <div class="metadata-item">
                <label>Target URL:</label>
                <value>{html.escape(base_url)}</value>
            </div>
            <div class="metadata-item">
                <label>Scan Date:</label>
                <value>{now}</value>
            </div>
            <div class="metadata-item">
                <label>Total Findings:</label>
                <value>{total_findings}</value>
            </div>
            <div class="metadata-item">
                <label>Report Type:</label>
                <value>Vulnerability Assessment Report</value>
            </div>
        </div>
""")
        
        if not findings:
            f.write("""
            <div class="no-findings">
                <strong>✓ No vulnerabilities detected</strong><br>
                The target URL passed the security assessment with current payload set.
                However, this does not guarantee the absence of vulnerabilities. 
                A comprehensive security assessment should include additional testing methods.
            </div>
""")
        else:
            # Findings organized by type
            for vuln_type, type_findings in findings_by_type.items():
                cvss_info = CVSSScore.get_by_type(vuln_type)
                remediation = get_remediation(vuln_type)
                severity_lower = cvss_info["severity"].lower()
                
                f.write(f"""
        <h2>{html.escape(vuln_type)}</h2>
        
        <div class="vulnerability {severity_lower}">
            <div class="vuln-header">
                <div class="vuln-title">{html.escape(vuln_type)}</div>
                <span class="vuln-badge badge-{severity_lower}">{cvss_info['severity']}</span>
            </div>
            
            <div class="cvss-box">
                <div class="cvss-score">CVSS Base Score: {cvss_info['score']}/10</div>
                <small>{cvss_info['severity']} Severity</small>
                <div class="cvss-vector">{cvss_info['vector']}</div>
            </div>
            
            <div class="section">
                <div class="section-title">Description</div>
                <p>{html.escape(cvss_info['description'])}</p>
            </div>
""")
                
                # Root causes
                if remediation and "causes" in remediation:
                    f.write("""
            <div class="section">
                <div class="section-title">Root Causes</div>
                <ul class="causes-list">
""")
                    for cause in remediation["causes"]:
                        f.write(f"<li>{html.escape(cause)}</li>\n")
                    f.write("</ul></div>\n")
                
                # Remediation steps
                if remediation and "remediation_steps" in remediation:
                    f.write("""
            <div class="section">
                <div class="section-title">Remediation Steps</div>
                <ol class="steps-list">
""")
                    for step_info in remediation["remediation_steps"]:
                        f.write(f"""
                <li data-step="{step_info['step']}">
                    <strong>{html.escape(step_info['title'])}</strong><br>
                    <small>{html.escape(step_info['description'])}</small>
""")
                        # Add code examples if available
                        if "python_example" in step_info:
                            f.write(f"""<div class="code-example" title="Python">
{html.escape(step_info['python_example'].strip())}
</div>""")
                        elif "example" in step_info:
                            f.write(f"""<div class="code-example">
{html.escape(step_info['example'].strip())}
</div>""")
                        f.write("</li>\n")
                    f.write("</ol></div>\n")
                
                # Affected URLs
                f.write("""
            <div class="section">
                <div class="section-title">Affected Endpoints</div>
                <table class="table">
                    <thead>
                        <tr>
                            <th>URL</th>
                            <th>Parameter</th>
                            <th>Payload Used</th>
                            <th>Evidence</th>
                        </tr>
                    </thead>
                    <tbody>
""")
                
                for finding in type_findings:
                    f.write(f"""
                        <tr>
                            <td><code>{html.escape(finding.get('url', '-'))}</code></td>
                            <td><code>{html.escape(finding.get('param', '-'))}</code></td>
                            <td><code>{html.escape(finding.get('payload', '-')[:50])}</code></td>
                            <td>{html.escape(finding.get('evidence', '-'))}</td>
                        </tr>
""")
                
                f.write("""
                    </tbody>
                </table>
            </div>
        </div>
""")
        
        # Footer
        f.write("""
        <footer>
            <hr>
            <p><strong>Disclaimer:</strong> This assessment was performed using automated tools. Results may include false positives or miss complex vulnerabilities. Always validate findings manually and perform comprehensive testing in a controlled environment. Use this tool only on systems where you have explicit authorization.</p>
            <p style="margin-top: 10px;">For more information on CVSS scoring, visit: <a href="https://www.first.org/cvss/v3.1/" target="_blank">https://www.first.org/cvss/v3.1/</a></p>
            <p style="margin-top: 10px;"><em>Report generated: """ + now + """</em></p>
        </footer>
    </div>
</body>
</html>
""")

def generate_summary(findings):
    """Generate a text summary of findings"""
    summary = "="*70 + "\n"
    summary += "WEB VULNERABILITY ASSESSMENT - TEXT SUMMARY\n"
    summary += "="*70 + "\n\n"
    
    # Count by severity
    severities = {}
    for finding in findings:
        vuln_type = finding.get("type", "Unknown")
        cvss_info = CVSSScore.get_by_type(vuln_type)
        severity = cvss_info["severity"]
        
        if severity not in severities:
            severities[severity] = []
        severities[severity].append(finding)
    
    # Print summary
    for severity in ["Critical", "High", "Medium", "Low"]:
        if severity in severities:
            summary += f"\n{severity.upper()} ({len(severities[severity])} findings)\n"
            summary += "-" * 70 + "\n"
            for finding in severities[severity]:
                summary += f"  • {finding.get('type')} on {finding.get('url')}\n"
                summary += f"    Parameter: {finding.get('param')}\n"
    
    return summary
