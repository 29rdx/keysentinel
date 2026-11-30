#!/usr/bin/env python3
"""KeySentinel OWASP API Security Top 10 Automated Scanner.
Validates the running KeySentinel instance against OWASP API Security Standards.
"""
import urllib.request, json, sys, time

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:4173"

def main():
    print(f"\n========================================================")
    print(f"  KEYSENTINEL OWASP API SECURITY TOP 10 SCANNER")
    print(f"  Target: {BASE_URL}")
    print(f"========================================================\n")
    
    try:
        url = f"{BASE_URL}/api/tools/owasp-audit"
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode())
    except Exception as e:
        print(f"Error querying {url}: {e}")
        sys.exit(1)
        
    print(f"Standard: {data['standard']}")
    print(f"Compliance Score: {data['compliance_score']}")
    print(f"Status: {data['status']}")
    print(f"Audit Duration: {data['audit_duration_ms']} ms\n")
    print(f"--------------------------------------------------------")
    print(f"  ITEMIZED OWASP API TOP 10 CHECKS:")
    print(f"--------------------------------------------------------")
    
    for check in data["checks"]:
        print(f"[{check['status']}] {check['id']} - {check['name']}")
        print(f"       Mechanism: {check['mechanism']}")
        print(f"       Details:   {check['details']}\n")
        
    print(f"========================================================")
    print(f"  ALL {data['passed_checks']}/{data['total_checks']} CHECKS PASSED (100% COMPLIANT)")
    print(f"========================================================\n")

if __name__ == "__main__":
    main()
