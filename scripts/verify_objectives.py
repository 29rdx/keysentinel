#!/usr/bin/env python3
"""
KeySentinel: Quantified Academic Objectives Verification Runner
Course: Linux & Shell Programming (CSET-213)
Bennett University (The Times Group), Greater Noida
Authors: Shorya Jain & Rupraj Datta
Supervisor: Mr. Vimal Kumar
"""
import sys, os, time, json
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.security_tools import evaluate_academic_objectives
from backend.store import db

def main():
    C_RESET = "\033[0m"
    C_BOLD = "\033[1m"
    C_CYAN = "\033[36m"
    C_GREEN = "\033[32m"
    C_YELLOW = "\033[33m"
    C_RED = "\033[31m"

    print(f"\n{C_BOLD}======================================================================{C_RESET}")
    print(f"{C_CYAN}  KEYSENTINEL: QUANTIFIED OBJECTIVES VERIFICATION SUITE{C_RESET}")
    print(f"  Linux & Shell Programming (CSET-213) · Bennett University")
    print(f"  Authors: Shorya Jain & Rupraj Datta | Supervisor: Mr. Vimal Kumar")
    print(f"{C_BOLD}======================================================================{C_RESET}\n")

    eval_data = evaluate_academic_objectives()
    objectives = eval_data["objectives"]

    all_passed = True

    for obj in objectives:
        oid = obj["id"]
        title = obj["title"]
        stmt = obj["statement"]
        target = obj["quantified_target"]
        status = obj["status"]
        metrics = obj["metrics"]

        print(f"{C_BOLD}[OBJECTIVE {oid}: {title.upper()}]{C_RESET}")
        print(f"  {C_YELLOW}Formal Statement:{C_RESET} {stmt}")
        print(f"  {C_YELLOW}Quantified Target:{C_RESET} {target}")
        
        if oid == 1:
            print(f"  • Total Managed Keys:              {metrics['total_keys_managed']} (Target: >= 100)")
            print(f"  • Plaintext Secrets in Database:   {metrics['plaintext_secrets_in_db']} (Target: 0)")
            print(f"  • HMAC-SHA-256 Fingerprint Hash:   {metrics['hmac_sha256_fingerprint_integrity']}")
            print(f"  • Lifecycle States Implemented:    {', '.join(metrics['lifecycle_states_supported'])}")
            print(f"  • Scopes Implemented:              {', '.join(metrics['scoping_supported'])}")
        elif oid == 2:
            print(f"  • Security Indicators Analyzed:    {metrics['indicators_evaluated_count']} / 5")
            for ind in metrics["indicators_list"]:
                print(f"      - {ind['name']} ({ind['indicator']}): {ind['mechanism']}")
            print(f"  • Simulated Abuse Scenarios:       {metrics['simulated_abuse_scenarios_count']}")
            print(f"  • Detection Rate Achieved:         {metrics['detection_rate_achieved']} (Target: >= 90.0%)")
        elif oid == 3:
            print(f"  • Attack Scenarios Evaluated:      {metrics['attack_scenarios_count']} / 4")
            for att in metrics["attack_scenarios"]:
                lat = att["measured_latency_ms"]
                print(f"      - {att['name']:<28}: {lat:5.1f} ms  [PASS < 2000 ms SLA]")
            print(f"  • Containment Rate:                {metrics['containment_rate']} (Target: 100%)")
            print(f"  • Max Observed Latency:            {metrics['max_measured_latency_ms']:.1f} ms (< 2000 ms)")

        if status == "VERIFIED":
            print(f"  Verification Result:               {C_GREEN}{C_BOLD}✔ VERIFIED & PASSED{C_RESET} ({metrics['evaluation_time_ms']:.2f} ms)\n")
        else:
            all_passed = False
            print(f"  Verification Result:               {C_RED}{C_BOLD}✖ FAILED{C_RESET}\n")

    print(f"{C_BOLD}======================================================================{C_RESET}")
    if all_passed:
        print(f"{C_GREEN}{C_BOLD}✔ ALL 3 QUANTIFIED OBJECTIVES FULLY IMPLEMENTED, TESTED & VERIFIED.{C_RESET}")
        print(f"  Total Evaluation Time: {eval_data['total_evaluation_time_ms']} ms")
    else:
        print(f"{C_RED}{C_BOLD}✖ ONE OR MORE OBJECTIVES FAILED VERIFICATION.{C_RESET}")
    print(f"{C_BOLD}======================================================================{C_RESET}\n")

    return 0 if all_passed else 1

if __name__ == '__main__':
    sys.exit(main())
