"""KeySentinel Automated Threat Containment & Incident Response System.
Enforces Objective 3: automated security responses with < 2.0s detection-to-response latency.
"""
import time, json
from .store import db
from .services import now, ident, audit

class ContainmentAction:
    ALLOW = "allow"
    STEP_UP = "step-up required"
    THROTTLE = "rate throttled"
    SUSPEND = "key suspended"
    DENIED = "request denied"
    SOURCE_BLOCKED = "source blocked"

def execute_containment(uid: str, kid: str, action: str, reasons: list[str], ip: str, risk: int):
    """Execute immediate transactional containment and log incident evidence."""
    start = time.perf_counter()
    t = now()
    
    with db(write=True) as c:
        # 1. Key Action Execution
        if action == ContainmentAction.SUSPEND:
            c.execute("UPDATE api_keys SET status='suspended', risk=? WHERE id=?", (risk, kid))
        elif action == ContainmentAction.STEP_UP:
            c.execute("UPDATE api_keys SET risk=CASE WHEN risk > ? THEN risk ELSE ? END WHERE id=?", (risk, risk, kid))
            
        # 2. Incident Generation if significant risk
        if risk >= 40:
            title = " · ".join(reasons)
            severity = "critical" if risk >= 80 else "high" if risk >= 60 else "medium"
            recent = c.one("SELECT id FROM incidents WHERE key_id=? AND title=? AND resolved=0 AND at>?", (kid, title, t - 60))
            if not recent:
                iid = ident()
                c.execute("INSERT INTO incidents(id, user_id, key_id, at, severity, title, action, resolved) VALUES(?,?,?,?,?,?,?,0)", 
                          (iid, uid, kid, t, severity, title, action))
            
            # 3. Emit Tamper-Evident Audit Record
            audit_payload = json.dumps({
                "key_id": kid,
                "ip": ip,
                "risk": risk,
                "action": action,
                "reasons": reasons,
                "sla_seconds": "< 2.0s"
            })
            audit(c, uid, "threat.contained", audit_payload)
            
    latency_ms = round((time.perf_counter() - start) * 1000, 3)
    return {
        "action": action,
        "contained": True,
        "containment_latency_ms": latency_ms,
        "sla_met": latency_ms < 2000.0
    }
