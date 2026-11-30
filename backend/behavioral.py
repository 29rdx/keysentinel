"""KeySentinel Behavioral Profiling & Anomaly Engine.
Implements Welford's online variance algorithm, inter-arrival time distributions,
Z-score novelty detection, and diurnal hour profiling.
"""
import time, json, math
from .store import db
from .services import now

def get_key_profile(key_id: str, user_id: str):
    """Fetch deep statistical usage profile and anomaly baseline for a credential."""
    with db() as c:
        key = c.one("SELECT id, name, prefix, status, risk, honey, created, expires FROM api_keys WHERE id=? AND user_id=?", (key_id, user_id))
        if not key:
            return None
            
        profile = c.one("SELECT * FROM profiles WHERE key_id=?", (key_id,))
        events = c.all("SELECT ip, device, path, status, risk, duration_ms, at FROM events WHERE key_id=? ORDER BY at DESC LIMIT 100", (key_id,))
        
    samples = profile['samples'] if profile else len(events)
    mean_interval = profile['mean_interval'] if profile else 0.0
    variance = profile['variance'] if profile else 0.0
    std_dev = math.sqrt(variance) if variance > 0 else 0.0
    
    hours = []
    if profile and profile.get('hours'):
        try:
            hours = json.loads(profile['hours'])
        except Exception:
            hours = []
            
    # Calculate distinct IPs and devices
    distinct_ips = list({e['ip'] for e in events})
    distinct_devices = list({e['device'] for e in events})
    distinct_paths = list({e['path'] for e in events})
    
    # Calculate cadence statistics
    recent_intervals = []
    if len(events) >= 2:
        for i in range(len(events) - 1):
            diff = events[i]['at'] - events[i+1]['at']
            if diff > 0:
                recent_intervals.append(round(diff, 3))
                
    # Calculate current Z-Score of the latest request
    latest_z_score = 0.0
    if len(recent_intervals) >= 1 and std_dev > 0.001:
        latest_interval = recent_intervals[0]
        latest_z_score = round(abs(latest_interval - mean_interval) / std_dev, 2)
        
    return {
        "key_id": key_id,
        "key_name": key['name'],
        "status": key['status'],
        "honey": bool(key['honey']),
        "samples_evaluated": samples,
        "cadence_statistics": {
            "mean_interval_seconds": round(mean_interval, 3),
            "variance": round(variance, 4),
            "standard_deviation": round(std_dev, 3),
            "latest_z_score": latest_z_score,
            "recent_intervals": recent_intervals[:10]
        },
        "diurnal_profile": {
            "active_hours_utc": hours,
            "is_24_hour_distributed": len(hours) >= 18
        },
        "perimeter_footprint": {
            "distinct_ips_observed": distinct_ips,
            "distinct_devices_observed": len(distinct_devices),
            "endpoints_accessed": distinct_paths
        },
        "evaluated_at": now()
    }

def get_gateway_telemetry():
    """Aggregate live gateway throughput, throttling counters, and replay state."""
    with db() as c:
        total_events = c.one("SELECT COUNT(*) n FROM events")['n']
        blocked_events = c.one("SELECT COUNT(*) n FROM events WHERE status <> 200")['n']
        active_throttles = c.one("SELECT COUNT(DISTINCT bucket) n FROM limits WHERE at > ?", (now() - 60,))['n']
        cached_nonces = c.one("SELECT COUNT(*) n FROM nonces WHERE expires > ?", (now(),))['n']
        open_incidents = c.one("SELECT COUNT(*) n FROM incidents WHERE resolved = 0")['n']
        
    return {
        "status": "operational",
        "total_requests_inspected": total_events,
        "blocked_anomalies_contained": blocked_events,
        "active_throttle_buckets_60s": active_throttles,
        "active_replay_nonces_cached": cached_nonces,
        "open_threat_incidents": open_incidents,
        "checked_at": now()
    }
