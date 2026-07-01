"""
Demo / test script.

1. Registers a demo user
2. Sends a series of access attempts: normal logins, then simulated
   attacks (brute force, location spoofing, session hijacking pattern)
3. Prints the trust score + access decision for each

Run (with the API server already running via `uvicorn app.main:app --reload`):

    python demo_simulate.py
"""

import requests

BASE = "http://localhost:8000"

def register_demo_user():
    payload = {"username": "dharani", "email": "dharani@example.com", "password": "TestPass123"}
    r = requests.post(f"{BASE}/users/register", json=payload)
    if r.status_code == 200:
        print("Registered demo user:", r.json())
    else:
        print("User probably already exists:", r.json())


SCENARIOS = [
    # --- normal behaviour ---
    {"label": "Normal login (usual device/location)", "device": "iphone-14", "location": "Chennai",
     "ip_address": "10.0.0.1", "login_hour": 10, "failed_attempts": 0,
     "is_new_device": False, "is_new_location": False},

    {"label": "Normal login, slightly late evening", "device": "iphone-14", "location": "Chennai",
     "ip_address": "10.0.0.1", "login_hour": 20, "failed_attempts": 0,
     "is_new_device": False, "is_new_location": False},

    # --- brute force attack ---
    {"label": "Brute force attempt", "device": "unknown-device", "location": "Chennai",
     "ip_address": "10.0.0.55", "login_hour": 3, "failed_attempts": 7,
     "is_new_device": True, "is_new_location": False},

    # --- location spoofing ---
    {"label": "Location spoofing (impossible travel)", "device": "iphone-14", "location": "Moscow",
     "ip_address": "45.12.33.9", "login_hour": 4, "failed_attempts": 1,
     "is_new_device": False, "is_new_location": True},

    # --- session hijacking pattern ---
    {"label": "Session hijacking pattern", "device": "unknown-laptop", "location": "Lagos",
     "ip_address": "102.89.44.2", "login_hour": 2, "failed_attempts": 4,
     "is_new_device": True, "is_new_location": True},
]


def run_scenarios():
    for s in SCENARIOS:
        label = s.pop("label")
        s["username"] = "dharani"
        r = requests.post(f"{BASE}/access/attempt", json=s)
        result = r.json()
        print(f"\n[{label}]")
        print(f"  -> trust_score={result.get('trust_score')}  decision={result.get('decision')}")


if __name__ == "__main__":
    register_demo_user()
    run_scenarios()
    print("\nCheck the admin dashboard (dashboard/index.html) or GET /dashboard/summary for aggregated stats.")
