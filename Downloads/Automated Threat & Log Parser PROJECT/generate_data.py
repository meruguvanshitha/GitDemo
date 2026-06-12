# generate_data.py
import random
from datetime import datetime, timedelta

ips = ["192.168.1.105", "192.168.1.55", "192.168.1.201", "172.16.0.4", "10.0.0.15"]
severities = ["INFO", "INFO", "WARNING", "INFO", "ERROR"]
messages = {
    "INFO": "User login successful.",
    "WARNING": "Failed login attempt detected.",
    "ERROR": "Database authentication failure! Blocked packet."
}

start_time = datetime(2026, 6, 12, 14, 0, 0)

with open("network_traffic.log", "w") as f:
    for i in range(100):  # Generating 100 log lines
        current_time = start_time + timedelta(seconds=i * random.randint(5, 30))
        # Making one specific IP cause a ton of malicious errors
        if i % 4 == 0:
            severity = "ERROR"
            ip = "172.16.0.4"
            msg = messages[severity]
        else:
            severity = random.choice(["INFO", "WARNING"])
            ip = random.choice(ips)
            msg = messages[severity]
            
        timestamp = current_time.strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"{timestamp} {severity} [IP: {ip}] {msg}\n")

print("Success! 'network_traffic.log' created with 100 rows of data.")