
import re
import pandas as pd

parsed_rows = []

# This pattern isolates Timestamp, Status, and IP
log_pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s([A-Z]+)\s\[IP:\s([\d\.]+)"

with open("network_traffic.log", "r") as file:
    for line in file:
        match = re.search(log_pattern, line)
        if match:
            # Extracting the values from capture groups
            timestamp = match.group(1)   
            severity = match.group(2)    
            ip_address = match.group(3)  
            
            parsed_rows.append({
                "Timestamp": timestamp,
                "Severity": severity,
                "IP_Address": ip_address
            })






            #  Turn your parsed data list into a structured Pandas DataFrame grid
df = pd.DataFrame(parsed_rows)

print("==================================================")
print("🛡️ SECURITY ANALYSIS REPORT")
print("==================================================")

# Instantly find out if the system is experiencing a crisis
print("\n[+] Total Event Counts by Severity:")
print(df['Severity'].value_counts())

# 🧠  Filter the master table to isolate ONLY the critical threats
error_filter = df['Severity'] == 'ERROR'
error_table = df[error_filter]

# 🧠  Identify the exact machine/IP behind the critical errors
print("\n[🚨] CRITICAL ALERTS: Top Attacking IP Addresses:")
print(error_table['IP_Address'].value_counts())


