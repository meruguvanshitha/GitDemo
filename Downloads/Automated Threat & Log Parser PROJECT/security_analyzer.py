import re
import pandas as pd
import matplotlib.pyplot as plt # 🛑 COPY & PASTE: Tool to show the window

parsed_rows = []
log_pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s([A-Z]+)\s\[IP:\s([\d\.]+)"

# 🛑 COPY & PASTE: Reading our static file
with open("network_traffic.log", "r") as file:
    for line in file:
        match = re.search(log_pattern, line)
        if match:
            parsed_rows.append({
                "Severity": match.group(2),
                "IP_Address": match.group(3)
            })

df = pd.DataFrame(parsed_rows)

# 🧠 LEARN THIS: Count the values and turn them into a Bar Chart
severity_counts = df['Severity'].value_counts()
severity_counts.plot(kind='bar', color='red')

# 🛑 COPY & PASTE: Cosmetic labels and showing the window
plt.title("System Alerts Breakdown")
plt.xlabel("Alert Type")
plt.ylabel("Number of Occurrences")
plt.show()