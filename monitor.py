# Automated Windows Security Monitoring and Alerting Tool
# Author: Casten
# Description:
# This script reads Windows Security Event Logs, filters for high‑risk events,
# and prints alerts to the console. It demonstrates basic security automation
# concepts such as log collection, filtering, and detection logic.

import win32evtlog  # Library for accessing Windows Event Logs

# -----------------------------
# CONFIGURATION SECTION
# -----------------------------

# The Windows machine to read logs from (localhost = this computer)
server = 'localhost'

# The log type we want to read (Security log)
log_type = 'Security'

# Event IDs to monitor
# 4625 = Failed login attempt
# 4720 = User account created
# 4726 = User account deleted
# 4672 = Special privileges assigned
high_risk_events = [4625, 4720, 4726, 4672]

print("\n=== Windows Security Monitoring Tool ===")
print("Monitoring for suspicious activity...\n")

# -----------------------------
# MAIN LOG READING FUNCTION
# -----------------------------

def monitor_security_logs():
    try:
        # Open the Windows Security log
        log_handle = win32evtlog.OpenEventLog(server, log_type)

        # Read logs backwards (newest first)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        events = True

        while events:
            events = win32evtlog.ReadEventLog(log_handle, flags, 0)

            for event in events:
                event_id = event.EventID

                # Check if the event is one of our high‑risk IDs
                if event_id in high_risk_events:
                    print("--------------------------------------------------")
                    print(f"⚠️  Suspicious Event Detected!")
                    print(f"Event ID: {event_id}")
                    print(f"Source: {event.SourceName}")
                    print(f"Time Generated: {event.TimeGenerated}")
                    print("--------------------------------------------------\n")

    except Exception as e:
        print(f"Error reading event logs: {e}")

# -----------------------------
# RUN THE TOOL
# -----------------------------

if __name__ == "__main__":
    monitor_security_logs()
    print("Monitoring complete.\n")