# 🛡️ Multi-SIEM SOC Home Lab — Threat Detection & Analysis (Wazuh + Splunk)

## 📋 Overview
Deployed a local **Multi-SIEM SOC Home Lab** on Kali Linux using **Wazuh SIEM (Docker)** and **Splunk Enterprise** to practice real-world SOC operations, focusing on **log ingestion**, **alert triage**, **incident investigation**, and **MITRE ATT&CK mapping**.

---

## 🔍 Part 1: Wazuh SIEM Incidents Investigated

### 1️⃣ Authentication Failure / Brute Force (RDP/NLA)

| Field | Detail |
|---|---|
| **Simulation** | Executed multiple failed authentication attempts against a local endpoint (`gnome-remote-desktop-daemon`) |
| **Detection** | Wazuh triggered **Rule 2501** (Severity 5) |
| **Log Source** | `journald` |
| **Result** | Successfully identified `client authentication failure` (NLA) in `full_log` |

**Analysis:**  
Investigated JSON logs to identify the source of failure. The `full_log` field shows `[transport_accept_nla]: client authentication failure`. Verified unauthorized access attempts and confirmed no successful logins occurred.

![Wazuh Authentication Failure Alert - Rule 2501](images/wazuh-ssh-bruteforce-alert.png)

*Figure 1: Wazuh Dashboard showing Rule 2501 — Syslog User authentication failure*

---

### 2️⃣ Unauthorized Port Opening (Backdoor Simulation)

| Field | Detail |
|---|---|
| **Simulation** | Started a Python HTTP server on a non-standard port to simulate a malicious backdoor |
| **Detection** | Wazuh triggered **Rule 533** (Severity 7) |
| **Log Source** | `netstat listening ports` |
| **Result** | Differentiated newly opened port from benign OS background noise |

**Analysis:**  
Compared `previous_log` and `full_log` in JSON view. Isolated the newly opened Python port and filtered out standard OS services (such as `systemd-resolve` on port 53) versus actual anomalies.

![Wazuh Port Change Detection - Rule 533](images/wazuh-port-change-alert.png)

*Figure 2: Wazuh showing Rule 533 — Listened ports status changed*

---

## ⚡ Part 2: Splunk Enterprise — Hydra SSH Brute-Force Detection & Triage

### 1️⃣ Log Ingestion Pipeline
- Configured `rsyslog` and Linux permissions to forward `/var/log/auth.log` into **Splunk Enterprise**.
- Ingested SSH authentication telemetry using `sourcetype=linux_secure`.

### 2️⃣ Attack Simulation (Hydra)
- Executed controlled SSH brute-force simulation using **Hydra** from lab IP `192.168.2.105` targeting user `wolfhacker`.

### 3️⃣ Detection via SPL Query

```spl
index=main sourcetype=linux_secure earliest="12/19/2026:07:39:00" latest="12/19/2026:07:45:00"
("Failed password" OR "Invalid user" OR "Connection closed" OR "maximum authentication")
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex field=_raw "sshd-session\[(?<pid>\d+)\]"
| stats count as events values(pid) as pids values(_raw) as raw_events by src_ip
| sort -events
Result: 119 failed authentication events across 18 distinct SSH PIDs detected within 6 minutes from source IP 192.168.2.105.

MITRE ATT&CK: T1110.001 — Brute Force: Password Guessing (Credential Access).

https://images/splunk-ssh-bruteforce-119-events.png

Figure 3: Splunk Enterprise SPL stats showing 119 events and 18 unique SSH PIDs

4️⃣ Alert Triage & OpenSSH Defensive Controls
Analyzed raw /var/log/auth.log events in Splunk Events view.

Observed OpenSSH protections activating during the attack:

Failed password for wolfhacker from 192.168.2.105

error: maximum authentication attempts exceeded ... [preauth]

drop connection ... MaxStartups

penalty: failed authentication

Verdict: Brute-force attempts were throttled and blocked by OpenSSH (MaxStartups and preauth limits). Zero successful logins observed.

https://images/splunk-ssh-preauth-triage.png

Figure 4: Splunk raw log triage showing maximum authentication attempts exceeded [preauth]

🧰 Skills Demonstrated
SIEM Tools: Wazuh, Splunk Enterprise (SPL, Regex, Stats Aggregation)

Security Operations: Alert Triage, Log Analysis, Incident Investigation

Frameworks & Standards: MITRE ATT&CK (T1110.001, T1043/T1571, T1499)

Environment: Kali Linux, Docker, rsyslog, OpenSSH, Hydra

⚠️ Disclaimer
All testing was performed in an authorized, isolated lab environment for educational purposes only.
