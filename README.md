# 🛡️ Multi-SIEM SOC Home Lab — Threat Detection & Analysis (Wazuh + Splunk)

## 📋 Overview
Deployed a local **Multi-SIEM SOC Home Lab** on Kali Linux using **Wazuh SIEM (Docker)** and **Splunk Enterprise** to practice real-world SOC operations: **log ingestion**, **alert triage**, **incident investigation**, and **MITRE ATT&CK mapping**.

---

## 🔍 Part 1: Wazuh SIEM Incidents Investigated

### 1️⃣ Authentication Failure / Brute Force (RDP/NLA)
- **Simulation:** Multiple failed authentication attempts against local endpoint (`gnome-remote-desktop-daemon`).
- **Detection:** Wazuh triggered **Rule 2501** (Severity 5) via `journald`.
- **Analysis:** Investigated JSON `full_log` (`[transport_accept_nla]: client authentication failure`). Confirmed no successful logins occurred.

![Wazuh Authentication Failure Alert - Rule 2501](https://raw.githubusercontent.com/MuzammilFaisal569/Wazuh-SIEM-Lab/main/images/wazuh-ssh-bruteforce-alert.png)

*Figure 1: Wazuh Dashboard showing Rule 2501 — Syslog User authentication failure*

---

### 2️⃣ Unauthorized Port Opening (Backdoor Simulation)
- **Simulation:** Started Python HTTP server on non-standard port `9999` to simulate a backdoor.
- **Detection:** Wazuh triggered **Rule 533** (Severity 7) via `netstat listening ports`.
- **Analysis:** Compared `previous_log` and `full_log` in JSON view to isolate the new Python port vs benign OS services (`systemd-resolve` port 53).

![Wazuh Port Change Detection - Rule 533](https://raw.githubusercontent.com/MuzammilFaisal569/Wazuh-SIEM-Lab/main/images/wazuh-port-change-alert.png)

*Figure 2: Wazuh showing Rule 533 — Listened ports status changed*

---

## ⚡ Part 2: Splunk Enterprise — Hydra SSH Brute-Force Detection & Triage

### 1️⃣ Log Ingestion Pipeline
- Configured `rsyslog` and Linux permissions to forward `/var/log/auth.log` into **Splunk Enterprise** (`sourcetype=linux_secure`).

### 2️⃣ Attack Simulation (Hydra)
- Executed controlled SSH brute-force using **Hydra** from lab IP `192.168.2.105` targeting user `wolfhacker`.

### 3️⃣ Detection via SPL Query
```spl
index=main sourcetype=linux_secure earliest="12/19/2026:07:39:00" latest="12/19/2026:07:45:00"
("Failed password" OR "Invalid user" OR "Connection closed" OR "maximum authentication")
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex field=_raw "sshd-session\[(?<pid>\d+)\]"
| stats count as events values(pid) as pids values(_raw) as raw_events by src_ip
| sort -events
Result: 119 failed authentication events across 18 distinct SSH PIDs in 6 minutes from 192.168.2.105.

MITRE ATT&CK: T1110.001 — Brute Force: Password Guessing.

https://raw.githubusercontent.com/MuzammilFaisal569/Wazuh-SIEM-Lab/main/images/splunk-ssh-bruteforce-119-events.png

Figure 3: Splunk Enterprise SPL stats showing 119 events and 18 unique SSH PIDs

4️⃣ Alert Triage & OpenSSH Defensive Controls
Observed OpenSSH protections blocking the attack:

Failed password for wolfhacker from 192.168.2.105

error: maximum authentication attempts exceeded ... [preauth]

drop connection ... MaxStartups

penalty: failed authentication

Verdict: Brute-force throttled/blocked by OpenSSH. Zero successful logins.

https://raw.githubusercontent.com/MuzammilFaisal569/Wazuh-SIEM-Lab/main/images/splunk-ssh-preauth-triage.png

Figure 4: Splunk raw log triage showing maximum authentication attempts exceeded [preauth]

🧰 Skills Demonstrated
SIEM Tools: Wazuh, Splunk Enterprise (SPL, Regex, Stats Aggregation)

Security Ops: Alert Triage, Log Analysis, Incident Investigation

Frameworks: MITRE ATT&CK (T1110.001, T1043/T1571, T1499)

Environment: Kali Linux, Docker, rsyslog, OpenSSH, Hydra

⚠️ Disclaimer
All testing was performed in an authorized, isolated lab environment for educational purposes only.
