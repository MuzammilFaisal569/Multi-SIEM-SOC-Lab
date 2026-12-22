# Multi-SIEM SOC Home Lab (Wazuh + Splunk)

## Overview
Deployed a local Multi-SIEM SOC Home Lab on Kali Linux using Wazuh SIEM (Docker) and Splunk Enterprise to practice SOC operations: log ingestion, alert triage, incident investigation, and MITRE ATT&CK mapping.

---

## Part 1: Wazuh SIEM Incidents Investigated

### 1. Authentication Failure (Rule 2501)
- **Simulation:** Failed authentication attempts against local endpoint (gnome-remote-desktop-daemon).
- **Detection:** Wazuh Rule 2501 (Severity 5) via journald.
- **Analysis:** Investigated JSON full_log ([transport_accept_nla]: client authentication failure). Zero successful logins.

![Wazuh Authentication Failure Alert - Rule 2501](images/wazuh-ssh-bruteforce-alert.png)

### 2. Unauthorized Port Opening (Rule 533)
- **Simulation:** Python HTTP server on port 9999 (backdoor simulation).
- **Detection:** Wazuh Rule 533 (Severity 7) via netstat listening ports.
- **Analysis:** Compared previous_log and full_log to isolate port 9999 vs benign system services.

![Wazuh Port Change Detection - Rule 533](images/wazuh-port-change-alert.png)

---

## Part 2: Splunk Enterprise - Hydra SSH Brute-Force Detection

### 1. Log Ingestion Pipeline
- Configured rsyslog to forward /var/log/auth.log into Splunk (sourcetype=linux_secure).

### 2. Attack Simulation (Hydra)
- Executed controlled Hydra SSH brute-force from 192.168.2.105 targeting user wolfhacker.

### 3. Detection via SPL Query
```spl
index=main sourcetype=linux_secure earliest="12/19/2026:07:39:00" latest="12/19/2026:07:45:00"
("Failed password" OR "Invalid user" OR "Connection closed" OR "maximum authentication")
| rex field=_raw "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex field=_raw "sshd-session\[(?<pid>\d+)\]"
| stats count as events values(pid) as pids values(_raw) as raw_events by src_ip
| sort -events
```

- **Result:** 119 failed authentication events across 18 distinct SSH PIDs in 6 minutes from 192.168.2.105.
- **MITRE ATT&CK:** T1110.001 - Brute Force: Password Guessing.

![Splunk SSH Brute Force Stats - 119 Events](images/splunk-ssh-bruteforce-119-events.png)

### 4. Alert Triage & OpenSSH Defensive Controls
- Observed OpenSSH protections blocking the attack:
- Failed password for wolfhacker from 192.168.2.105
- error: maximum authentication attempts exceeded ... [preauth]
- drop connection ... MaxStartups
- penalty: failed authentication
- **Verdict:** Brute-force throttled/blocked by OpenSSH. Zero successful logins.

![Splunk Preauth Triage Logs - MaxStartups](images/splunk-ssh-preauth-triage.png)

---

## Skills Demonstrated
- **SIEM Tools:** Wazuh, Splunk Enterprise (SPL, Regex, Stats Aggregation)
- **Security Operations:** Alert Triage, Log Analysis, Incident Investigation
- **Frameworks:** MITRE ATT&CK (T1110.001, T1043, T1499)
- **Environment:** Kali Linux, Docker, rsyslog, OpenSSH, Hydra

## Disclaimer
All testing was performed in an authorized, isolated lab environment for educational purposes only.


---

## Additional SOC Simulation — TryHackMe SOC Simulator

- **Scenario:** Phishing & Firewall alert triage (SOC Level 1 practical)
- **Result:** 5 alerts triaged and closed with accurate True Positive / False Positive classification (MTTR ~7 minutes)
- **Details:** Investigated suspicious inbound external links and firewall-blocked blacklisted URLs; documented affected entities and escalation rationale
- **Public Summary:** [View verified SOC Simulator result](https://tryhackme.com/soc-sim/public-summary/a6765d1096e8d448864815b65fbad206ec8daa4f54c87096b8796d67354475826101e154f988c7d578ad2440f8913d5f)
