# Splunk-Based Brute Force Detection — Windows Authentication Logs

## Overview
Building on a prior investigation of Windows authentication logs 
using Event Viewer and PowerShell, this project implements the 
same detection logic using Splunk as a SIEM — demonstrating the 
transition from manual/scripted detection to automated, 
SIEM-based alerting and visualization.

## Environment
| Item | Details |
|---|---|
| Platform | Splunk Enterprise (Free), Windows 10/11 |
| Log Source | Windows Security Event Log |
| Event IDs | 4625 (Failed Logon), 4624 (Successful Logon) |

## Setup
- Configured Splunk's native Local Event Log Collection to ingest 
  the Windows Security log
- Verified ingestion of existing Event ID 4625/4624 data generated 
  from a prior manual authentication test

![Data input configuration](screenshots/01_splunk_data_input_configured.png)

## Raw Event Data

```spl
index=main EventCode=4625
```

![4625 events in Splunk](screenshots/02_4625_events_in_splunk.png)

## Detection Query (SPL)

```spl
index=main EventCode=4625
| stats count by Account_Name
| where count >= 3
```

This query groups failed logon events by account and flags any 
account with 3 or more failures — the same logic as a PowerShell 
script built in a prior project, translated into Splunk's query 
language.

![Detection query results](screenshots/03_spl_detection_query_results.png)

**Note:** results included both a standard user account and a 
machine account (identifiable by the trailing `$`), which is 
expected behavior in Windows authentication logging and worth 
distinguishing during real investigation — computer accounts 
authenticate on the network just like user accounts do.

## Visualization

Converted the detection query into a dashboard panel for at-a-glance 
monitoring.

![Visualization dashboard](screenshots/04_visualization_chart.png)

## Saved Alert

Configured the detection query as a scheduled alert, running every 
5 minutes against a rolling 60-minute window, triggering when 
results are greater than 0.

![Saved alert configuration](screenshots/05_saved_alert_configured.png)

## PowerShell vs Splunk — Comparison

| | PowerShell Script | Splunk SPL |
|---|---|---|
| Trigger | Manual — must be run by hand | Automated — scheduled every 5 min |
| Scope | Single machine | Can scale to multiple hosts |
| Visualization | Text output only | Dashboards, charts |
| Real-world use | Ad-hoc investigation | Production SIEM platform |

## Key Takeaways

1. **The detection logic is tool-independent.** Grouping failed 
   logons by account and flagging a threshold is the same concept 
   whether implemented in PowerShell or SPL — understanding the 
   underlying logic matters more than any single tool.
2. **Automation is the core value of a SIEM.** A script only runs 
   when a human remembers to run it. A scheduled Splunk alert 
   watches continuously without manual intervention.
3. **Machine accounts appear in authentication logs too.** 
   Distinguishing user accounts from computer accounts (identified 
   by a trailing `$`) is a small but real triage detail.
4. **Visualization aids pattern recognition.** A bar chart surfaces 
   which accounts are under attack far faster than scanning raw 
   log tables.

## Related Project
This project extends the detection logic first built in 
[Windows Authentication Log Investigation](link-to-that-repo), 
which used Windows Event Viewer and PowerShell for the same 
detection task.

---

*This project was conducted on a local Splunk installation using 
simulated authentication activity. No real attack or unauthorized 
access occurred.*
