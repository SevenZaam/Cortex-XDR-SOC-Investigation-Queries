# WMI Script Investigation – PowerShell Script Block Logging

## Purpose
This query retrieves PowerShell script block execution events (Windows Event ID 4104) from an endpoint.

It helps analysts identify and examine PowerShell scripts executed during suspicious activity, including scripts potentially associated with WMI-based execution.

## Investigation Scenario
Use this query when investigating suspicious WMI activity and you need additional visibility into PowerShell script execution, particularly when WMI is suspected of being used to launch PowerShell commands.

## Data Source
- Dataset: `microsoft_windows_event_logs`
- Event ID: `4104` – PowerShell Script Block Logging.
- Relevant fields:
  - `SubjectUserName`: Associated username.
  - `message`: Script block content.
  - `process_cmd`: Process command-line information.

## XQL Query

```xql
dataset = microsoft_windows_event_logs
| filter host_name contains $endpoint
| filter event_id = "4104"
| alter User = json_extract_scalar(to_json_string(event_data), "$.SubjectUserName")
| filter User contains $user
// | filter message contains "Win32_Process"
| alter message = replace(message, "Creating Scriptblock text (1 of 1):", "")
| fields _time, host_name as Endpoint, process_cmd, User, message
```

## Query Explanation
1. Filters Windows events by the endpoint being investigated.
2. Selects Event ID 4104, which records PowerShell script block activity.
3. Extracts the associated username from the event data.
4. Filters results by the investigated username.
5. Removes the default script block header from the message to make the script content easier to read.
6. Returns the timestamp, endpoint, process command line, username, and script content.

## Investigation Value
Provides visibility into PowerShell script execution and its associated command-line context. This can help analysts investigate suspicious PowerShell activity and identify scripts potentially launched through WMI.

## Notes
The optional `Win32_Process` filter can be enabled to narrow results to script blocks containing this specific WMI class.

Event ID 4104 records PowerShell script block content, but does not independently establish that WMI initiated its execution. Additional process and parent-child relationship analysis may be required.


![image alt](https://github.com/SevenZaam/Cortex-XDR-SOC-Investigation-Queries/blob/57ae48a80b69943956ad43b6f7992bdeae135fda/Process-Investigation/WMI-Script-Investigation/WMI-Dashboard-Mockup.png)
