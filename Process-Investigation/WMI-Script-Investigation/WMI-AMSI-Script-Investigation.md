# WMI Script Investigation – Microsoft AMSI

## Purpose
This query retrieves scripts captured by Microsoft Antimalware Scan Interface (AMSI) when they are associated with WMI execution.

It helps SOC analysts identify and inspect script content executed through WMI, providing visibility into potentially suspicious commands and script-based activity.

## Investigation Scenario
Use this query when investigating suspicious WMI activity on an endpoint and you need to identify the actual script content submitted for execution.

## Data Source
- Dataset: `microsoft_amsi_event_logs`
- Relevant fields:
  - `content`: Captured script content.
  - `SubjectUserName`: Associated username.
  - `appname`: Application associated with the AMSI event.

## XQL Query

```xql
dataset = microsoft_amsi_event_logs
| filter host_name contains $endpoint
| alter script = json_extract_scalar(to_json_string(event_data), "$.content")
| alter User = json_extract_scalar(to_json_string(event_data), "$.SubjectUserName")
| alter process = json_extract_scalar(to_json_string(event_data), "$.appname")
| filter process = "WMI"
| filter User contains $user
// | filter script contains "Win32_Process"
| fields _time, User, Process, script
```

## Query Explanation
1. Filters events by the endpoint being investigated.
2. Extracts the script content, associated username, and application name from the event data.
3. Filters for events where the application is identified as WMI.
4. Filters results by the investigated username.
5. Returns the timestamp, username, process/application, and captured script content.

## Investigation Value
Provides visibility into script content associated with WMI activity, helping analysts identify suspicious commands, execution behavior, and potential WMI-based abuse.

## Notes
The optional `Win32_Process` filter can be enabled to narrow results to scripts containing this specific WMI class. It is not enabled by default.


![image alt](https://github.com/SevenZaam/Cortex-XDR-SOC-Investigation-Queries/blob/57ae48a80b69943956ad43b6f7992bdeae135fda/Process-Investigation/WMI-Script-Investigation/WMI-Dashboard-Mockup.png)
