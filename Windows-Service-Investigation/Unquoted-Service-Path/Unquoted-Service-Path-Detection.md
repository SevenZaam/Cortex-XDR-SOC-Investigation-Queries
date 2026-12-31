# Windows Unquoted Service Path Investigation – Cortex XDR

## Purpose

This query identifies Windows services registered with an unquoted executable path containing spaces.

Unquoted service paths can introduce a potential privilege escalation vulnerability because Windows may interpret spaces in the executable path as separators when attempting to locate the executable.

The query analyzes Windows Service Installation events (Event ID 7045), extracts the service executable path, and identifies paths that contain spaces and do not begin with quotation marks.

## Investigation Scenario

Use this query when investigating potential Windows privilege escalation vulnerabilities, suspicious service installations, or persistence mechanisms involving Windows services.

It is particularly useful for identifying newly installed services whose executable paths may be vulnerable to unquoted service path exploitation.

## Data Source

- Dataset: `microsoft_windows_event_logs`
- Event ID: `7045` – A new service was installed in the system.

### Relevant Fields

| Field | Description |
|---|---|
| `host_name` | Endpoint where the service was installed. |
| `event_data.StartType` | Service startup configuration. |
| `event_data.ImagePath` | Executable path configured for the service. |
| `PathUntillStuffix` | Extracted executable path ending in `.exe` or `.sys`. |

## XQL Query

```xql
dataset = microsoft_windows_event_logs

| filter event_id = "7045"
| alter ServiceT = event_data -> StartType
| alter FullImagePath = event_data -> ImagePath
| alter NoQuote = arrayindex(regextract(FullImagePath , "^."),0)
| filter (NoQuote != """\"""") 
| alter PathUntillStuffix = arrayindex(regextract(FullImagePath , "^(.*?\.(?:exe|sys))") ,0)
| filter (PathUntillStuffix contains " ")
| fields host_name , PathUntillStuffix ,ServiceT ,*
```

## Query Explanation

1. **Event Selection:** Filters Windows events for Event ID 7045, identifying service installation activity.
2. **Startup Type Extraction:** Extracts the service startup configuration from the event data.
3. **Image Path Extraction:** Retrieves the executable path associated with the newly installed service.
4. **Quote Detection:** Extracts the first character of the executable path to identify whether the path starts with quotation marks.
5. **Unquoted Path Filtering:** Excludes paths that begin with quotation marks.
6. **Executable Path Extraction:** Uses a regular expression to extract the path up to the first `.exe` or `.sys` extension.
7. **Space Detection:** Filters paths containing spaces, identifying potential unquoted service path issues.
8. **Result Formatting:** Displays the endpoint, extracted executable path, service startup type, and additional event information.

## Investigation Value

This query helps SOC analysts and security teams:

- Identify potentially vulnerable Windows service configurations.
- Discover newly installed services with unquoted executable paths containing spaces.
- Investigate possible privilege escalation opportunities.
- Identify suspicious service installations that could be associated with persistence mechanisms.
- Prioritize endpoints requiring Windows service configuration reviews.

## Security Considerations

An unquoted service path containing spaces does not automatically mean that a privilege escalation vulnerability exists.

Additional investigation is required to determine:

- Whether the service executable path is interpreted ambiguously by Windows.
- Whether an attacker can write files into the relevant directories.
- Whether the service runs with elevated privileges.
- Whether the service configuration can be modified or exploited by a lower-privileged user.

The presence of an unquoted path should therefore be treated as a potential security misconfiguration rather than confirmation of an exploitable vulnerability.

## Investigation Recommendations

When a potentially vulnerable service is identified:

1. Review the complete service ImagePath.
2. Identify the service account and its privileges.
3. Examine directory and file permissions along the executable path.
4. Review service installation activity and associated process execution.
5. Determine whether suspicious files or executables exist in relevant directories.

