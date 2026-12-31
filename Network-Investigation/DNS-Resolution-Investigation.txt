# DNS Resolution Investigation – Network Story

## Purpose
This query investigates DNS resolution activity by identifying DNS requests made from a specific endpoint and correlating them with the associated user, source IP, DNS query, and originating process.

It allows SOC analysts to investigate which endpoint and process initiated a DNS request, what domain was queried, and which IP address was returned in the DNS resolution.

## Investigation Scenario
Use this query when investigating suspicious network activity, potentially malicious domain communication, or an alert involving a suspicious remote IP address.

It is particularly useful when an analyst needs to identify which endpoint, user, and process generated a DNS request associated with a specific resolved IP address.

## Data Source
- Preset: `network_story_v2`
- Relevant fields:
  - `dns_query_name`: Requested domain name.
  - `dns_resolutions`: DNS resolution results.
  - `action_local_ip`: Source IP address.
  - `action_remote_ip`: DNS server IP address.
  - `actor_effective_username`: Associated username.
  - `actor_process_image_name`: Process responsible for the activity.
  - `actor_process_command_line`: Process command line.
  - `actor_process_os_pid`: Process ID.

## XQL Query

```xql
config case_sensitive = false
| preset = network_story_v2

| alter R_ip_address = trim(json_extract(dns_resolutions, "$[0].value"), "\"")

| filter R_ip_address = $Remote_IP
| filter dns_query_name contains $query
| filter action_local_ip = $SRC_IP
| filter agent_hostname contains $Endpoint_name
| filter actor_effective_username = $UserName

| fields _time as Time,
         action_local_ip as Src_IP,
         agent_hostname as Endpoint,
         actor_effective_username as User,
         action_remote_ip as DNS_Server_IP,
         dns_query_name as DNS_Query,
         dns_resolutions,
         dns_query_type,
         actor_process_os_pid as PID,
         actor_process_image_name as File_name,
         actor_process_command_line as Process_CMDLine,
         R_ip_address as Remote_DNS_Server_IP

| sort desc Time
| limit 10000
```

## Query Explanation

1. **Case Sensitivity:** Disables case-sensitive matching for string comparisons.
2. **Dataset Selection:** Uses the `network_story_v2` preset to retrieve network activity information.
3. **DNS Resolution Extraction:** Extracts the first resolved IP address from the `dns_resolutions` JSON array.
4. **Remote IP Filtering:** Filters DNS events based on the resolved IP address being investigated.
5. **Domain Filtering:** Searches for DNS requests containing the specified domain or query string.
6. **Source IP Filtering:** Restricts results to the endpoint's source IP address.
7. **Endpoint Filtering:** Identifies DNS activity associated with the investigated endpoint.
8. **User Filtering:** Restricts results to activity associated with the specified username.
9. **Result Formatting:** Displays DNS information alongside endpoint, user, process, PID, and command-line details.
10. **Sorting and Limiting:** Displays the newest events first and limits the results to 10,000 records.

## Investigation Value

This query provides contextual visibility into DNS activity and helps analysts:

- Identify which domains an endpoint attempted to resolve.
- Determine which IP address was returned by DNS resolution.
- Identify the process responsible for generating the DNS request.
- Associate DNS activity with a specific endpoint and user.
- Investigate potential connections to suspicious or malicious infrastructure.
- Establish additional context during network-based incident investigations.

## Important Notes

- The query currently extracts only the first DNS resolution entry (`$[0].value`). Additional resolved IP addresses may exist in the same DNS event.
- The resolved IP address is not necessarily the DNS server IP. `action_remote_ip` is displayed separately as `DNS_Server_IP`.
- DNS resolution does not independently prove that a subsequent connection to the resolved IP occurred.
- Additional network connection telemetry should be correlated to establish whether communication with the resolved IP actually took place.

![image alt](https://github.com/SevenZaam/Cortex-XDR-SOC-Investigation-Queries/blob/f4a19096e9f1f202317be01feb32051338874aeb/Network-Investigation/DNS-Dashboard-Mockups.png)

