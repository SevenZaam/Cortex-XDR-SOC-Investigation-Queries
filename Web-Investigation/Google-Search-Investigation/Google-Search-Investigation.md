# Google Search Investigation

## Purpose

This query retrieves Google search activity performed by users through the organization's web gateway.

It extracts the search terms from Google search requests, decodes URL-encoded characters, and converts Hebrew characters into readable text.

This allows SOC analysts to review users' search activity, including searches written in Hebrew, without manually decoding URL-encoded values.

## Investigation Scenario

Use this query when investigating user web activity, reviewing potentially suspicious searches, or examining browsing behavior associated with a specific user or source IP address.

It is particularly useful when an investigation requires understanding the actual search terms submitted to Google, including searches containing Hebrew text.

## Data Source

- Dataset: `Proxy_logs`
- Relevant fields:
  - `c_ip`: Client source IP address.
  - `cs_userdn`: User distinguished name.
  - `cs_method`: HTTP request method.
  - `cs_host`: Requested hostname.
  - `cs_uri_path`: Requested URI path.
  - `cs_uri_query`: URL query string containing the Google search parameters.

## XQL Query

```xql
dataset = proxy_logs

| filter c_ip IN($IP) and cs_userdn IN($USER)

| filter cs_method = "GET"
| filter cs_host contains "www.google.com"
| filter cs_uri_path = "/search"
| filter cs_uri_query ~= "^?q="

| alter search_in_english = regextract(cs_uri_query, "\\?q=([^&]*)")

| alter search_value = arrayindex(regextract(cs_uri_query, "\\?q=([^&]*)"), 0)

/* Space and symbols */
| alter search_value = replace(search_value, "%20", " ")
| alter search_value = replace(search_value, "+", " ")
| alter search_value = replace(search_value, "%21", "!")
| alter search_value = replace(search_value, "%22", "\"")
| alter search_value = replace(search_value, "%27", "'")
| alter search_value = replace(search_value, "%28", "(")
| alter search_value = replace(search_value, "%29", ")")
| alter search_value = replace(search_value, "%2C", ",")
| alter search_value = replace(search_value, "%2D", "-")
| alter search_value = replace(search_value, "%2E", ".")
| alter search_value = replace(search_value, "%2F", "/")
| alter search_value = replace(search_value, "%3A", ":")
| alter search_value = replace(search_value, "%3B", ";")
| alter search_value = replace(search_value, "%3F", "?")

/* Hebrew letters */
| alter search_value = replace(search_value, "%D7%90", "א")
| alter search_value = replace(search_value, "%D7%91", "ב")
| alter search_value = replace(search_value, "%D7%92", "ג")
| alter search_value = replace(search_value, "%D7%93", "ד")
| alter search_value = replace(search_value, "%D7%94", "ה")
| alter search_value = replace(search_value, "%D7%95", "ו")
| alter search_value = replace(search_value, "%D7%96", "ז")
| alter search_value = replace(search_value, "%D7%97", "ח")
| alter search_value = replace(search_value, "%D7%98", "ט")
| alter search_value = replace(search_value, "%D7%99", "י")
| alter search_value = replace(search_value, "%D7%9B", "כ")
| alter search_value = replace(search_value, "%D7%9C", "ל")
| alter search_value = replace(search_value, "%D7%9E", "מ")
| alter search_value = replace(search_value, "%D7%9F", "נ")
| alter search_value = replace(search_value, "%D7%A1", "ס")
| alter search_value = replace(search_value, "%D7%A2", "ע")
| alter search_value = replace(search_value, "%D7%A4", "פ")
| alter search_value = replace(search_value, "%D7%A6", "צ")
| alter search_value = replace(search_value, "%D7%A7", "ק")
| alter search_value = replace(search_value, "%D7%A8", "ר")
| alter search_value = replace(search_value, "%D7%A9", "ש")
| alter search_value = replace(search_value, "%D7%AA", "ת")

/* Final Hebrew letters */
| alter search_value = replace(search_value, "%D7%9A", "ך")
| alter search_value = replace(search_value, "%D7%9D", "ם")
| alter search_value = replace(search_value, "%D7%9F", "ן")
| alter search_value = replace(search_value, "%D7%A3", "ף")
| alter search_value = replace(search_value, "%D7%A5", "ץ")


| fields _time ,c_ip as IP,cs_userdn as Src_User,search_value 
