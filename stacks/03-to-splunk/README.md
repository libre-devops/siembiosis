# 03-to-splunk

**Not built yet.** Everything that goes from Microsoft to Splunk.

It will hold:

- An app registration with a certificate, and `SecurityIncident.Read.All`, for the incidents.
- An Event Hubs namespace, with a hub for Defender's raw events and hubs for the Sentinel tables.
- The data export rule that fills the Sentinel hubs.
- `Azure Event Hubs Data Receiver` on the namespace, for the app registration.

A table that Splunk writes to is refused in the export list, so nothing goes round in a loop.

The Splunk team installs two of Splunk's add-ons:
[Microsoft Security](https://splunkbase.splunk.com/app/6207) and
[Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110).
[The design](../../docs/design.md#microsoft-to-splunk) says how each route works.
