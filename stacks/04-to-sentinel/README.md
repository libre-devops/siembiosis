# 04-to-sentinel

**Not built yet.** Everything that goes from Splunk to Microsoft Sentinel. The table and the rule for
alerts are already in [01-platform](../01-platform/README.md).

It will hold:

- The Logic App that takes Splunk's webhook and posts the alert to the rule, with its managed identity.
- Monitoring Metrics Publisher on the rule, for that identity.
- The analytics rule that raises an incident for each alert.
- The data collection rule for syslog from the relay, and the tables it fills.

The Splunk team adds a webhook to the alerts it chooses, and a syslog output for the sourcetypes it
chooses. [The design](../../docs/design.md#splunk-to-sentinel) has the settings.
