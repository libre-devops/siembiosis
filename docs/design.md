# Design

Five routes in two directions. Three rules decided how each one works:

- **Ask little of the Splunk team.** They install two of Splunk's own add-ons, put a webhook on the
  alerts they choose, and send a list of sourcetypes as syslog. They reshape nothing.
- **Shape data in one place.** That is the data collection rule's
  [KQL](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations),
  in Terraform. Whatever carries the data only carries it.
- **A managed identity where the products allow one**, then a certificate, then a client secret.

Nothing on this page has been proven by this repository yet. [Still to prove](#still-to-prove) lists
what the documentation leaves open.

![The five routes, and what carries each one](diagrams/export/siembiosis-Routes.svg)

The drawing is [docs/diagrams/siembiosis.drawio](diagrams/siembiosis.drawio). Edit it in draw.io, then run
`just diagrams`.

## Microsoft to Splunk

**Incidents.** The [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207)
polls Microsoft Graph for Defender XDR incidents. Sentinel's incidents arrive the same way once the
workspace is
[connected to the Defender portal](https://learn.microsoft.com/en-us/graph/alertsv1-alertsv2-migration).
The add-on signs in as an app registration with `SecurityIncident.Read.All`.

**Raw Defender events.** Defender XDR's
[streaming API](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-event-hub) sends its
hunting tables to an Event Hub, and the same add-on reads it. The app registration needs
`Azure Event Hubs Data Receiver`.

**Sentinel tables.** A Log Analytics
[data export rule](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-data-export) sends
the tables you list to an Event Hub in the workspace's region, from the moment it starts and nothing
older. The
[Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110) reads it, as the
same app registration.

If the Splunk team cannot install an add-on, a Sentinel playbook can post incidents to Splunk's HTTP
Event Collector instead. The collector's token is then a secret, kept in Key Vault.

## Splunk to Sentinel

**Alerts.** Each alert the Splunk team picks gets a webhook to a Logic App. The Logic App adds the
time and its run id, and posts the alert to the
[Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
with its managed identity. An analytics rule on `SplunkAlerts_CL` raises the incident, with the severity
and the user, host and address the Splunk search returned. A second rule raises one when an alert could
not be written.
[Splunk's webhook](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.6/configure-alert-actions/use-a-webhook-alert-action)
has limits:

- It sends the first result only, so set the alert to trigger once for each result.
- It has a URL and no sign-in. The Logic App's URL is signed, and its callers are limited by address.
- The URL has to be on Splunk's webhook allow list.

**Events.** Splunk sends to other systems over
[raw TCP or syslog](https://help.splunk.com/en/data-management/forward-data/forwarding-and-receiving-data/10.8/perform-advanced-configuration/forward-data-to-third-party-systems),
from a heavy forwarder. A relay takes the syslog and sends it on to Sentinel. It belongs beside
Splunk, so on-premises when Splunk is: Splunk's syslog output has no encryption setting, and this way
only outbound HTTPS leaves the network. On the Splunk side:

- Set `type = tcp`. The default is UDP.
- Raise `maxEventSize`. The default cuts an event at 1,024 bytes.
- Give each group of sourcetypes its own `priority`. Index, source and sourcetype do not travel in
  syslog, so the facility is what says where an event came from.
- Set `persistentQueueSize` and `dropEventsOnQueueFull`. By default a full queue blocks, and a relay
  that is down then holds up everything else Splunk forwards.

Microsoft's own [Sentinel add-on for Splunk](https://splunkbase.splunk.com/app/5312) is not used. It
is archived, and
[the API it calls](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-collector-api) has
been out of support since 14 September 2026.

## Signing in

| Route | With Azure Arc | Without it |
| --- | --- | --- |
| Splunk events to Sentinel | rsyslog and Azure Monitor Agent, as the server's own identity | [Vector](https://vector.dev/docs/reference/configuration/sinks/azure_logs_ingestion/), with a certificate or a client secret |
| Splunk alerts to Sentinel | The Logic App's managed identity | The same |
| Microsoft to Splunk | A certificate, fetched from Key Vault by the server | A certificate or a client secret, put in by hand |

Azure Monitor Agent signs in only as the machine's
[own identity](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-requirements),
which is why the second path has a different sender. Splunk's add-ons take a certificate or a client
secret, and no managed identity.

## In a private network

There are two tiers, as in the
[Azure SOC Accelerator](https://github.com/libre-devops/azure-soc-accelerator/blob/main/docs/enterprise-tier.md).
The first uses Consumption Logic Apps on public addresses. The second runs them as Logic App Standard
inside your own network. The private side calls out, and nothing calls in unless a Microsoft service
has to.

| Route | What gets in the way | What to do |
| --- | --- | --- |
| Incidents to Splunk | Microsoft Graph and Entra ID are public addresses | Send Splunk's HTTPS out through your proxy, which the add-on supports |
| Raw Defender events to Splunk | Defender is not on Event Hubs' list of [trusted services](https://learn.microsoft.com/en-us/azure/event-hubs/event-hubs-ip-filtering#trusted-microsoft-services), so a closed hub may refuse it | If it does, stream to a [storage account](https://learn.microsoft.com/en-us/defender-xdr/streaming-api-storage) that is closed to all but trusted services |
| Sentinel tables to Splunk | Data export cannot reach a closed hub | Turn on the trusted services exception, which covers Azure Monitor. Splunk reads the hub through a private endpoint |
| Splunk alerts to Sentinel | Splunk has to find and reach the Logic App's private address | A private endpoint over VPN or ExpressRoute, with its DNS zone forwarded from on-premises |
| Splunk events to Sentinel | The relay needs a way out to Azure | HTTPS through your proxy. [Azure Arc gateway](https://learn.microsoft.com/en-us/azure/azure-arc/servers/arc-gateway) cuts Arc's list to seven addresses, and Azure Monitor Agent adds the workspace's own |

The workspace and the data collection endpoint stay on public addresses with Entra ID sign-in. An
Azure Monitor private link scope would close them, but its DNS zones then answer for every Azure
Monitor resource on that DNS, so it is an option and not the default.

## No loops

A table that Splunk writes to is never exported, and a sourcetype that came from Microsoft is never
forwarded. Without both, one event goes round for ever, and each side charges for it.

Incidents need a third rule, because Splunk reads every incident, those its own alerts raised included.
A Splunk alert whose result quotes such an incident is kept in the table and raises nothing.

## Still to prove

- Defender's stream into an Event Hub with its shared keys off, and then with public access off.
- Setting that stream through Defender's API. The guide covers the portal only.
- Data export into an Event Hub with its shared keys off.
- Sentinel's own incidents through Splunk's add-on.
- One marked event each way, arriving once and whole.
- Splunk down, and the relay down, for ten minutes each.
