# 02-splunk

**Not built yet.** A Splunk machine to prove the routes against. Leave this stack out if you already
have Splunk.

It will hold:

- One Linux VM in its own network, with no inbound access from the internet.
- Splunk Enterprise in Splunk's own container, on your licence or its built-in trial.
- The relay that `04-to-sentinel` uses: rsyslog and Azure Monitor Agent.
- Microsoft Defender, so that the VM's own process events are what the Defender stream carries.

Splunk's add-ons and licence never go in the repository. The VM reads them from private storage with
its managed identity.
