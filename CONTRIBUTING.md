# Contributing

Issues, fixes and suggestions for SIEMbiosis are welcome.

## Making a change

1. Fork the repository and branch from `main`.
2. Follow the [Libre DevOps standards](https://libredevops.org/docs/documents): the
   [Terraform standard](https://libredevops.org/docs/documents/terraform-standards/) and the
   [Azure naming convention](https://libredevops.org/docs/documents/azure-naming-convention/).
3. Build from the published Libre DevOps modules, with a pessimistic version pin. If a module is
   missing or lacks what you need, open an issue instead of declaring the resource directly.
4. Shape data in a data collection rule's KQL, not in Splunk and not in the components that transport it.
5. Commit each stack's `.terraform.lock.hcl` with any change to its providers.
6. Keep to the [boundaries](docs/design.md#connection-model): every connection is outbound from
   Splunk's network, Splunk only reads what it pulls, and what it pushes to accepts calls from Splunk
   alone. A change that moves a boundary changes its [policy](policies/README.md) and that policy's
   tests with it.
7. Run `just ci`. It runs everything CI runs.

## Keep real data out

Do not commit a secret, a certificate, a licence, a subscription id, a tenant id or a real event. A
saved event used in a test has its names, addresses and ids replaced first. `just secrets` and CI look
for secrets, but they cannot recognise an id or an event, so check your change yourself.

Do not commit Splunk's software or add-ons. Splunk's terms do not allow them to be redistributed.

## Pull requests

Keep each one to a single concern, fill in the template, and make sure CI is green.

## Reporting issues

Say what you saw, what you expected, and which stack or route it concerns. Include the versions of
Terraform, the providers, Splunk and its add-ons. Report a vulnerability through
[SECURITY.md](SECURITY.md), not in an issue.

## Licence

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
