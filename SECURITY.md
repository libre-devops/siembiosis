# Security Policy

## Supported Versions

Only `main` receives security fixes. The repository is a reference implementation, not a released
product.

## Scope

The repository contains Terraform, scripts and GitHub Actions workflows. It does not run anything
itself. What it builds runs in your Azure subscription, under your own identities.

In scope:

- Access: a role assignment, identity or permission the stacks create that is broader than its purpose
  needs, or a resource that is reachable from a network it should not be.
- Data: any way for an event, an alert or an incident to go anywhere other than the systems it is meant
  to reach, or for its content to change what a route does.
- Secrets: any secret, key, licence or real id committed to the repository, or any case where the stacks
  store a secret when a managed identity could be used instead.
- The workflows in `.github/workflows/`: their permissions, and any way for a pull request to run code
  with more than read access.

Out of scope:

- Vulnerabilities in Splunk, Azure, Microsoft Sentinel or Microsoft Defender. Report those to their
  owners.
- Vulnerabilities in a Libre DevOps module or tool. Report those in that module's or tool's own
  repository, through its security policy.

## Reporting a Vulnerability

Report privately using GitHub's private vulnerability reporting:

**https://github.com/libre-devops/siembiosis/security/advisories/new**

Do **not** open a public issue for an undisclosed vulnerability, and do not include a real token,
tenant id, subscription id, host name or event in a report. Use placeholders.

Please include the affected stack, script or workflow and the commit, reproduction steps, the impact
you believe it has, and any suggested remediation.

## What to Expect

- Acknowledgement of receipt within **3 business days**.
- An initial triage decision within **7 business days**.

If the report is accepted, we will develop a fix and coordinate disclosure timing with you once it is
on `main`. If it is declined, we will tell you why. This is a volunteer-maintained project, so please
be reasonable about timelines.
