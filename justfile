# Microsoft Sentinel, Defender XDR and Splunk sharing security data both ways, as Terraform stacks.
# Run `just` to list the recipes, and `just tools` to see which of the tools they need are here.
#
# The checks need bash, Python 3, Terraform (through tfenv or tenv, or the version .terraform-version
# names on PATH), tflint, trivy, gitleaks, shellcheck, PowerShell 7 and podman or docker. None of them signs in to
# Azure: each stack is initialised without its backend, and nothing is planned or applied. They walk
# stacks/*/, so a new stack needs no change here, and a folder that is only a README yet is passed over.
#
# plan, apply and destroy work on the estate. They also need the LibreDevOpsHelpers module
# (`just update-ldo-pwsh`) and the Azure CLI, signed in. They run with the settings `just set` keeps.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The Terraform every recipe runs. tfenv and tenv both switch to the version this names.
export TFENV_TERRAFORM_VERSION := trim(read(justfile_directory() / ".terraform-version"))

# The rules tflint applies inside every stack, by absolute path so they hold under --chdir.
tflint_config := justfile_directory() / ".tflint.hcl"

# The environment plan, apply and destroy work in, which is the Terraform workspace. TF_WORKSPACE
# sets it, or `just workspace=tst plan`.
workspace := env_var_or_default("TF_WORKSPACE", "dev")

# What the resource names start with, when you change them from the stacks' defaults.
short := env_var_or_default("TF_VAR_short", "sym")
loc := env_var_or_default("TF_VAR_loc", "uks")

# draw.io's own exporter, packaged to run with no screen, pinned by digest. Renovate moves it.
# renovate: datasource=docker depName=docker.io/rlespinasse/drawio-export
drawio_export := "docker.io/rlespinasse/drawio-export:v4.60.0@sha256:2c133c2bbb42ba97fb3c8aca83fd62be3927fef8c7caeba2673d4092b7f6c578"

# What runs the exporter and Vector: podman, or docker with CONTAINER_ENGINE=docker.
container := env_var_or_default("CONTAINER_ENGINE", "podman")

alias validate := check

# List the recipes.
default:
    @just --list --unsorted

# Which of the tools the recipes need are on this machine, and at what version.
[group('start here')]
tools:
    @for tool in bash python3 terraform tflint trivy gitleaks shellcheck pwsh az "{{ container }}"; do \
      if command -v "$tool" > /dev/null 2>&1; then \
        case "$tool" in \
          terraform) version="$(terraform version 2>&1 || true)" ;; \
          gitleaks) version="$(gitleaks version 2>&1 || true)" ;; \
          az) version="$(az version --query '"azure-cli"' --output tsv 2> /dev/null || echo present)" ;; \
          *) version="$("$tool" --version 2>&1 || true)" ;; \
        esac; \
        printf '  %-10s %s\n' "$tool" "${version%%$'\n'*}"; \
      else \
        printf '  %-10s %s\n' "$tool" "NOT FOUND"; \
      fi; \
    done
    @echo "Terraform ${TFENV_TERRAFORM_VERSION} is the version .terraform-version names."

# The stacks in the order `just apply` takes them, and which of them are built.
[group('start here')]
stacks:
    @for d in stacks/*/; do d="${d%/}"; \
      if compgen -G "$d/*.tf" > /dev/null; then built="built"; else built="not built yet"; fi; \
      name="${d#stacks/}"; printf '  %-16s stack=%-14s %s\n' "$name" "${name#*-}" "$built"; \
    done

# Every stack formatted, initialised without its backend, and valid.
[group('check')]
check: _terraform-version
    terraform fmt -check -recursive stacks
    failed=""; \
    for d in stacks/*/; do \
      compgen -G "${d}*.tf" > /dev/null || continue; \
      echo "== ${d%/}"; \
      { terraform -chdir="$d" init -backend=false -input=false > /dev/null \
        && terraform -chdir="$d" validate; } || failed="$failed ${d%/}"; \
    done; \
    [ -z "$failed" ] || { echo "Failed:$failed" >&2; exit 1; }

# Format every stack.
[group('check')]
fmt: _terraform-version
    terraform fmt -recursive stacks

# tflint in every stack, with the azurerm ruleset and Terraform's recommended rules.
[group('check')]
lint: check
    tflint --init --config "{{ tflint_config }}"
    failed=""; \
    for d in stacks/*/; do \
      compgen -G "${d}*.tf" > /dev/null || continue; \
      echo "== ${d%/}"; \
      tflint --chdir="$d" --config="{{ tflint_config }}" || failed="$failed ${d%/}"; \
    done; \
    [ -z "$failed" ] || { echo "Failed:$failed" >&2; exit 1; }

# trivy's misconfiguration checks over the whole repository: a HIGH or CRITICAL finding fails.
[group('check')]
scan: check
    trivy config --severity HIGH,CRITICAL --exit-code 1 .

# TF_WORKSPACE is left out: the tests expect the names of the default workspace.
[doc('terraform test in every stack that has tests, with every provider mocked')]
[group('check')]
test: check
    failed=""; \
    for d in stacks/*/; do \
      compgen -G "${d}tests/*.tftest.hcl" > /dev/null || continue; \
      echo "== ${d%/}"; \
      env -u TF_WORKSPACE terraform -chdir="$d" test || failed="$failed ${d%/}"; \
    done; \
    [ -z "$failed" ] || { echo "Failed:$failed" >&2; exit 1; }

# The scripts' own tests.
[group('check')]
test-scripts:
    python3 -m unittest discover -s tests/scripts

# Vector's own check and tests of the configuration a Splunk server without Azure Arc runs.
[group('check')]
vector:
    CONTAINER_ENGINE="{{ container }}" scripts/check_vector.sh

# shellcheck over the shell scripts.
[group('check')]
shell:
    git ls-files '*.sh' | xargs shellcheck

# PSScriptAnalyzer over the PowerShell scripts: an error or a warning fails.
[group('check')]
pwsh-analyze:
    pwsh -NoProfile -Command "if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) { Install-Module PSScriptAnalyzer -Scope CurrentUser -Force }; \$found = Get-ChildItem -Path scripts -Filter *.ps1 -File | ForEach-Object { Invoke-ScriptAnalyzer -Path \$_.FullName -Severity Error,Warning }; if (\$found) { \$found | Format-Table -AutoSize | Out-String | Write-Host; exit 1 }; 'PSScriptAnalyzer: clean'"

# gitleaks over the working tree, uncommitted changes included. CI scans every commit as well.
[group('check')]
secrets:
    gitleaks dir --config .gitleaks.toml --redact --verbose .

# No en dash or em dash in any file: the house style writes a comma, a colon or brackets instead.
[group('check')]
dashes:
    @if git grep -nI -e "$(printf '\342\200\223')" -e "$(printf '\342\200\224')" -- .; then \
      echo "Above: an en dash or em dash. Rewrite it with a comma, a colon or brackets." >&2; exit 1; \
    fi
    @echo "dashes: none"

# Every relative Markdown link points at a file that exists, and every anchor at a heading.
[group('check')]
links:
    python3 scripts/check_links.py

# Everything CI checks.
[group('check')]
ci: check lint scan test test-scripts vector shell pwsh-analyze secrets dashes links

# Export every page of each diagram in docs/diagrams as an SVG GitHub shows, with the diagram embedded so draw.io still opens it.
[group('housekeeping')]
diagrams:
    {{ container }} run --rm -v "{{ justfile_directory() }}/docs/diagrams:/data:Z" -w /data {{ drawio_export }} --format svg --output export --embed-diagram --embed-svg-images --embed-svg-fonts false --border 10 .

# Remove what the recipes and Terraform leave behind: .terraform folders, plan files and Python caches. State and lock files are kept.
[group('housekeeping')]
clean:
    find . -path ./.git -prune -o -type d \( -name .terraform -o -name __pycache__ \) -prune -exec rm -rf {} +
    find . -path ./.git -prune -o -type f \( -name 'tfplan*' -o -name '*.tfplan' \) -exec rm -f {} +

# Install LibreDevOpsHelpers, the PowerShell module plan, apply and destroy run, or update it to the newest on the PowerShell Gallery.
[group('deploy')]
update-ldo-pwsh:
    pwsh -NoProfile -Command "if (Get-Module -ListAvailable LibreDevOpsHelpers) { Update-Module LibreDevOpsHelpers -Force } else { Install-Module LibreDevOpsHelpers -Scope CurrentUser -Force -AllowClobber }; (Get-Module -ListAvailable LibreDevOpsHelpers | Sort-Object Version -Descending | Select-Object -First 1).Version.ToString()"

# Changes nothing in the estate: it opens the state account's firewall to this machine for the run,
# and shuts it.
[doc('Plan a stack, or all of them in order, against the remote state. Example: just plan platform')]
[group('deploy')]
plan stack="all": (_stack "plan" stack)

# The plan is shown, then applied without a second question.
[doc('Plan and apply a stack, or all of them in order. Example: just apply platform')]
[group('deploy')]
apply stack="all": (_stack "apply" stack)

# The plan is shown, then applied without a second question. `all` takes the platform last.
[doc('Plan and destroy a stack, or all of them in reverse. Example: just workspace=tst destroy all')]
[group('deploy')]
destroy stack="all": (_stack "destroy" stack)

# Kept in <workspace>.tfvars.json, which git ignores. plan, apply and destroy run with them.
[doc('Show the settings kept for the environment')]
[group('deploy')]
settings:
    @python3 scripts/settings.py --workspace "{{ workspace }}" show

# A value is JSON when it is JSON, and text otherwise. `--file <path>` in place of a value keeps a file's text.
[doc("Keep a setting, so every later apply has it. Example: just set sentinel_tables '[\"AuditLogs\"]'")]
[group('deploy')]
[positional-arguments]
set name *value:
    @python3 scripts/settings.py --workspace "{{ workspace }}" set "$@"

[doc('Stop keeping a setting, so the stack goes back to its default at the next apply')]
[group('deploy')]
[positional-arguments]
unset name:
    @python3 scripts/settings.py --workspace "{{ workspace }}" unset "$1"

# Read over Azure's run command, since nothing can connect to the VM. The private key stays on it.
[doc('Print the public certificate the Splunk VM made for itself')]
[group('deploy')]
certificate:
    @python3 scripts/certificate.py --workspace "{{ workspace }}" show

# The pair in use is kept beside the new one on the VM. Nothing changes in Azure until rotate-certificate.
[doc('Make a new certificate and key on the Splunk VM, and print the certificate')]
[group('deploy')]
new-certificate:
    @python3 scripts/certificate.py --workspace "{{ workspace }}" new

# The app registration then holds the new certificate beside the old one, so Splunk changes over when it
# suits. With no file, the Splunk VM's own certificate is taken. 05-observability is applied only where
# it already is: it watches the day each certificate expires.
[doc('Give Microsoft a new certificate for Splunk, beside the one it has. Example: just rotate-certificate splunk.crt.pem')]
[group('deploy')]
[positional-arguments]
rotate-certificate file="": (_certificate "add" file) (_stack "apply" "to-splunk") _apply-observability-if-there (_certificate "held")

# Run it once Splunk signs in with the newer certificate: after this the older one is refused.
[doc("Take away whichever of Splunk's two certificates expires sooner")]
[group('deploy')]
retire-certificate: (_certificate "retire") (_stack "apply" "to-splunk") _apply-observability-if-there (_certificate "held")

[doc('Show the certificates kept for Splunk, the day each expires, and whether the app registration has them')]
[group('deploy')]
certificates: (_certificate "held")

# The address is signed: whoever holds it can post an alert, from the addresses 04-to-sentinel lets call.
[doc('Print the address Splunk posts its alerts to, from 04-to-sentinel. Keep it as you would a password')]
[group('deploy')]
webhook:
    @az rest --method post --only-show-errors --query value --output tsv \
      --url "/subscriptions/{subscriptionId}/resourceGroups/rg-{{ short }}-{{ loc }}-{{ workspace }}-004/providers/Microsoft.Logic/workflows/logic-{{ short }}-{{ loc }}-{{ workspace }}-004/triggers/When_a_Splunk_alert_fires/listCallbackUrl?api-version=2019-05-01"

# Stop when the Terraform on PATH is not the one .terraform-version names.
_terraform-version:
    @terraform version -json | grep "\"terraform_version\": \"${TFENV_TERRAFORM_VERSION}\"" > /dev/null \
      || { echo "Terraform ${TFENV_TERRAFORM_VERSION} is needed (.terraform-version): install it, or use tfenv or tenv." >&2; exit 1; }

[positional-arguments]
_certificate action *arguments:
    @python3 scripts/certificate.py --workspace "{{ workspace }}" "$@"

_apply-observability-if-there:
    @if python3 scripts/certificate.py --workspace "{{ workspace }}" watched; then \
      {{ quote(just_executable()) }} workspace="{{ workspace }}" apply observability; \
    else \
      echo "05-observability is not applied in {{ workspace }}, so it is left alone."; \
    fi

# One Terraform operation over one stack or all of them, through LibreDevOpsHelpers, with the
# environment's kept settings.
_stack operation stack:
    python3 scripts/settings.py --workspace "{{ workspace }}" run -- pwsh -NoProfile -File scripts/Invoke-Stack.ps1 -Operation "{{ operation }}" -Stack "{{ stack }}" -Workspace "{{ workspace }}"
