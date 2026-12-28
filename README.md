# Koshko

Over SSH to worker nodes, it inspects runtime package databases via `/proc/<pid>/root/` and uses Trivy to inventory OS packages in container images. It reports versions and drifts in a CSV.

## Requirements

`kubectl`, `ssh`, `jq`, `trivy`, and a Linux environment. SSH access to the nodes must be non-interactive; `sudo -A` must be configured on the nodes.

## Usage

```bash
./script.sh /path/to/kubeconfig
```

The report is created in a new `scan-*` directory at the repository root.

## Skills

The skills in `.agents/skills/` can analyze a generated inventory or investigation report:

- **package-cve-investigator**: investigate a CVE or package using an inventory CSV and create an evidence-backed report.
- **cve-to-loop-table**: convert a confirmed CVE investigation report into a remediation table for Microsoft Loop.

### Example prompts

#### 1. Investigate a CVE or package

Use `package-cve-investigator` to investigate a specific CVE against a generated inventory:

```text
/package-cve-investigator

Investigate **CVE-2026-120666** using the inventory CSV located in the latest `scan-*` directory.

Use online sources such as OpenCVE, NVD, and official distribution security advisories to verify affected packages and versions.

Evaluate runtime and image versions independently, account for distribution-specific versioning and backported fixes, and include only findings confirmed by reliable evidence.

Generate the enriched CSV report as specified by the skill.
```

You can also replace the CVE ID with a package name to investigate its known vulnerabilities.

#### 2. Generate a Microsoft Loop remediation table

Once a CVE investigation report has been generated, use `cve-to-loop-table` to prepare a remediation tracking table:

```text
/cve-to-loop-table

Use the CVE investigation CSV generated for **CVE-2026-120666** as input.

Convert all confirmed findings into a Microsoft Loop-compatible remediation table.

Preserve the required eight columns and their order, include runtime and image versions, report package drift, and provide a distribution-specific fixed version only when confirmed.

Leave the Status column completely empty so it can be updated manually.

Return the Markdown table and the summary specified by the skill.
```

The generated Markdown table can be copied directly into Microsoft Loop.
