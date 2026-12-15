# pySigma Google SecOps (Chronicle) Backend (Beta)

![Tests](https://github.com/seanthegeek/pySigma-backend-google-secops/actions/workflows/test.yml/badge.svg)
![Status](https://img.shields.io/badge/Status-pre--release-orange)
![PyPI version](https://badge.fury.io/py/pysigma-backend-google-secops.svg)
![Python versions](https://img.shields.io/pypi/pyversions/pysigma-backend-google-secops.svg)
![pySigma version](https://img.shields.io/badge/pySigma-2.2%2B-blue)
![License](https://img.shields.io/github/license/seanthegeek/pySigma-backend-google-secops.svg)

## Overview

The **pySigma SecOps Backend** transforms Sigma Rules into UDM queries and YARA-L 2.0 for Google SecOps, formerly Chronicle.

This is the maintained fork of AttackIQ's
[pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops).
It is published on PyPI as `pysigma-backend-google-secops`. The Python modules (`sigma.backends.secops` and
`sigma.pipelines.secops`) and the sigma-cli target name (`secops`) are unchanged.

### Key Features

- **Backend**: `sigma.backends.secops` with `SecOpsBackend` class
- **Pipelines**: Provides `secops_udm_pipeline` for query tables and field renames
- **Output**: Query strings in Google SecOps UDM (Unified Data Model) format and YARA-L 2.0 Detection Rules format

**This backend is currently in development and not yet complete.**

### Maintainer

This fork is maintained by [Sean Whalen](https://github.com/seanthegeek).

It was originally developed by Stephen Lincoln at AttackIQ. See the
[original project](https://github.com/AttackIQ/pySigma-backend-secops).

## Quick Start

1. Install sigma-cli and the package in a new virtual environment. The package needs Python 3.11 to 3.14 and
   pySigma 2.2 or newer, so first check that `python3 --version` (on Windows, `py --version`) shows 3.11 to 3.14. If
   it doesn't, use a supported interpreter in the first command below, for example `python3.12` (on Windows,
   `py -3.12`).

   ```bash
   python3 -m venv secops-env
   source secops-env/bin/activate      # fish: activate.fish; csh: activate.csh
   pip install --upgrade sigma-cli pysigma-backend-google-secops
   ```

   On Windows, create the environment with `py -m venv secops-env` and activate it with `secops-env\Scripts\activate`.
   PowerShell may first need `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` to allow the
   activation script to run. Activate the environment again in each new terminal before running `sigma` or your own
   Python scripts.

   To use the backend only from Python, `pip install pysigma-backend-google-secops` in the new environment is enough.

   A new environment matters because all pySigma packages in one environment, such as backends and pipelines, share
   a single pySigma, and some still need an older one. To install into an existing environment instead, read
   [Installing into an existing environment](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/installation.md) first.

   > **Warning:** Don't manage this backend with sigma-cli's plugin commands. pySigma's plugin directory still points
   > `secops` at the old AttackIQ package, so `sigma plugin install secops` replaces this package with an old release
   > of that one. With pySigma 2.x, sigma-cli then fails with an `ImportError` on every command, including
   > `sigma plugin uninstall`. `sigma plugin upgrade` doesn't update this package either. Install and upgrade it with pip.
   > If `sigma plugin install secops` has already been run, restore this package with:
   >
   > ```bash
   > pip uninstall pysigma-backend-secops
   > pip install --force-reinstall --no-deps pysigma-backend-google-secops
   > ```

   **Note:** pySigma checks regular expressions with Google's RE2 engine by default, which rejects some Python regex features such as lookaheads (`(?=...)`).

2. Convert a Sigma rule to Google SecOps UDM query using sigma-cli:

   ```bash
   sigma convert -t secops -p secops_udm path/to/your/rule.yml
   ```

3. Or use in a Python script:

   ```python
   from sigma.rule import SigmaRule

   from sigma.backends.secops import SecOpsBackend
   from sigma.pipelines.secops import secops_udm_pipeline

   # Load your Sigma rule
   rule = SigmaRule.from_yaml(
       """
      title: Mimikatz CommandLine
      status: test
      logsource:
            category: process_creation
            product: windows
      detection:
            sel:
               CommandLine|contains: mimikatz.exe
            condition: sel
      """
   )

   # Convert the rule
   udm_pipeline = secops_udm_pipeline()
   backend = SecOpsBackend(processing_pipeline=udm_pipeline)
   print(backend.convert_rule(rule)[0])
   ```

   Output:

   ```text
   metadata.event_type = "PROCESS_LAUNCH" AND target.process.command_line = /mimikatz\.exe/ nocase
   ```

## Documentation

Details are in these pages:

- [Installing into an existing environment](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/installation.md): install into an environment that already has other pySigma packages.
- [Usage](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/usage.md): sigma-cli, Python scripts, output formats, the processing pipeline and its arguments.
- [Event types](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/event-types.md): how the `metadata.event_type` filter is chosen.
- [Field mappings](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-mappings.md): how the field mapping groups are chosen.
- [Field values](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/field-values.md): how the backend converts the values of particular Sigma fields, one section per field.
- [Enum fields](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/enum-fields.md): fields that hold one name from a fixed list.
- [Numeric and boolean fields](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/numeric-and-boolean-fields.md): conversion of numbers and true or false values.
- [Google SecOps limitations](https://github.com/seanthegeek/pySigma-backend-google-secops/blob/main/docs/limitations.md): what SecOps itself cannot do, whatever the query says.

## Contributing

Contributions to this backend are welcome. Please ensure your contributions align with the overall design of pySigma. Here are some ways you can contribute:

- Adding support for new event types
- Expanding field mappings
- Improving UDM schema validation
- Enhancing the YARA-L output format
- Writing additional tests

## License

This project is licensed under the LGPLv3 license.
