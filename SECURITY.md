# Security Policy — CyberFusion

CyberFusion Gate 5.1 is a development foundation. It does not execute security tools and must not be treated as an authorized scanning system yet.

## Safe Use

- Use only isolated development data and lab targets.
- Do not connect future tool workers to public targets until scope, policy, DNS pinning, worker isolation, and network egress controls are implemented and tested.
- Do not commit `.env`, database dumps, session values, passwords, API keys, private keys, or raw sensitive assessment evidence.
- Use the CLI to create the first administrator; there is no default administrator password.

## Reporting

Report suspected vulnerabilities in CyberFusion privately to the project maintainers/supervisor. Do not publish exploitable details before they have been reviewed and addressed.

## Current Limitations

Gate 5.1 does not provide production deployment hardening, tool execution isolation, DNS pinning, or network-level scope enforcement. Production use is out of scope.
