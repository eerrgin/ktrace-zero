# Security policy

## Intended use

ktrace-zero is an educational Linux networking observability prototype. Run it only on systems and cgroups you own or are explicitly authorized to administer. Do not widen collection to a machine-wide cgroup on shared systems without authorization.

## Reporting

Please do not publish secrets, private traffic captures, or sensitive endpoint data in public issues. Report suspected vulnerabilities privately through the repository owner's GitHub contact options.

## Operational notes

- Review install.sh before running it with sudo.
- BPF loading and cgroup attachment require elevated privileges or delegated capabilities.
- The current event structure contains IPv4 endpoint fields even though the current userspace logger stores only aggregate counters.
- This project is not a security boundary or production-grade monitoring agent.
