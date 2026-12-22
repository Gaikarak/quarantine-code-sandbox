# Security policy

Please report vulnerabilities privately through GitHub: **Security -> Report a vulnerability** on this repository. Do not open a public issue for them.

Running this project:

- Untrusted code passes an AST guard and then runs in a Docker container (no network, read-only filesystem, dropped capabilities, resource caps). The container is the real boundary, so its isolation is that of your Docker host: keep Docker and the kernel patched, and do not run it on a machine that holds secrets you cannot lose.
- Secrets (API keys, DSNs, tokens) belong in environment variables, never in the repository. CodeQL and Dependabot are enabled on this repository.
