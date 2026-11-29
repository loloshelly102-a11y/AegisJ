# Security Policy

AegisJ is a defensive security research tool. It is intended for protecting Java
artifacts you own, and for evaluating obfuscation/resilience claims.

## Supported usage
- Obfuscating your own JAR/WAR files.
- Reproducing adversary tooling described in `plan.md` for research in a lab you control.
- Publishing detection signatures and mitigation notes.

## Out of scope
- Obfuscating malware or code intended to harm others.
- Evading analysis of software you do not have the right to modify.
- Providing a guarantee of unbreakability. `docs/LIMITATIONS.md` explains why no
  self-contained JAR can be mathematically unpatchable.

## Reporting a vulnerability
Open an issue describing the affected version, reproduction steps and impact. Please
do not publish exploit details against third-party artifacts before coordinating a fix.
