# irlume documentation

Use this index to find quickstart steps, task guides, troubleshooting, technical references, security evidence, and maintainer notes. For web-hosted quick guides and comparisons, see [irlume.org](https://irlume.org/) ([comparison](https://irlume.org/compare/), [hardware matrix](https://irlume.org/hardware/), [IR spoof study](https://irlume.org/research/ir-photo-spoofing/), and [TPM keyring guide](https://irlume.org/guides/tpm-keyring/)).

## Start by role

| Who you are | Best starting points |
|:--|:--|
| **New Linux user** | [Setup](user/SETUP.md), [Platform support](user/PLATFORMS.md), [Honest limitations](reference/LIMITATIONS.md) |
| **Security auditor or skeptical engineer** | [Auditing irlume in 30 minutes](security/AUDIT-GUIDE.md), [Threat model](security/THREAT_MODEL.md), [Verification](security/VERIFY.md) |
| **Distro packager** | [Downstream packaging reference](reference/PACKAGING.md), [Reproducibility](security/REPRODUCIBILITY.md), [SBOM integrity](security/SBOM-INTEGRITY.md) |
| **Contributor** | [Contributing](../.github/CONTRIBUTING.md), [Crate map](../crates/README.md), [Development](architecture/DEVELOPMENT.md) |

## Start here

| Guide | What it covers |
|:--|:--|
| [Setup](user/SETUP.md) | Install, check hardware, enroll your face, and wire login |
| [Platform support](user/PLATFORMS.md) | Supported distros, install channels, cameras, and login managers |

## User guides

| Guide | What it covers |
|:--|:--|
| [Keyring and wallet unlock](user/KEYRING.md) | Unlock GNOME Keyring or KWallet automatically after face login |
| [Face authentication for sudo](user/SUDO.md) | Opt in to face-`sudo`, confirmation rules, and privileged prompts |
| [Application prompts](user/APP-INTEGRATION.md) | Set up Bitwarden and other polkit prompts |
| [Desktop authentication](user/DESKTOP-AUTH.md) | What login, unlock, and privileged prompts do on each desktop |
| [Disable or uninstall](user/DISABLE.md) | Turn off face authentication on selected surfaces or remove irlume |
| [Immutable and atomic Linux](user/IMMUTABLE.md) | Fedora Atomic, Universal Blue, `bootc`, NixOS, openSUSE Atomic, SteamOS, Vanilla OS, and `systemd-sysext` |
| [NixOS](user/NIXOS.md) | Configure the NixOS module |
| [KDE System Settings](user/KCM.md) | Install and use the Plasma 6 settings module |
| [FAQ](user/FAQ.md) | Answers to common questions |

## Troubleshooting

| Guide | What it covers |
|:--|:--|
| [Debugging](user/DEBUGGING.md) | Symptom-first fixes, kernel camera checks, and support reports |

## Reference

| Document | What it covers |
|:--|:--|
| [Configuration and daemon reference](reference/CONFIGURATION.md) | Config files, environment variables, PAD models, IR emitters, and authorization gates |
| [PAM wiring, overrides, and reconcile](reference/PAM-WIRING.md) | `/etc/pam.d` backups, numeric jump adjustment, parser rules, and reconcile units |
| [Retry accounting and resets](reference/RETRY-ACCOUNTING.md) | Failure budgets, cooldowns, password-verified resets, and `pam_faillock` |
| [Manual uninstall recovery](reference/UNINSTALL-RECOVERY.md) | Leftover PAM files, retained TPM keys, and manual cleanup steps |
| [Experimental and private modes](reference/EXPERIMENTAL-MODES.md) | Opt-in experimental IR-only sensor policy and private LiteRT qualification |
| [Logs and pipeline tracing](reference/TRACING.md) | Journal fields, bounded traces, schema versions, `pamtester`, and overlap checks |
| [Commands](reference/COMMANDS.md) | Command syntax, flags, and authorization notes |
| [TUI](reference/TUI.md) | The interactive interface, screen by screen |
| [Machine API](reference/MACHINE-API.md) | Versioned machine output, field by field |
| [JSON schemas](reference/SCHEMAS.md) | Generated command payload and doctor field shapes |
| [Integration](reference/INTEGRATION.md) | Use irlume from other software |
| [Downstream packaging](reference/PACKAGING.md) | Build dependencies, vendored pins, bundled runtimes, and parity checks |
| [Limits](reference/LIMITATIONS.md) | Unsupported configurations and measured limits |
| [Hardware compatibility](reference/HARDWARE.md) | Generated matrix of recorded results |
| [Credits](reference/CREDITS.md) | The projects irlume builds on |

## Security

| Document | What it covers |
|:--|:--|
| [Auditing irlume in 30 minutes](security/AUDIT-GUIDE.md) | Critical-path code tour, `unsafe` inventory, and verification gates |
| [Threat model](security/THREAT_MODEL.md) | Attacker assumptions and security boundaries |
| [Security at rest](security/SECURITY_AT_REST.md) | Stored data, encryption, and the disk-theft test |
| [Verification](security/VERIFY.md) | Verify release artifacts and reproduce checks |
| [SBOM integrity](security/SBOM-INTEGRITY.md) | Checks on the released CycloneDX component graph |
| [Reproducibility](security/REPRODUCIBILITY.md) | Build inputs, rebuild commands, and limits |
| [Standards](security/STANDARDS.md) | Mapping to ISO/IEC 30107-3 and FIDO |
| [PAD self-test](security/PAD_SELFTEST.md) | Presentation-attack testing protocol |
| [IR-only qualification](security/IR_ONLY_QUALIFICATION.md) | Evidence required to qualify experimental IR-only installations |
| [IR request evaluation](security/IR_REQUEST_EVALUATION.md) | Maintainer workflow for non-granting comparisons |
| [Fairness](security/FAIRNESS.md) | Demographic error-rate work |

## Architecture and maintenance

| Document | What it covers |
|:--|:--|
| [System overview](architecture/ARCHITECTURE.md) | Daemon, CLI, and PAM relationships |
| [Decision records](architecture/adr/) | Numbered architecture decisions |
| [Crate map](../crates/README.md) | Workspace responsibilities and dependency direction |
| [Development](architecture/DEVELOPMENT.md) | Dev setup and test commands |
| [Code review](architecture/CODE_REVIEW.md) | Review criteria and change gates |
| [Releasing](architecture/RELEASING.md) | Release checklist and upgrade requirements |
| [Upgrade validation](architecture/UPGRADE-VALIDATION.md) | Package, service, and authentication upgrade checks |
| [Runner maintenance](architecture/RUNNER-MAINTENANCE.md) | Maintain self-hosted CI runners |
| [Head-gesture removal](architecture/HEAD-GESTURE-REMOVAL.md) | Migration notes for retired settings |
| [Roadmap](architecture/ROADMAP.md) | Planned work |
| [Internal plans and specs](superpowers/README.md) | Historical contributor working plans and lab specifications |

For project policies, see [Contributing](../.github/CONTRIBUTING.md),
[Support](../.github/SUPPORT.md), or [Private security reporting](../.github/SECURITY.md).
For release history, see the [changelog](../CHANGELOG.md).

## Evidence

Measurements are committed, not summarised. Each write-up names the instrument
that produced it and the dataset it ran on.

| Directory | What it covers |
|:--|:--|
| [`pad-results/`](pad-results/) | Presentation-attack measurements |
| [`recognition-results/`](recognition-results/) | Recognizer accuracy and demographic spread |
| [`validation/`](validation/) | End-to-end grant-path validation runs |
| [`cross-distro/`](cross-distro/) | Distro-family surveys |
| [`research/`](research/) | Source audits against kernel and library references |

Where each evaluation dataset was actually obtained, which is not always the
canonical academic page, is in [`../benchmarks/README.md`](../benchmarks/README.md).
The scripts behind these numbers are in [`../scripts/`](../scripts/), grouped by
who runs them.
