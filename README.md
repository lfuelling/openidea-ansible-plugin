# Ansible for OpenIDEA

Unofficial Ansible support for [OpenIDEA](https://openidea.ai): cross-file variables, Jinja2 highlighting, Vault management, ansible-lint, module documentation and project-structure detection.

> **Disclaimer**
>
> This project is an independent, community-made plugin. It is **not affiliated
> with, endorsed by, sponsored by, or supported by Red Hat, Inc., the Ansible
> project, or OpenIDEA.** “Ansible” and “Red Hat” are trademarks of Red Hat, Inc.
> “OpenIDEA” is a product of its respective owner. All trademarks belong to
> their respective owners.
>
> The plugin is provided as-is under the MIT licence (see [`LICENSE`](LICENSE)),
> without warranty of any kind.

- **Plugin id:** `lfuelling.ansible`
- **Publisher:** `lfuelling`
- **Version:** 1.0.2
- **Minimum OpenIDEA API:** 1.21 (`engines.openidea = "^1.21"`)

## Requirements

- OpenIDEA with plugin API 1.21 or newer.
- Optional external tools, used only when installed and granted:
  - `ansible-lint` for the lint command,
  - `ansible-doc` for module documentation not in the built-in catalogue,
  - `ansible-playbook` and `ansible-inventory` for the corresponding commands.

The plugin itself is a sandboxed WebAssembly component and has no runtime
dependency on Python or Ansible.

## Installation

From a marketplace:

1. Open **Settings › Plugins › Available**.
2. Add the marketplace `index.json` URL.
3. Install **Ansible** and accept the capability page.

From a package file:

1. Download `lfuelling.ansible-<version>.oiplugin`.
2. Open **Settings › Plugins › Install Plugin from Package File…** and select it.
3. Review and accept the capabilities.

For development, link the checkout instead of installing it:

```sh
openidea-plugin link .
```

## Features

- **Variables** across `group_vars`, `host_vars`, role `defaults`/`vars`,
  playbook `vars:`, `set_fact`, `register`, loop variables and inventories:
  go-to-definition to the nearest declaration, completion, document links,
  highlights, hover, undefined-variable diagnostics and Find Usages.
- **Navigation**: go-to-definition for template/copy `src`, included files,
  playbooks, roles, inventory hosts/groups and `notify` handlers; module names
  and special plugin values link to the Ansible docs.
- **Jinja2**: highlighted inside `{{ ... }}` / `{% ... %}` blocks and in bare
  Ansible expressions such as `when`, `changed_when`, `failed_when`, `until`,
  assert `that`, `loop` and `with_*`. Hover documentation is available for
  built-in Jinja and Ansible filters, tests and global functions, with an
  unknown-filter/function hint for names that are not built in. Jinja files
  also get their underlying language (YAML, JSON, XML, HTML, INI, Markdown,
  Python) injected back for highlighting.
- **Validation**: diagnostics for undefined variables, invalid special values
  such as `become_method`/`connection`/`strategy`, malformed collection names
  and invalid boolean keywords.
- **Ansible Vault**: encrypt, decrypt, edit and view vault files
  (AES256, PBKDF2-HMAC-SHA256, HMAC verification) directly from the IDE, with a
  masked password prompt and decrypted files opened in an editor tab.
- **ansible-lint**: runs the linter and publishes its findings as diagnostics.
- **Project structure**: detects playbooks, roles, inventories, `group_vars`,
  `host_vars`, templates, collections, requirements and molecule scenarios.
- **Module and task help**: hover, completion documentation and commands for
  task/play keywords and module/parameter documentation by short name or FQDN.
  Current module documentation is fetched from the installed Ansible via
  `ansible-doc`, falling back to the online Ansible documentation and then the
  built-in offline catalogue.
- **Search and Run Anything**: Search Everywhere categories for modules,
  variables, roles and commands, plus `ansible …` Run Anything entries.
- **Semantic highlighting**: variable definitions/references, task/play
  keywords, module names and parameters, inventory keys, and Vault
  headers/payloads.
- **Inventory and Vault languages**: syntax highlighting for INI inventories
  and Vault headers/payloads.

## Commands

All commands are available in Search Everywhere under the **Ansible** and
**Ansible Vault** categories.

| Command | What it does |
| --- | --- |
| `ansible.lint` | Run ansible-lint and publish diagnostics |
| `ansible.structure` | Show detected Ansible project structure |
| `ansible.vault.encrypt` | Encrypt the current file with Ansible Vault |
| `ansible.vault.decrypt` | Decrypt an Ansible Vault file |
| `ansible.vault.edit` | Edit a decrypted vault in place |
| `ansible.vault.view` | View decrypted vault contents |
| `ansible.module-doc` | Show documentation for a module or FQDN |
| `ansible.refresh-index` | Rebuild the variable index |
| `ansible.run-playbook` | Run `ansible-playbook` |
| `ansible.inventory` | Show the inventory graph |
| `ansible.open-path` | Open an Ansible file by path |

## Settings

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `ansible.lint.executable` | string | `ansible-lint` | Linter executable |
| `ansible.index.maxFiles` | integer | `2000` | Maximum files scanned for the variable index |

Pointing `ansible.lint.executable` at another program also requires granting
`process:<that program>`.

## Capabilities

Required: `project.read`, `editor.read`.

Optional: `project.write`, `process:ansible-lint`, `process:ansible-doc`,
`process:ansible-playbook`, `process:ansible-inventory`, `net:docs.ansible.com`.

Why each is needed:

- `project.read` – read playbooks, variable files, inventories and roles to build
  the variable index and diagnostics.
- `editor.read` – read the focused document for highlighting, completion, hover
  and go-to-definition.
- `project.write` – only when you run a Vault command, to write the
  encrypted/decrypted file back.
- `process:ansible-lint` – only when you run the lint command.
- `process:ansible-doc` – to discover installed modules and fetch current module
  documentation from the installed Ansible.
- `process:ansible-playbook` – only when you run the playbook command.
- `process:ansible-inventory` – only when you request the inventory graph.
- `net:docs.ansible.com` – only to fetch module documentation online when the
  installed Ansible does not provide it.

The plugin does not store data. External processes and network access only run
after you grant them.

## Development

```sh
rustup target add wasm32-wasip2
cargo test
openidea-plugin build .
openidea-plugin check .
```

## Publishing

The plugin id must live under the publisher namespace (`lfuelling.ansible` for publisher `lfuelling`). If you publish under another name, change `id`, `authors` and the README references consistently.

```sh
# once; keep the key secret
openidea-plugin keygen lfuelling.key

openidea-plugin build .
openidea-plugin pack . --key lfuelling.key --publisher lfuelling
openidea-plugin index dist/ --publisher lfuelling --name "lfuelling" --key lfuelling.key
```

Upload `index.json` and the generated `.oiplugin` files to any static host and
share the index URL. For a new release, bump the version in `plugin.toml` and
`Cargo.toml`, rebuild, repack and re-index.

## Licence

MIT. See [`LICENSE`](LICENSE).
