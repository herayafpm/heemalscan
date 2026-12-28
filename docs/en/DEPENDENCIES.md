# HeemalScan Foundation Dependencies

> [Bahasa Indonesia](../DEPENDENCIES.md) | **English**

Versions were selected from npm registry metadata and the Go toolchain. Installation uses exact versions and package-lock.json; no Git dependencies or arbitrary package URLs are used. HeemalScan is licensed under the Apache License 2.0; see [LICENSE](../../LICENSE), [NOTICE](../../NOTICE), and [THIRD-PARTY-NOTICES.txt](../../THIRD-PARTY-NOTICES.txt).

## Runtime components

| Dependency | Version | License | Distribution |
| --- | --- | --- | --- |
| Go standard library/runtime | Toolchain 1.27.4 | BSD-3-Clause | In the executable |
| React | 19.3.1 | MIT | In the dashboard bundle |
| React DOM | 19.3.1 | MIT | In the dashboard bundle |
| Scheduler | Transitive, locked by package-lock.json | MIT | In the dashboard bundle |
| pgx | 5.14.0 | MIT | PostgreSQL connection on the server |
| golang.org/x/crypto | 0.62.0 | BSD-3-Clause | Argon2id on the server |
| modernc.org/sqlite | 1.64.0 | BSD-3-Clause | Agent local queue, without CGO |
| filippo.io/age | 1.4.0 | BSD-3-Clause | Backup archive encryption with X25519 recipients |

No fonts, analytics, CDN, or external APIs are required by the dashboard. Status is read from the same origin. Builds include THIRD-PARTY-NOTICES.txt with basic notices and the licenses of linked Go modules.

## Development tooling

| Tool | Version | License |
| --- | --- | --- |
| Vite | 8.4.6 | MIT |
| Vite React plugin | 6.4.0 | MIT |
| TypeScript | 7.1.2 | Apache-2.0 |
| ESLint | 10.17.0 | MIT |
| ESLint JS config | 10.0.1 | MIT |
| typescript-eslint | 8.77.0 | MIT |
| React Hooks ESLint | 7.1.1 | MIT |
| React Refresh ESLint | 0.5.8 | MIT |
| globals | 17.15.1 | MIT |
| Prettier | 3.10.3 | MIT |
| openapi-typescript | 7.13.0 | MIT |
| Ajv | 6.15.0 | MIT |
| Types React / React DOM / Node | 19.3.4 / 19.3.0 / 26.6.12 | MIT |

Tooling and its transitive dependencies are not copied as node_modules into distributions. Metadata and full licenses of each are available in the installed packages. When changing the bundler or runtime dependencies, re-evaluate bundle contents and update the notices. Native parsers and third-party rules are not currently bundled; OSV/OVAL advisory feeds are fetched or imported as runtime data and are not linked into the binaries.

## References

- [Go downloads](https://go.dev/dl/).
- [Vite guide](https://vite.dev/guide/).
- [React build from scratch](https://react.dev/learn/build-a-react-app-from-scratch).
- [npm registry](https://registry.npmjs.org/).
