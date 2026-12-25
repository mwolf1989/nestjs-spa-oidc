# AGENTS.md

Run these after an edit, fastest first. Each prints its failures and exits non-zero.

| Command                                    | Checks                                                |
| ------------------------------------------ | ----------------------------------------------------- |
| `pnpm exec oxlint --format agent src test` | Lint, short output. `pnpm run lint:fix` applies fixes |
| `pnpm exec oxfmt --check src test`         | Formatting. `pnpm run format` fixes it                |
| `pnpm run lint:strict`                     | Type-aware lint and types, `src` and `test`           |
| `pnpm test`                                | Full test suite (`node:test`)                         |

Before finishing, always run `pnpm run check` (build, lint, tests) and `pnpm run lint:strict`. Neither checks formatting.

CI runs `check` on Node 20.19.0 against NestJS 11 and 12, so nothing in `check` may need a newer Node. `lint:strict` needs Node 22.18+ and has its own CI job.

Do not turn constructor-injected classes into `import type`: NestJS injection reads them at runtime, and the tests would still pass.
