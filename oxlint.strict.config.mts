import cloudflare from '@cloudflare/oxlint-config';
import { defineConfig } from 'oxlint';

// Extra type-aware checks on top of .oxlintrc.json. Needs Node 22.18+, so this
// runs as `pnpm run lint:strict` in its own CI job, outside `pnpm run check`.
export default defineConfig({
  extends: [cloudflare],
  env: cloudflare.env,
  ignorePatterns: cloudflare.ignorePatterns,
  rules: {
    // Unsafe here: it flags constructor-injected classes such as Reflector, and
    // `import type` erases the decorator metadata that NestJS injection reads.
    'typescript/consistent-type-imports': 'off',
    // Style only: `string[]` is the convention in this repository.
    'typescript/array-type': 'off',
    // No React here; the rule mistakes NestJS's `useFactory` for a hook.
    'react-hooks/rules-of-hooks': 'off',
  },
  overrides: [
    {
      // Public API: `unknown` here would reject consumers' typed factories.
      files: ['src/types/module-options.type.ts'],
      rules: { 'typescript/no-explicit-any': 'off' },
    },
    {
      // Public API: tokens carry arbitrary extra claims.
      files: ['src/types/decoded-access-token.type.ts'],
      rules: { 'quality/no-unsafe-dictionary-type': 'off' },
    },
    {
      // Generic defaults and "one of these is set" options that types can't express.
      files: ['src/oidc-spa.module.ts', 'src/services/oidc.service.ts'],
      rules: { 'typescript/no-unsafe-type-assertion': 'off' },
    },
    {
      // Partial test doubles, and handlers that decorators mutate per test.
      files: ['test/**/*.ts'],
      rules: {
        'quality/no-chained-type-assertions': 'off',
        'quality/no-unsafe-dictionary-type': 'off',
        'typescript/no-unsafe-type-assertion': 'off',
        'unicorn/consistent-function-scoping': 'off',
      },
    },
  ],
});
