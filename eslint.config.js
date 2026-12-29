import { defineConfig } from 'eslint/config';
import eslint from '@eslint/js';
import { jsdoc } from 'eslint-plugin-jsdoc';
import { configs as tseslintConfigs } from 'typescript-eslint';
import prettierConfig from 'eslint-config-prettier';
import eslintPluginPrettierRecommendedConfig from 'eslint-plugin-prettier/recommended';
import { flatConfigs as importPluginFlatConfigs } from 'eslint-plugin-import-x';
import vitest from '@vitest/eslint-plugin';

export default defineConfig(
  eslint.configs.recommended,
  tseslintConfigs.strictTypeChecked,
  tseslintConfigs.stylisticTypeChecked,
  prettierConfig,
  eslintPluginPrettierRecommendedConfig,
  importPluginFlatConfigs.recommended,
  importPluginFlatConfigs.typescript,
  jsdoc({
    config: 'flat/recommended-typescript',
  }),
  {
    languageOptions: {
      parserOptions: {
        project: './tsconfig.eslint.json',
      },
    },
  },
  {
    ignores: [
      'node_modules/*',
      'dist/*',
      'coverage/*',
      '.vscode/*',
      'test/integration/**',
    ],
  },
  {
    rules: {
      curly: 'warn',
      eqeqeq: 'warn',
      semi: 'warn',
      'func-style': ['warn', 'declaration'],
      '@typescript-eslint/consistent-type-imports': 'warn',
      'jsdoc/require-jsdoc': [
        'warn',
        {
          publicOnly: true,
        },
      ],
      'import-x/order': [
        'error',
        {
          groups: [
            'builtin',
            'external',
            'internal',
            'parent',
            'sibling',
            'index',
          ],
          'newlines-between': 'always',
        },
      ],
    },
  },
  {
    files: ['test/**/*.test.ts'],
    plugins: {
      vitest,
    },
    rules: {
      ...vitest.configs.recommended.rules,
      'vitest/expect-expect': [
        'error',
        {
          assertFunctionNames: [
            'expect',
            'assert400OAuthError',
            'assert400ProblemDetails',
          ],
          additionalTestBlockFunctions: [],
        },
      ],
    },
    settings: {
      vitest: {
        typecheck: true,
      },
    },
    languageOptions: {
      globals: {
        ...vitest.environments.env.globals,
      },
    },
  },
  {
    files: ['test/**/*.ts'],
    rules: {
      '@typescript-eslint/no-non-null-assertion': 'off',
      '@typescript-eslint/no-unsafe-assignment': 'off',
      '@typescript-eslint/no-unsafe-member-access': 'off',
      'jsdoc/require-jsdoc': 'off',
    },
  },
);
