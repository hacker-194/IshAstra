import js from '@eslint/js';
import globals from 'globals';

export default [
  {
    ignores: [
      'node_modules/**',
      'dist/**',
      'drizzle/**',
      'src/**/*.ts',
      'coverage/**',
    ],
  },
  js.configs.recommended,
  {
    files: [
      'server.js',
      'lib/**/*.{js,mjs}',
      'routes/**/*.{js,mjs}',
      'ee/**/*.{js,mjs}',
      'bin/**/*.{js,mjs}',
      'mcp/**/*.{js,mjs}',
      'scripts/**/*.{js,mjs}',
      'examples/**/*.{js,mjs}',
      'tests/**/*.{js,mjs}',
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: {
        ...globals.node,
      },
    },
    rules: {
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
      'no-control-regex': 'off',
    },
  },
  {
    files: ['public/**/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: {
        ...globals.browser,
      },
    },
    rules: {
      'no-alert': 'error',
      'no-restricted-globals': ['error', 'open'],
      'no-restricted-properties': ['error', { object: 'window', property: 'open' }],
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
    },
  },
];
