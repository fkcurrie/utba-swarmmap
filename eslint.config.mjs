// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

import js from '@eslint/js';
import globals from 'globals';

export default [
  {
    ignores: ['frontend/static/vendor/**'],
  },
  js.configs.recommended,
  {
    languageOptions: {
      globals: {
        ...globals.browser,
        ...globals.node,
        mapboxgl: 'readonly',
        maplibregl: 'readonly',
        bootstrap: 'readonly',
      },
    },
    rules: {
      'no-unused-vars': 'warn',
    },
  },
];
