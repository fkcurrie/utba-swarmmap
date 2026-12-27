// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

export default {
  extends: ['@commitlint/config-conventional'],
  rules: {
    'body-max-line-length': [0, 'always'],
    'footer-max-line-length': [0, 'always'],
  },
  ignores: [
    (message) => message.startsWith('Merge pull request'),
    (message) => message.startsWith('Merge branch'),
    (message) => message.startsWith('Revert '),
  ],
};
