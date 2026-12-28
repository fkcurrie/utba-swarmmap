// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

const site = process.env.DOCS_SITE || 'https://fkcurrie.github.io';
const rawBase = process.env.DOCS_BASE ?? '/utba-swarmmap';
const base = rawBase === '/' ? undefined : rawBase.replace(/\/$/, '');

export default defineConfig({
  site,
  base,
  integrations: [
    starlight({
      title: 'Bee Swarm Map',
      description:
        'Guides for reporting honeybee swarms, onboarding beekeeping clubs, dispatching volunteers, and self-hosting Bee Swarm Map.',
      customCss: ['./src/styles/custom.css'],
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/fkcurrie/utba-swarmmap',
        },
      ],
      components: {
        EditLink: './src/components/EditLink.astro',
      },
      sidebar: [
        { label: 'Overview', slug: 'index' },
        {
          label: 'Using Bee Swarm Map',
          items: [
            { label: 'Reporting a swarm', slug: 'reporting-a-swarm' },
            { label: 'Onboarding a club', slug: 'onboarding-a-club' },
            {
              label: 'Collector & club admin guide',
              slug: 'collector-and-admin-guide',
            },
          ],
        },
        {
          label: 'Self-hosting',
          items: [
            {
              label: 'Self-hosting & custom infrastructure',
              slug: 'self-hosting',
            },
          ],
        },
      ],
    }),
  ],
});
