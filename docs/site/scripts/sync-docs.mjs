// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
// Syncs canonical Markdown guides from ../ into Starlight's src/content/docs/
// so docs remain single-source-of-truth (clean on GitHub, rich in Starlight).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const docsRoot = path.resolve(siteRoot, '..');
const outDocsDir = path.join(siteRoot, 'src', 'content', 'docs');
const srcImagesDir = path.join(docsRoot, 'images');
const outImagesDir = path.join(siteRoot, 'public', 'images');

const rawBase = process.env.DOCS_BASE ?? '/utba-swarmmap';
const basePrefix = rawBase === '/' ? '' : rawBase.replace(/\/$/, '');

const PAGES = [
  {
    src: 'index.md',
    out: 'index.md',
    description:
      'Role-based documentation for Bee Swarm Map — public reporting, club onboarding, collector dispatch, and self-hosting.',
    isIndex: true,
  },
  {
    src: 'reporting-a-swarm.md',
    out: 'reporting-a-swarm.md',
    description:
      'How members of the public report a honeybee swarm quickly from mobile or desktop.',
  },
  {
    src: 'onboarding-a-club.md',
    out: 'onboarding-a-club.md',
    description:
      'How beekeeping clubs and associations apply for a free isolated workspace.',
  },
  {
    src: 'collector-and-admin-guide.md',
    out: 'collector-and-admin-guide.md',
    description:
      'Workflows for volunteer swarm catchers, club admins, and site admins.',
  },
  {
    src: 'self-hosting.md',
    out: 'self-hosting.md',
    description:
      'Run Bee Swarm Map on your own Cloud Run project, VPS, Kubernetes cluster, or local emulators.',
  },
];

fs.rmSync(outDocsDir, { recursive: true, force: true });
fs.mkdirSync(outDocsDir, { recursive: true });
fs.rmSync(outImagesDir, { recursive: true, force: true });
fs.mkdirSync(outImagesDir, { recursive: true });

if (fs.existsSync(srcImagesDir)) {
  for (const file of fs.readdirSync(srcImagesDir)) {
    if (/\.(png|jpe?g|webp|svg)$/i.test(file)) {
      fs.copyFileSync(
        path.join(srcImagesDir, file),
        path.join(outImagesDir, file),
      );
    }
  }
}

for (const page of PAGES) {
  let content = fs.readFileSync(path.join(docsRoot, page.src), 'utf8');
  // Remove leading HTML copyright comment so H1 extraction is exact.
  content = content.replace(/^<!--[\s\S]*?-->\s*/, '');
  const h1Match = content.match(/^#\s+(.+)\n+/);
  const title = h1Match ? h1Match[1].trim() : page.src.replace(/\.md$/, '');
  if (h1Match) {
    content = content.slice(h1Match[0].length);
  }

  // Rewrite relative image links to base-aware public/images paths.
  content = content.replace(/\]\(images\/([^)]+)\)/g, (_, file) => {
    return `](${basePrefix}/images/${file})`;
  });

  // Rewrite ../README.md links to GitHub so they never 404 on GitHub Pages.
  content = content.replace(
    /\]\(\.\.\/README\.md(#[^)]*)?\)/g,
    (_, hash = '') => {
      return `](https://github.com/fkcurrie/utba-swarmmap/blob/main/README.md${hash})`;
    },
  );

  // Rewrite sibling .md links to clean Starlight slugs.
  content = content.replace(
    /\]\(([a-z0-9-]+)\.md(#[^)]*)?\)/g,
    (_, slug, hash = '') => {
      if (slug === 'index') return `](${basePrefix}/${hash})`;
      return `](${basePrefix}/${slug}/${hash})`;
    },
  );

  const frontmatter = [
    '---',
    `title: ${JSON.stringify(title)}`,
    `description: ${JSON.stringify(page.description)}`,
    ...(page.isIndex ? ['template: splash', 'hero:', '  tagline: Free, privacy-first honeybee swarm reporting and volunteer coordination for local beekeeping clubs.', '  actions:', '    - text: Read the guides', `      link: ${basePrefix}/reporting-a-swarm/`, '      icon: right-arrow', '    - text: Live map', '      link: https://www.beeswarmmap.org/map', '      variant: minimal'] : []),
    '---',
    '',
  ].join('\n');

  fs.writeFileSync(path.join(outDocsDir, page.out), frontmatter + content);
}

console.log(`Synced ${PAGES.length} docs pages and images into docs/site/.`);
