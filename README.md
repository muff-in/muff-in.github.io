# Navneet Raj's blog

Migrated from Jekyll to [AstroPaper](https://github.com/satnaing/astro-paper) (upstream commit 217c4e3362aa481951a6e1cc8ebde4a468f1074c).

## Local development

Use Node 24 and pnpm 11.3.0. Run `pnpm install --frozen-lockfile`, then `pnpm dev` or `pnpm build`.

Articles live in `src/content/posts/`. Existing URLs use `/blog/<filename>/` and images remain under `/assets/`. Keep filenames unchanged for existing posts.

Before merging, verify the build and set GitHub Pages source to GitHub Actions in repository Settings > Pages.
