# Front-end dependency license review

This record closes the automated review findings for four **development-only**
transitive packages in `package-lock.json`. It is scoped to those findings and is
not a complete third-party-notices inventory.

| Package | Locked version | License declared by package | Use |
| --- | ---: | --- | --- |
| `@csstools/color-helpers` | 6.1.0 | MIT-0 | Development-only, through the test DOM/CSS toolchain |
| `@csstools/css-syntax-patches-for-csstree` | 1.1.6 | MIT-0 | Development-only, through the test DOM/CSS toolchain |
| `jsdom` → `lru-cache` | 11.5.2 | BlueOak-1.0.0 | Development-only test dependency |
| `minimatch` | 10.2.5 | BlueOak-1.0.0 | Development-only lint/build dependency |

## Manual disposition

- **MIT-0:** the package license files grant permission to use, modify,
  distribute, sublicense, and sell copies without an attribution condition, and
  include an as-is warranty disclaimer.
- **BlueOak-1.0.0:** the package license files grant copyright and patent
  permissions. Its Notices section requires anyone receiving a copy of the
  software to also receive the license text or a link to
  <https://blueoakcouncil.org/license/1.0.0>.
- All four packages are marked `dev: true` in the lockfile and are not bundled
  into the portal build, `src/msx_agent/portal/web_dist/` (`build.outDir` in
  `vite.config.ts`). If a distribution includes the development dependency
  tree itself, preserve each package's installed license file or the Blue Oak
  link above.

The checked package archives include their license files. `npm ci --include=dev`
recreates this reviewed lock state. Security-advisory status is deliberately not
inferred from this license review; it changes independently of committed bytes.
The lockfile-backed inventory and drift check live in
`docs/dependency-license-audit.md`.

## Vendored fonts (bundled into the served UI)

Added 2026-09-24 with the portal's design tokens. These are
**shipped** assets, not development dependencies: Vite copies
`frontend/public/fonts/` into the build output unchanged, and the portal loads
them from its own origin (it runs inside customer networks, so no font CDN).

| File | Family | Upstream | Version | License |
| --- | --- | --- | ---: | --- |
| `public/fonts/inter-latin-opsz-normal.woff2` | Inter (variable: `opsz` 14–32, `wght` 100–900), Latin subset | `@fontsource-variable/inter` (from github.com/rsms/inter) | 5.3.0 | SIL OFL 1.1 |
| `public/fonts/jetbrains-mono-latin-wght-normal.woff2` | JetBrains Mono (variable: `wght` 100–800), Latin subset | `@fontsource-variable/jetbrains-mono` (from github.com/JetBrains/JetBrainsMono) | 5.3.0 | SIL OFL 1.1 |

Fetched from `cdn.jsdelivr.net/npm/@fontsource-variable/<family>@5.3.0/files/`
and committed; they are not npm dependencies and do not appear in
`package-lock.json`.

## Manual disposition (fonts)

- **SIL OFL 1.1:** permits use, bundling, embedding and redistribution with
  software, including commercial software, provided the fonts are not sold on
  their own, the license travels with them, and modified versions are renamed
  away from the Reserved Font Names. We redistribute the upstream files
  unmodified.
- The full license text ships beside each font as
  `public/fonts/LICENSE-Inter.txt` and `public/fonts/LICENSE-JetBrainsMono.txt`,
  so every build output and wheel that carries the fonts carries the license.
