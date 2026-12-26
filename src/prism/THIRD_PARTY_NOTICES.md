# Third-party notices

## taudit

PRISM's GitHub Actions permission reader and rules (`prism/blackbox/gha.py`, `prism/blackbox/rules.py`) are a Python port of portions of taudit, and two fixture inputs are copied from it. Upstream: https://github.com/0ryant/taudit at commit `bb7ae189ffdeb387f55f633ce67b6ef01e817c28`. Paths, line ranges and local changes are listed in `prism/blackbox/PROVENANCE.md`.

```
MIT License

Copyright (c) 2026 Ryan Tilcock

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Runtime dependencies (installed separately, not bundled)

| Package | License |
|---|---|
| PyYAML | MIT |
| Streamlit | Apache-2.0 |

## External scanners (invoked as separate programs, not bundled)

PRISM runs these programs as subprocesses when they are installed on the
machine. The wheel contains none of their code, binaries, rules or data.
Versions verified for PRISM 0.3.0 are listed; the minimum is enforced at run time.

| Program | Used for | Minimum | Verified | License of the program at the supported versions |
|---|---|---|---|---|
| Semgrep CLI (semgrep, `pip install semgrep`) | code.sast | 1.50.0 | 1.190.0 | LGPL-2.1-or-later (package metadata) |
| Gitleaks | code.secrets | 8.25.0 | 8.30.1 | MIT (LICENSE in the release archive, Copyright (c) 2019 Zachary Rice) |
| Trivy | code.dependencies, containers.config, containers.images | 0.56.0 | 0.77.0 | Apache-2.0 (LICENSE in the release archive) |
| taudit | pipelines.taudit | 1.3.1 | 1.3.3 | AGPL-3.0-or-later (`Cargo.toml` and `LICENSE` at tags v1.3.1, v1.3.2 and v1.3.3) |

taudit has two separate relationships with PRISM, under different terms:

- **Incorporated code (MIT).** The native GitHub Actions permission check is a
  Python port of taudit at commit `bb7ae189ffdeb387f55f633ce67b6ef01e817c28`,
  where `Cargo.toml` declares `license = "MIT"`. That is the notice reproduced
  at the top of this file, and `prism/blackbox/PROVENANCE.md` lists what was
  ported.
- **External program (AGPL-3.0-or-later).** The `pipelines.taudit` check runs
  a separately installed taudit release binary. Every release PRISM accepts
  (1.3.1 to 1.3.3) is licensed AGPL-3.0-or-later; earlier releases were
  MIT OR Apache-2.0, and upstream relicensed to MIT after 1.3.3 (commit
  `c1394bd`) without a release yet. PRISM does not bundle, modify or link the
  binary. Whether PRISM may ship, mirror or require it, and on what terms, is
  an open release question to settle with PRISM's own license.

Terms that apply to scanner data rather than code:

- Semgrep: PRISM runs only its own rule files (`prism/scan/rules/semgrep/*.yml`,
  written for PRISM, covered by PRISM's own terms) with `--metrics=off`. It does
  not download Semgrep Registry rules, which are under the separate Semgrep
  Rules License.
- Trivy: advisory data (trivy-db) is downloaded by `prism tools --update` into
  PRISM's private cache. The database aggregates advisories from many sources,
  each under its own terms (listed by Aqua Security for trivy-db). PRISM does
  not redistribute the database.
- Gitleaks: PRISM extends the built-in Gitleaks rule set (`useDefault = true`)
  and adds only path allowlists.

## Fixture test data

`fixtures/tools/build_image_archives.py` (source tree only, not in the wheel)
downloads the official `alpine:3.12.0` image layer from Docker Hub at test time
and verifies its digest. Alpine Linux packages are under their individual
licenses; the layer is cached locally and never committed or redistributed.
