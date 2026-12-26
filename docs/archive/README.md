# Historical release sources

Develop, build and test PRISM from the main checkout. The Phase 9 and Phase 10 host commands now use the root package, tests and fixtures. The cluster command uses the root collector deployment. Run `bash host-retest.sh all-phases` or `bash host-retest.sh integrated-cluster`.

The archives contain the original phase directories and their then-current verification scripts. To compare them against the historical manifests without mixing them with current source, run from the checkout root:

```sh
repo=$(pwd -P)
work=$(mktemp -d)
tar -xzf docs/archive/phase9-source.tar.gz -C "$work"
tar -xzf docs/archive/phase10-source.tar.gz -C "$work"
(cd "$work/phase9" && shasum -a 256 -c "$repo/docs/archive/phase9-source.sha256")
(cd "$work" && shasum -a 256 -c "$repo/docs/archive/phase10-source.sha256")
```

## Design history

The design-history archive contains the original roadmaps and blueprint PDFs. Current operating instructions start in the [documentation index](../README.md).
