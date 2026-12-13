# Releasing

Releases are published to [PyPI](https://pypi.org/project/entropyscan/) by
`.github/workflows/release.yml` when a version tag is pushed. Uploads use
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/), so no PyPI
token is stored in GitHub.

## One-time setup

1. On PyPI, open *Your projects > Publishing* and add a **pending trusted
   publisher** with:
   - PyPI project name: `entropyscan`
   - Owner: `ErenYeager1836`
   - Repository: `secret-scanner`
   - Workflow: `release.yml`
   - Environment: `pypi`
2. In this repository, go to *Settings > Environments* and create an
   environment named `pypi`. Adding yourself as a required reviewer means
   every upload waits for your approval.

## Cutting a release

1. Bump the version in both `pyproject.toml` and `secret_scanner/__init__.py`.
2. Merge to `main`.
3. Tag and push:

   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

You can also create the tag from the GitHub web UI: *Releases > Draft a new
release*, type a new tag such as `vX.Y.Z` targeting `main`, and publish. The
workflow then attaches the built files to that release instead of creating a
new one.

The workflow refuses to publish if the tag, `pyproject.toml` and
`__version__` disagree. It builds the sdist and wheel, runs
`twine check`, installs the wheel into a clean venv and runs
`secret-scanner --version`, uploads to PyPI, then creates the GitHub release
with the files attached.

## Container image

`.github/workflows/docker-publish.yml` pushes the container image to
ghcr.io: `:edge` on every push to `main`, and `:X.Y.Z`, `:X.Y` and
`:latest` on every version tag. To publish an image for a release that
already exists, run the workflow by hand (*Actions > Publish container
image > Run workflow*) and enter that version.
