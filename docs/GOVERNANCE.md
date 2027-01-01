# Governance

IshAstra has one maintainer: Anjal ([@hacker-194](https://github.com/hacker-194)), founder. The maintainer reviews and merges changes, makes releases and handles security reports.

- Everybody may open issues and pull requests, see [CONTRIBUTING.md](../CONTRIBUTING.md).
- Changes to the scope gate, the network guard, sign-in and roles, the audit log or signatures need a test and the maintainer's review.
- [CLAIMS.md](CLAIMS.md) lists something as working only if the code and a test for it are in this repository.
- Somebody who contributes well over a longer time can be invited as a maintainer and is then named here.

**Releases.** Set the version in `package.json` and `package-lock.json`, move the changes in [CHANGELOG.md](../CHANGELOG.md) under that version, and push the tag `v<version>`. The release workflow runs all checks and publishes the container image and the archive with checksums.

[Code of conduct](CODE_OF_CONDUCT.md) · [Acceptable use](ACCEPTABLE_USE.md)
