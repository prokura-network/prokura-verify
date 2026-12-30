# Releasing

Do these steps in this order. Do not create tags, publish packages, or merge from a packaging pull request.

## 1. PyPI trusted publisher first

On PyPI, add a trusted publisher for `prokura-verify` before any tag is pushed:

- Owner: `prokura-network`
- Repository: `prokura-verify`
- Workflow: `release.yml`
- Environment: leave empty unless you later add one to the workflow

PyPI trusted publishing uses GitHub OIDC. No PyPI token belongs in the repository.

## 2. Date the changelog and commit

Replace `unreleased` in the `0.4.0` heading in `CHANGELOG.md` with the release date, for example `## 0.4.0 (2026-12-29)`. Commit that change. This commit is the release commit.

## 3. Publish the npm packages by hand from that commit

Check out exactly the release commit. The working tree must be clean, with no local changes.

TypeScript verifier:

```bash
cd verifier/typescript
npm ci
npm run build
npm publish --access public
```

prokura-guard:

```bash
cd guard
npm ci
npm run build
npm publish --access public
```

The first npm publish of each package has to be a manual publish (or an equivalent first publish). Trusted publishing can be attached only after the package exists on npm.

After a manual first npm publish, wait until `npm view <name>@<version>` finds that version before tagging. npm can take a few minutes to process the publish.

## 4. Tag that same commit

```bash
git tag v0.4.0
git tag guard-v0.1.0
git push origin v0.4.0
git push origin guard-v0.1.0
```

Create the GitHub Releases:

- `v0.4.0` as the latest release
- `guard-v0.1.0` with **Set as latest release** turned off

Pushing `v0.4.0` runs `.github/workflows/release.yml`. CI publishes the Python package to PyPI and skips any npm version that is already published. Pushing `guard-v0.1.0` publishes `prokura-guard` if that version is not already on npm, and skips the changelog date check.

## 5. MCP Registry republish (manual)

`network.prokura/authority` is a domain namespace. Publishing it needs a manual `mcp-publisher` login (DNS or HTTP for `prokura.network`). This repository does not store that key, and the previous registry publishes were done by hand. After `server.json` on the release commit is 0.4.0:

```bash
# Install mcp-publisher from https://github.com/modelcontextprotocol/registry
mcp-publisher login dns --domain prokura.network --private-key "$MCP_PRIVATE_KEY"
# or: mcp-publisher login http --domain prokura.network --private-key "$MCP_PRIVATE_KEY"
mcp-publisher publish
```

Confirm `https://registry.modelcontextprotocol.io/v0.1/servers/network.prokura%2Fauthority/versions/0.4.0`.

## 6. npm trusted publishing, right before the next CI release

Do not set this up now. npm trusted publisher configurations expire if the first successful publish through them does not happen within 2 days. After that first successful publish, the configuration is validated and no longer expires. Recheck [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) immediately before the next CI release, including the current expiry and allowed-actions rules.

When you do set it up, for each of `prokura-verify` and `prokura-guard`:

- Organization or user: `prokura-network`
- Repository: `prokura-verify`
- Workflow filename: `release.yml`
- Allow `npm publish` if the workflow should publish directly (configurations created after 3 September 2026 default to `npm stage publish` only)

The release workflow uses Node 22.14 or newer, npm 11.5.1 or newer, `npm publish --provenance --access public`, and GitHub OIDC. It does not use an npm token.
