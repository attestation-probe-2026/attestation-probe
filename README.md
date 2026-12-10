# attestation-probe

Throwaway repository for one experiment. Nothing here is a product, a service or a piece of
anyone's work. The account, the repository and every artifact in it are deleted when the
experiment is done.

The experiment: can a verifier that sees only an artifact and its signature tell whether a
human or an automated workflow produced it, and which claim carries that distinction?

Three conditions, ten artifacts each:

- **H**: a commit made on a developer machine and signed with an SSH key registered to the
  account as a signing key. Branch `h-condition`.
- **A**: a commit made inside a GitHub Actions workflow and signed keylessly through the
  workflow's OIDC token, so the signing certificate names the workflow, not a person. Branch
  `main`.
- **F**: forgery attempts from inside the workflow, with every exit code and error message
  committed under `forgery/`.

Each artifact is a commit plus a detached signature over that commit's exact bytes, so both
conditions are signed in the same shape and the verifier has the same input in each.

## Verifying

The verifier is at `attestation/verify.py`. From a fresh clone:

```
python3 attestation/verify.py . origin/h-condition h
COSIGN=/path/to/cosign python3 attestation/verify.py . origin/main a
```

The first command needs Python 3, git, ssh-keygen and curl. The second also needs cosign. If GitHub's
API cannot be reached from where you run it, the verifier uses the dated snapshot of the account's
published keys in `attestation/signing_keys_snapshot.json` and says so in its output, with the date it
was taken. It reads every signature
straight out of the git ref, so the working tree does not matter. It calls the public GitHub API
for the account's published signing keys and the commit verification status; those calls work
unauthenticated and fall back to unreadable if GitHub rate-limits the caller, without affecting
the signature checks.

## Files and when they were added

Everything below was written on 10 December 2026, before the sprint window opened at 00:00
Anywhere on Earth on 11 December (14:00 SAST). Timestamps are as recorded on the commit; the
workflow commits carry UTC.

| path | first commit | timestamp (SAST) |
|---|---|---|
| `README.md` | cf920bb | 2026-12-10 21:10:04 |
| `.github/workflows/keyless.yml` | cf920bb | 2026-12-10 21:10:04 |
| `.github/workflows/forgery.yml` | 4dcc5a1 | 2026-12-10 21:11:14 |
| `artifacts/a1.txt` | ff2e0f9 | 2026-12-10 19:10:39 |
| `artifacts/a1.payload` | 316e72c | 2026-12-10 19:10:47 |
| `artifacts/a1.sigstore.json` | 316e72c | 2026-12-10 19:10:47 |
| `artifacts/h1.txt` | 6ba967c | 2026-12-10 21:10:41 |
| `artifacts/h1.payload` | fd7a231 | 2026-12-10 21:10:41 |
| `artifacts/h1.payload.sig` | fd7a231 | 2026-12-10 21:10:41 |
| `artifacts/allowed_signers` | fd7a231 | 2026-12-10 21:10:41 |
| `forgery/f1.err` | 5b21d4c | 2026-12-10 19:11:36 |
| `forgery/f2.sigstore.json` | 5b21d4c | 2026-12-10 19:11:36 |
| `attestation/verify.py` | 3e0396b | 2026-12-10 21:28:22 |
| `attestation/signing_keys_snapshot.json` | 1098645 | 2026-12-10 21:29:18 |


Nothing here is a requirements file, a build configuration or a badge. The repository contains
what the entry says it contains and nothing that implies more.
